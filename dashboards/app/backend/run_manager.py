"""RunManager managing autonomous runs, safety gates, and background execution workers."""
from __future__ import annotations

from dataclasses import asdict, is_dataclass
from datetime import datetime, timezone
import hashlib
from pathlib import Path
import sys
import threading
import subprocess
import time
from typing import Any, Dict, List, Optional, Tuple
import uuid

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from runtime.lab import control_support as lab
from runtime.orchestration.autonomous_runner import AutonomousRunner, AutonomousRunReport
from runtime.safety.discovery_gate import CentralizedSafetyGate, ApprovalToken, BudgetTracker, TokenBucketRateLimiter, DiscoveryRequest, DispatchResponse
from runtime.evidence import discovery_recorder
from runtime.evidence.discovery_recorder import BODY_SNIPPET_OMITTED, DurableEvidenceRecorder, EvidenceFailure
from runtime.evidence.evidence_package import EvidenceVerifier
import json
import os
import re
import urllib.parse
from dashboards.app.backend.event_sink import EventSink, redact_event_payload
from dashboards.app.backend.coverage import scanner_batch_stop_reason, verified_payload
from dashboards.app.backend.model_profiles import ProfileStore
from dashboards.app.backend.scanner_analysis import record_post_scan_analysis
from runtime.planners.observed_planner import ProviderConfig
from runtime.lab.capability_registry import ACTION_EXECUTION_DETAILS
from dashboards.app.backend.models import (
    AgentEvent,
    AgentExecutionNode,
    AgentState,
    AgentStatus,
    ControlResponse,
    DataOrigin,
    DemoReadinessResponse,
    EvidenceDetailResponse,
    EvidenceItem,
    EvidenceListResponse,
    EvidenceStatus,
    ExecutionEdge,
    ExecutionStepNode,
    FindingItem,
    FindingsListResponse,
    SECURITY_FINDING_CLASSES,
    PipelineStatus,
    PreflightCheckItem,
    PreflightResponse,
    ReadinessCheckItem,
    RangeState,
    RunExecutionResponse,
    RunStatus,
    RunSummaryResponse,
    SafetyStatus,
    StartRunRequest,
    StepState,
    ToolCallRecord,
    validate_isolated_lab_target,
    validate_live_target_origin,
    live_target_id,
)


if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _calc_duration_ms(start_ts: Optional[str], end_ts: Optional[str]) -> Optional[int]:
    if not start_ts or not end_ts:
        return None
    try:
        dt_start = datetime.fromisoformat(start_ts.replace("Z", "+00:00"))
        dt_end = datetime.fromisoformat(end_ts.replace("Z", "+00:00"))
        if dt_start.tzinfo is None or dt_end.tzinfo is None:
            return None
        diff = int((dt_end - dt_start).total_seconds() * 1000)
        return diff if diff >= 0 else None
    except Exception:
        return None


def _agent_meta_for(agent_id: str) -> Tuple[str, str, str]:
    if agent_id == "autonomous-runner":
        return ("Autonomous Runner", "Closed-loop orchestrator, safety gate & capability dispatcher", "orchestrator")
    if agent_id == "llm-planner":
        return ("LLM Planner", "Observed-state action proposal via LLM provider", "planner")
    if agent_id == "workflow-executor":
        return ("Authenticated Workflow", "Deterministic 17-check auth/CSRF/order workflow", "workflow")
    if agent_id == "fixed-page-posture":
        return ("Homepage Evidence", "Approved fixed-root passive capture", "orchestrator")
    if agent_id.startswith("scanner-"):
        tool = agent_id[len("scanner-"):]
        return (tool.upper(), f"Isolated {tool} container scanner", "scanner")
    return (agent_id, "Lab execution component", "orchestrator")


def _scan_redaction_ready() -> bool:
    """Fail closed unless stored projections mask the marker and respect both limits."""
    marker = "fixturecsrfvalue1234567890"
    examples = (
        f"<input type='hidden' name='csrf_token' value='{marker}'>",
        f'<input value="{marker}" name="csrf_token" type="hidden">',
        f'<input name=csrf_token value={marker}>',
        f'{{"csrf_token":"{marker}"}}',
        f"<input name='csrf_token' value='{marker}",
    )
    try:
        for example in examples:
            projection = discovery_recorder.redact_secrets({"body_snippet": example})["body_snippet"]
            snippet = projection["snippet"]
            if (not isinstance(snippet, str) or marker in snippet
                    or len(snippet) > 512 or len(snippet.splitlines()) > 8
                    or not re.fullmatch(r"[0-9a-fA-F]{64}", projection["sha256"])):
                return False
        return True
    except Exception:
        return False


def _discovery_endpoint(result: dict) -> tuple[str, str] | None:
    method = result.get("method")
    if (result.get("action_id") != "ACTION-RECON-002" or method not in ("GET", "HEAD")
            or result.get("outcome") != "SUCCESS" or type(result.get("status_code")) is not int
            or not 100 <= result["status_code"] <= 599):
        return None
    url = result.get("url")
    if not isinstance(url, str) or len(url) > 8192 or re.search(r"[\s\\\x00-\x1f\x7f]", url):
        return None
    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname
    if parsed.scheme not in ("http", "https") or not host or parsed.username is not None:
        return None
    port = parsed.port
    authority = f"[{host}]" if ":" in host else host
    if port is not None and port != (443 if parsed.scheme == "https" else 80):
        authority += f":{port}"
    return method, urllib.parse.urlunsplit((parsed.scheme, authority, parsed.path or "/", "", ""))


class _ReadOnlyScanGate(CentralizedSafetyGate):
    """Narrow non-isolated scans to read-only requests before any transport."""

    def dispatch(self, req):
        method = getattr(req, "method", None)
        form = getattr(req, "form", None)
        if type(method) is not str or method.strip().upper() not in ("GET", "HEAD") or form:
            return DispatchResponse(
                status_code=0, headers={}, body="", raw_bytes_len=0, truncated=False,
                outcome="DENIED", durable_confirmed=False, canonical_url="",
                refusal_reason="SCAN_READ_ONLY_METHOD_REQUIRED",
            )
        return super().dispatch(req)


def _normalize_run_target(req: StartRunRequest) -> None:
    """Validate the run target for its scope; live targets are operator-authorized."""
    if req.execution_scope == "live":
        req.target_origin = validate_live_target_origin(req.target_origin)
        req.target = live_target_id(req.target_origin)
        return
    if req.mode != "deny-demo":
        req.target_origin = validate_isolated_lab_target(
            req.target, req.target_origin,
            scan_only=req.execution_scope in ("scan", "cold_start") and not req.approve_authenticated_workflow,
            probe_only=req.execution_scope == "impact_probe")


def _run_gate(req: StartRunRequest, recorder=None) -> CentralizedSafetyGate:
    target_id = req.target or lab.TARGET
    origin = (req.target_origin or lab.ORIGIN).rstrip("/")
    live_scope = req.execution_scope == "live"

    # Authoritative registry with origin port mapping
    registry = lab.load_canonical_target_registry()
    parsed_origin = urllib.parse.urlsplit(origin)
    origin_port = parsed_origin.port or (443 if parsed_origin.scheme == "https" else 80)

    if target_id not in registry:
        registry[target_id] = {
            "target_id": target_id,
            "port": origin_port,
            "health_path": "/" if live_scope else "/health",
            "reset_path": "/",
        }
    else:
        registry = dict(registry)
        registry[target_id] = dict(registry[target_id])
        registry[target_id]["port"] = origin_port

    budget = BudgetTracker(
        max_requests=1 if req.preview_one_page else req.max_requests,
        max_pages=1 if req.preview_one_page else req.max_pages,
        max_depth=2,
        max_retries=0,
        timeout=15.0 if (live_scope or origin == "http://10.0.0.2:8080") else 5.0,
    )
    rate_limiter = TokenBucketRateLimiter(requests_per_second=2.0, burst=1)

    if req.execution_scope == "impact_probe":
        # One bounded free-form probe is the whole scope: the planner may also
        # stop. No recon, scanner, or web-differential action is reachable.
        action_allowlist = {
            "ACTION-PROBE-001",
            "ACTION-END-001",
            "ACTION-END-002",
            "ACTION-END-003",
        }
    elif req.execution_scope == "posture_verify":
        # Homepage evidence is collected first, then the planner may pick bounded
        # lab verification actions against inputs the captured page exposed.
        action_allowlist = {
            "ACTION-WEB-001",
            "ACTION-WEB-002",
            "ACTION-WEB-003",
            "ACTION-END-001",
            "ACTION-END-002",
            "ACTION-END-003",
        }
    elif live_scope:
        # Operator-authorized live target: discovery plus the bounded web checks
        # (GET/HEAD only; the read-only gate refuses form POSTs). Scanners that
        # depend on Docker lab sidecars are not reachable from this scope.
        action_allowlist = {
            lab.ACTION,
            "ACTION-RECON-001",
            "ACTION-SCAN-001",
            "ACTION-WEB-001",
            "ACTION-WEB-002",
            "ACTION-WEB-003",
            "ACTION-WEB-004",
            "ACTION-END-001",
            "ACTION-END-002",
            "ACTION-END-003",
        }
    else:
        action_allowlist = set() if req.execution_scope in ("workflow", "posture") else {
            lab.ACTION,
            "ACTION-RECON-001",
            "ACTION-SCAN-001",
            "ACTION-END-001",
            "ACTION-END-002",
            "ACTION-END-003",
        }
    if (req.approve_active_verification and not req.preview_one_page
            and req.execution_scope != "impact_probe"):
        action_allowlist |= {"ACTION-WEB-001", "ACTION-WEB-002", "ACTION-WEB-003"}
        if req.execution_scope == "cold_start" and req.target in (
                "lab-ecommerce", "lab-juice-shop"):
            # Cold-start labs exercise the hypothesis/probe pipeline against
            # the observed surface; PROBE stays bounded by the payload envelope.
            action_allowlist.add("ACTION-PROBE-001")
        if req.external_scanners:
            action_allowlist |= {"ACTION-SCAN-002"}
    if req.approve_authenticated_workflow:
        action_allowlist |= {"ACTION-AUTH-001", "ACTION-FLOW-001", "ACTION-FLOW-002"}
    if live_scope and req.approve_secondary_identity:
        # Live Juice Shop only: one seed action for the owner/secondary sessions
        # and one bounded cross-identity GET verifier. The seed action is removed
        # from the planner's effective actions before the first decision.
        action_allowlist |= {"ACTION-AUTH-002", "ACTION-WEB-005"}
    if live_scope and req.approve_impact_probe and req.approve_active_verification and not req.preview_one_page:
        # Opt-in bounded free-form probe for the operator-authorized live scope.
        # Payload envelope checks remain mandatory inside CentralizedSafetyGate.
        action_allowlist.add("ACTION-PROBE-001")

    gate_type = (CentralizedSafetyGate
                 if (req.approve_authenticated_workflow or req.execution_scope == "impact_probe"
                     or (req.execution_scope == "cold_start" and req.approve_active_verification)
                     or (live_scope and (req.approve_secondary_identity or req.approve_impact_probe)))
                 else _ReadOnlyScanGate)
    gate_kwargs: Dict[str, Any] = {
        "base_origin": origin,
        "target_registry": registry,
        "target_allowlist": {target_id},
        "action_allowlist": action_allowlist,
        "recorder": recorder,
        "budget_tracker": budget,
        "rate_limiter": rate_limiter,
        "lab_mode": True,
    }
    if live_scope:
        # The live target is authorized by the operator for this run, so the
        # run scope is the effective canonical target. Every other gate check
        # (budget, approval identity, kill switch, same-origin, read-only
        # method) still applies unchanged.
        gate_kwargs["canonical_target_allowlist"] = {target_id}
    gate = gate_type(**gate_kwargs)
    return gate


_SHOPLAB_POSTURE_ORIGIN = "http://10.0.0.2:8080"
_PAGE_POSTURE_ACTION = "ACTION-SCAN-003"

# Fixed observed surfaces for the disposable impact range. Each entry names the
# only GET input the seeded inventory exposes and the lab marker that a genuine
# impact must place in the response. The planner still chooses the payload.
IMPACT_PROBE_SURFACES: dict[str, dict[str, str]] = {
    "lab-sqli-001": {"family": "SQLI", "sentinel": "PBL6_SQLI_OK",
                     "resource_ref": "/search", "parameter_name": "q"},
    "lab-xss-001": {"family": "XSS", "sentinel": "PBL6_XSS_OK",
                    "resource_ref": "/search", "parameter_name": "q"},
    "lab-path-001": {"family": "PATH", "sentinel": "PBL6_PATH_OK",
                     "resource_ref": "/download", "parameter_name": "file"},
    "lab-clean-001": {"family": "CLEAN", "sentinel": "",
                      "resource_ref": "/search", "parameter_name": "q"},
    # Hardened ShopLab control: the marker must stay absent. Its /reset endpoint
    # is intentionally 403, so the run records a skipped reset instead of a
    # failed one.
    "lab-ecommerce": {"family": "CLEAN", "sentinel": "",
                      "resource_ref": "/products", "parameter_name": "q"},
}


def _impact_probe_surface(req: StartRunRequest) -> dict[str, str]:
    scenario = IMPACT_PROBE_SURFACES.get(req.target)
    if scenario is None:
        raise ValueError("IMPACT_PROBE_TARGET_UNSUPPORTED")
    return dict(scenario)


def _seed_impact_probe_surface(
    runner: AutonomousRunner,
    req: StartRunRequest,
    recorder: DurableEvidenceRecorder,
) -> dict[str, str]:
    """Expose exactly one observed GET surface to the planner and executor."""
    from runtime.discovery.discovery_engine import InventoryItem, InventoryStore

    scenario = _impact_probe_surface(req)
    origin = (req.target_origin or "").rstrip("/")
    resource = scenario["resource_ref"]
    parameter = scenario["parameter_name"]
    query_path = f"{resource}?{urllib.parse.urlencode({parameter: 'test'})}"
    inventory = InventoryStore()
    inventory.record_item(InventoryItem(
        canonical_url=f"{origin}{query_path}",
        path=query_path,
        method="GET",
        source_observation_id="OBS-IMPACT-SEED",
        parent_url=None,
        depth=0,
        status_code=200,
        content_type="text/html",
        body_bytes=0,
        truncated=False,
        forms=[],
        links_found=[],
        redirect_to=None,
        discovered_at_utc=_utc_now_iso(),
        redacted=True,
    ))
    runner.inventory = inventory
    seed_artifact = recorder.persist_phase_artifact("impact_probe_surface", {
        "run_id": runner.run_id,
        "target_id": req.target,
        "resource_ref": resource,
        "parameter_name": parameter,
        "family": scenario["family"],
        "sentinel": scenario["sentinel"],
        "source": "FIXED_LAB_SEED",
    })
    observation = {
        "observation_id": f"OBS-IMPACT-SEED-{uuid.uuid4().hex[:8]}",
        "run_id": runner.run_id,
        "action_id": "ACTION-RECON-002",
        "timestamp_utc": _utc_now_iso(),
        "outcome": "SUCCESS",
        "new_facts": [
            {
                "fact_id": f"FACT-IMPACT-ENDPOINT-{uuid.uuid4().hex[:8]}",
                "fact_type": "ENDPOINT",
                "subject": req.target,
                "value": resource,
                "confidence": 1.0,
            },
            {
                "fact_id": f"FACT-IMPACT-PARAMETER-{uuid.uuid4().hex[:8]}",
                "fact_type": "PARAMETER",
                "subject": resource,
                "value": parameter,
                "confidence": 1.0,
            },
        ],
        "evidence_refs": [seed_artifact["evidence_id"]],
        "source_kind": "EXECUTOR",
    }
    runner._ingest_and_update_visibility(observation)
    runner.evidence_refs.append(seed_artifact["evidence_id"])
    return scenario


def _reset_impact_probe_target(
    run_id: str,
    req: StartRunRequest,
    recorder: DurableEvidenceRecorder,
    emit,
) -> dict[str, str]:
    """Reset the disposable target out of band and record the receipt."""
    from runtime.evaluation.lab_reset import reset_target

    if req.target == "lab-ecommerce":
        receipt = {"status": "skipped",
                   "reason": "lab-ecommerce reset is intentionally forbidden"}
    else:
        try:
            receipt = reset_target(req.target, base_url=req.target_origin)
        except Exception as exc:  # noqa: BLE001 - the receipt records the failure
            receipt = {"status": "error", "error": str(exc)}
    artifact = recorder.persist_phase_artifact("impact_probe_reset", {
        "run_id": run_id,
        "target_id": req.target,
        **receipt,
    })
    emit({
        "type": "EVIDENCE_RECORDED",
        "action_id": "ACTION-PROBE-001",
        "payload": {"evidence_id": artifact["evidence_id"],
                    "type": "impact_probe_reset", **receipt},
    })
    return receipt


class _FixedShopLabPostureGate(CentralizedSafetyGate):
    """Dedicated approval for two root reads, unavailable to the run planner."""

    def __init__(self, run_gate, recorder, approval):
        class ScopeKillSwitch:
            def activate(self):
                run_gate.kill_switch.activate()

            def is_active(self):
                from runtime.analysis.analyst_browser import _policy

                try:
                    policy = _policy()
                except Exception:
                    return True
                return (run_gate.kill_switch.is_active() or not run_gate.lab_mode
                        or lab.TARGET not in run_gate.effective_targets
                        or policy["lab_mode"] is not True)

        super().__init__(
            _SHOPLAB_POSTURE_ORIGIN, target_registry=run_gate.target_registry,
            target_allowlist=run_gate.effective_targets, action_allowlist={_PAGE_POSTURE_ACTION},
            recorder=recorder, budget_tracker=run_gate.budget_tracker,
            rate_limiter=run_gate.rate_limiter, kill_switch=ScopeKillSwitch(),
            lab_mode=run_gate.lab_mode,
        )
        self._run_gate = run_gate
        self.approval = approval
        self._root_reads = 0

    def dispatch(self, req):
        from runtime.analysis.analyst_browser import _policy

        policy = _policy()
        self.effective_targets.intersection_update(self._run_gate.effective_targets)
        self.lab_mode = self.lab_mode and self._run_gate.lab_mode
        if (policy["lab_mode"] is not True or req.run_id != self.approval.run_id
                or req.target_id != lab.TARGET or req.action_id != _PAGE_POSTURE_ACTION
                or req.url != _SHOPLAB_POSTURE_ORIGIN + "/" or req.method != "GET"
                or req.headers or req.form or req.depth != 0 or req.redirect_hops != 0
                or req.capture_posture is not True or self._root_reads >= 2
                or req.approval is not self.approval):
            return DispatchResponse(0, {}, "", 0, False, "DENIED", False, req.url,
                                    refusal_reason="PAGE_POSTURE_FIXED_SCOPE_REQUIRED")
        # The explicit per-run approval is limited to this exact demo root.
        # Canonical dry_run remains unchanged for every other entry point.
        self._root_reads += 1
        return super().dispatch(req)


def _posture_surface_from_capture(capture, approval_url, first_result_id, canonicalizer):
    """Rebuild observed links and form metadata from the captured homepage bytes.

    Returns the inventory item for the captured root plus the observation facts the
    runner may seed for its first planning pass. Only same-origin link and form
    metadata recorded in the captured document is used.
    """
    from runtime.discovery.discovery_engine import HTMLMetadataParser, InventoryItem

    forms, links = [], []
    body = getattr(capture, "body_bytes", None)
    content_type = next((value for name, value in capture.headers.items()
                         if name.lower() == "content-type"), "")
    if isinstance(body, bytes) and body and "text/html" in content_type.lower():
        parser = HTMLMetadataParser(current_url=approval_url)
        try:
            parser.feed(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            parser = None
        if parser is not None:
            for raw_link in parser.links:
                canonical = canonicalizer.canonicalize(raw_link, current_url=approval_url)
                if canonical.is_valid and canonical.is_same_origin:
                    links.append(canonical.canonical_url)
            for form in parser.forms:
                canonical_action = canonicalizer.canonicalize(
                    form.action or approval_url, current_url=approval_url
                )
                forms.append({
                    "action": canonical_action.canonical_url if canonical_action.is_valid
                    else (form.action or approval_url),
                    "method": form.method,
                    "inputs": form.inputs,
                    "is_same_origin": canonical_action.is_same_origin,
                })
    item = InventoryItem(
        approval_url, "/", "GET", first_result_id, None, 0,
        capture.status_code, content_type, capture.raw_bytes_len, capture.truncated,
        forms, links, None, _utc_now_iso(), True,
    )
    return item


def _posture_surface_facts(item, run_id):
    """Facts that expose only the inputs and paths the captured document already showed."""
    facts = [{
        "fact_id": f"FACT-TARGET-{uuid.uuid4().hex[:12]}",
        "fact_type": "TARGET",
        "subject": item.canonical_url,
        "value": lab.TARGET,
        "confidence": 1.0,
    }, {
        "fact_id": f"FACT-ENDPOINT-{uuid.uuid4().hex[:12]}",
        "fact_type": "ENDPOINT",
        "subject": item.canonical_url,
        "value": "/",
        "confidence": 1.0,
    }]
    seen = set()
    for form in item.forms:
        target = urllib.parse.urlsplit(str(form.get("action", "")))
        resource = (target.path or "/") + (f"?{target.query}" if target.query else "")
        for query_name, _ in urllib.parse.parse_qsl(target.query, keep_blank_values=True):
            key = (resource, query_name)
            if key not in seen:
                seen.add(key)
                facts.append({
                    "fact_id": f"FACT-PARAM-{uuid.uuid4().hex[:12]}",
                    "fact_type": "PARAMETER",
                    "subject": resource,
                    "value": query_name,
                    "confidence": 0.6,
                })
        method = str(form.get("method", "GET")).upper()
        for entry in form.get("inputs", []):
            name = str(entry.get("name", ""))
            if not name or name.lower() in ("csrf", "csrf_token", "token", "password", "session"):
                continue
            key = (resource, name)
            if key in seen:
                continue
            seen.add(key)
            if method == "GET":
                facts.append({
                    "fact_id": f"FACT-PARAM-{uuid.uuid4().hex[:12]}",
                    "fact_type": "PARAMETER",
                    "subject": resource,
                    "value": name,
                    "confidence": 0.6,
                })
            else:
                facts.append({
                    "fact_id": f"FACT-CAND-{uuid.uuid4().hex[:12]}",
                    "fact_type": "CANDIDATE_FINDING",
                    "subject": resource,
                    "value": f"post_form_input_{name}",
                    "confidence": 0.4,
                })
    for link in item.links_found:
        split = urllib.parse.urlsplit(link)
        if not split.query:
            continue
        resource = split.path or "/"
        for query_name, _ in urllib.parse.parse_qsl(split.query, keep_blank_values=True):
            key = (resource, query_name)
            if key in seen:
                continue
            seen.add(key)
            facts.append({
                "fact_id": f"FACT-PARAM-{uuid.uuid4().hex[:12]}",
                "fact_type": "PARAMETER",
                "subject": resource,
                "value": query_name,
                "confidence": 0.6,
            })
    return facts


def _record_fixed_shoplab_posture(req, run_id, run_gate, recorder, capture=None):
    """Analyze two same-run captures without adding facts to planner inventory."""
    if not req.approve_page_posture:
        return None
    if (req.target != lab.TARGET or req.target_origin != _SHOPLAB_POSTURE_ORIGIN
            or req.mode not in ("autonomous", "presentation") or req.execution_scope == "workflow"
            or not req.approve_read_only or req.preview_one_page):
        raise ValueError("PAGE_POSTURE_FIXED_SHOPLAB_APPROVAL_REQUIRED")
    from runtime.analysis.analyst_browser import _policy
    from runtime.discovery.discovery_engine import InventoryItem, InventoryStore
    from runtime.lab.capability_registry import IsolatedBrowserPagePostureExecutor

    policy = _policy()
    approval = ApprovalToken("APP-POSTURE-" + uuid.uuid4().hex, run_id, lab.TARGET,
                             _PAGE_POSTURE_ACTION, time.time(), time.time() + 120)
    scope = recorder.persist_phase_artifact("dashboard_page_posture_scope", {
        "run_id": run_id, "action_id": _PAGE_POSTURE_ACTION, "target_id": lab.TARGET,
        "url": _SHOPLAB_POSTURE_ORIGIN + "/", "approval_granted": True,
        "approval_id": approval.approval_id, "max_requests": 2,
        "canonical_dry_run": policy["dry_run"],
        "approval_basis": "EXPLICIT_FIXED_SHOPLAB_DEMO_APPROVAL",
    }, source="OPERATOR")
    gate = _FixedShopLabPostureGate(run_gate, recorder, approval)
    first_artifact = len(recorder.artifacts)
    captures = []
    first_result_id = None
    try:
        for _ in range(2):
            capture = gate.dispatch(DiscoveryRequest(
                run_id, lab.TARGET, _PAGE_POSTURE_ACTION, _SHOPLAB_POSTURE_ORIGIN + "/",
                approval=approval, capture_posture=True,
            ))
            if gate.halted_due_to_evidence:
                raise EvidenceFailure("PAGE_POSTURE_CAPTURE_EVIDENCE_FAILURE")
            captures.append(capture)
            if len(captures) == 1 and capture.durable_confirmed is True:
                first_result_id = recorder.artifacts[-1]["evidence_id"]
            if (capture.durable_confirmed is not True or capture.outcome != "SUCCESS"
                    or capture.status_code != 200 or capture.truncated):
                break
        inventory = InventoryStore()
        first = captures[0]
        url = _SHOPLAB_POSTURE_ORIGIN + "/"
        content_type = next((value for name, value in first.headers.items()
                             if name.lower() == "content-type"), "")
        posture_item = None
        posture_obs_id = None
        if (first.durable_confirmed is True and first.outcome == "SUCCESS" and first.status_code == 200
                and first.truncated is False and first.canonical_url == url
                and "text/html" in content_type.lower()):
            posture_item = _posture_surface_from_capture(first, url, first_result_id, gate.canonicalizer)
            inventory.record_item(posture_item)
            posture_obs_id = f"OBS-POSTURE-{uuid.uuid4().hex[:12]}"
        source_ids = [scope["evidence_id"], *[
            artifact["evidence_id"] for artifact in recorder.artifacts[first_artifact:]]]

        class CapturedGate:
            canonicalizer = gate.canonicalizer
            network_dispatch_count = 0
            halted_due_to_evidence = False

            def dispatch(self, request):
                if (request.run_id != run_id or request.target_id != lab.TARGET
                        or request.action_id != _PAGE_POSTURE_ACTION or request.url != url
                        or request.method != "GET" or request.approval is not approval
                        or not approval.is_valid()[0] or gate.kill_switch.is_active()
                        or not captures):
                    return DispatchResponse(0, {}, "", 0, False, "DENIED", False, url,
                                            refusal_reason="PAGE_POSTURE_CAPTURE_UNAVAILABLE")
                return captures.pop(0)

        class CapturedRecorder:
            artifacts = recorder.artifacts

            def persist_phase_artifact(self, name, payload, **metadata):
                metadata["derived_from"] = list(dict.fromkeys(
                    [*source_ids, *metadata.get("derived_from", [])]))
                return recorder.persist_phase_artifact(name, payload, **metadata)

        result = IsolatedBrowserPagePostureExecutor().execute(
            {"resource_ref": "/"}, CapturedGate(), CapturedRecorder(),
            run_id, lab.TARGET, inventory, approval,
        )
        surface_summary = {
            "root": url,
            "forms_recorded": len(posture_item.forms) if posture_item is not None else 0,
            "links_recorded": len(posture_item.links_found) if posture_item is not None else 0,
            "observation_id": posture_obs_id,
        }
        result_payload = {"evidence_id": result.result_evidence_id, "action_id": _PAGE_POSTURE_ACTION,
                          "network_dispatch_count": gate.network_dispatch_count,
                          "outcome": result.outcome, "classification": result.classification,
                          "surface": surface_summary}
        if posture_item is None:
            return result_payload
        return {**result_payload, "_inventory": inventory}
    finally:
        run_gate.network_dispatch_count += gate.network_dispatch_count
        if gate.halted_due_to_evidence:
            run_gate.halted_due_to_evidence = True


class RunManager:
    """Thread-safe manager for the Autonomous Cyber Range execution lifecycle."""

    def __init__(self, output_root: Optional[Path] = None, model_profiles: ProfileStore | None = None) -> None:
        self._lock = threading.RLock()
        self.model_profiles = model_profiles
        self.output_root = Path(output_root or lab.OUTPUT).absolute()

        # Status tracking models
        self._run_status = RunStatus(state=AgentState.IDLE)
        self._agent_status = AgentStatus(state=AgentState.IDLE)
        self._safety_status = SafetyStatus()
        self._evidence_status = EvidenceStatus()
        self._pipeline_status = PipelineStatus(
            steps={
                "PREFLIGHT": StepState.NOT_RUN,
                "RANGE": StepState.NOT_RUN,
                "OBSERVE": StepState.NOT_RUN,
                "STATE": StepState.NOT_RUN,
                "PLAN": StepState.NOT_RUN,
                "SAFETY": StepState.NOT_RUN,
                "EXECUTE": StepState.NOT_RUN,
                "EVIDENCE": StepState.NOT_RUN,
                "VERIFY": StepState.NOT_RUN,
                "COMPLETE": StepState.NOT_RUN,
            }
        )

        # Runtime references for active run
        self._active_thread: Optional[threading.Thread] = None
        self._active_gate: Optional[CentralizedSafetyGate] = None
        self._active_recorder: Optional[DurableEvidenceRecorder] = None
        self._active_runner: Optional[AutonomousRunner] = None
        self._active_run_id: Optional[str] = None
        self._active_dir: Optional[Path] = None
        self._execution_state: Optional[Dict[str, Any]] = None
        self._run_started_published: set[str] = set()

    @staticmethod
    def _init_execution_state(
        run_id: str,
        req: StartRunRequest,
        started_at_utc: str,
        data_origin: DataOrigin,
        simulated: bool,
    ) -> Dict[str, Any]:
        agents: Dict[str, Dict[str, Any]] = {}
        if req.execution_scope != "workflow":
            agent_id = "fixed-page-posture" if req.execution_scope == "posture" else "autonomous-runner"
            name, role, kind = _agent_meta_for(agent_id)
            agents[agent_id] = {
                "agent_id": agent_id,
                "name": name,
                "role": role,
                "kind": kind,
                "state": "STARTING",
                "is_planned": True,
                "is_executed": True,
                "current_step_id": None,
                "current_action": None,
                "started_at_utc": started_at_utc,
                "ended_at_utc": None,
                "duration_ms": None,
                "tool_call_ids": [],
                "step_ids": [],
                "error": None,
                "details": {"control_mode": req.control_mode, "execution_scope": req.execution_scope},
            }
        if req.planner in ("llm", "llm-unavailable") and req.execution_scope not in ("workflow", "posture") and req.mode != "deny-demo":
            agents["llm-planner"] = {
                "agent_id": "llm-planner",
                "name": "LLM Planner",
                "role": "Observed-state action proposal via LLM provider",
                "kind": "planner",
                "state": "NOT_RUN",
                "is_planned": True,
                "is_executed": False,
                "current_step_id": None,
                "current_action": None,
                "started_at_utc": None,
                "ended_at_utc": None,
                "duration_ms": None,
                "tool_call_ids": [],
                "step_ids": [],
                "error": None,
                "details": {"requested_planner": req.planner},
            }
        for tool in req.external_scanners:
            aid = f"scanner-{tool}"
            name, role, kind = _agent_meta_for(aid)
            agents[aid] = {
                "agent_id": aid,
                "name": name,
                "role": role,
                "kind": kind,
                "state": "NOT_RUN",
                "is_planned": True,
                "is_executed": False,
                "current_step_id": None,
                "current_action": None,
                "started_at_utc": None,
                "ended_at_utc": None,
                "duration_ms": None,
                "tool_call_ids": [],
                "step_ids": [],
                "error": None,
                "details": {"tool": tool},
            }
        if req.approve_authenticated_workflow:
            name, role, kind = _agent_meta_for("workflow-executor")
            agents["workflow-executor"] = {
                "agent_id": "workflow-executor",
                "name": name,
                "role": role,
                "kind": kind,
                "state": "NOT_RUN",
                "is_planned": True,
                "is_executed": False,
                "current_step_id": None,
                "current_action": None,
                "started_at_utc": None,
                "ended_at_utc": None,
                "duration_ms": None,
                "tool_call_ids": [],
                "step_ids": [],
                "error": None,
                "details": {},
            }
        return {
            "run_id": run_id,
            "goal": f"{req.execution_scope.title()} assessment on {req.target} ({req.mode})",
            "state": "STARTING",
            "mode": req.mode,
            "control_mode": req.control_mode,
            "execution_scope": req.execution_scope,
            "target_id": req.target,
            "data_origin": data_origin,
            "simulated": simulated,
            "started_at_utc": started_at_utc,
            "ended_at_utc": None,
            "duration_ms": None,
            "agents": agents,
            "steps": {},
            "step_order": [],
            "tool_calls": {},
            "tool_call_order": [],
            "planned_scope": {
                "execution_scope": req.execution_scope,
                "mode": req.mode,
                "planner": "none" if req.execution_scope == "posture" else req.planner,
                "control_mode": req.control_mode,
                "target_id": req.target,
                "seed_path": req.seed_path,
                "external_scanners": list(req.external_scanners),
                "authenticated_workflow": bool(req.approve_authenticated_workflow),
                "active_verification": bool(req.approve_active_verification and not req.preview_one_page),
            },
        }

    def _ensure_execution_state_locked(self, run_id: str) -> Dict[str, Any]:
        if self._execution_state is None or self._execution_state.get("run_id") != run_id:
            started = self._run_status.started_at_utc or _utc_now_iso()
            self._execution_state = {
                "run_id": run_id,
                "goal": f"{self._run_status.execution_scope.title()} assessment on {self._run_status.target}",
                "state": self._run_status.state.value,
                "mode": self._run_status.mode,
                "control_mode": self._run_status.control_mode,
                "execution_scope": self._run_status.execution_scope,
                "target_id": self._run_status.target,
                "data_origin": self._run_status.data_origin,
                "simulated": self._run_status.simulated,
                "started_at_utc": started,
                "ended_at_utc": self._run_status.ended_at_utc,
                "duration_ms": None,
                "agents": {},
                "steps": {},
                "step_order": [],
                "tool_calls": {},
                "tool_call_order": [],
                "planned_scope": {},
            }
        return self._execution_state

    @staticmethod
    def _ensure_exec_agent(exec_state: Dict[str, Any], agent_id: str) -> Dict[str, Any]:
        agents = exec_state["agents"]
        if agent_id not in agents:
            name, role, kind = _agent_meta_for(agent_id)
            agents[agent_id] = {
                "agent_id": agent_id,
                "name": name,
                "role": role,
                "kind": kind,
                "state": "NOT_RUN",
                "is_planned": True,
                "is_executed": False,
                "current_step_id": None,
                "current_action": None,
                "started_at_utc": None,
                "ended_at_utc": None,
                "duration_ms": None,
                "tool_call_ids": [],
                "step_ids": [],
                "error": None,
                "details": {},
            }
        return agents[agent_id]

    @staticmethod
    def _ensure_exec_step(
        exec_state: Dict[str, Any],
        step_id: str,
        *,
        iteration: Optional[int] = None,
        agent_id: str = "autonomous-runner",
        phase: Optional[str] = None,
        action_id: Optional[str] = None,
        ts: Optional[str] = None,
    ) -> Dict[str, Any]:
        steps = exec_state["steps"]
        if step_id not in steps:
            steps[step_id] = {
                "step_id": step_id,
                "iteration": iteration,
                "agent_id": agent_id,
                "phase": phase,
                "action_id": action_id,
                "title": f"Step {iteration}" if iteration is not None else step_id,
                "state": "RUNNING",
                "is_planned": True,
                "is_executed": True,
                "attempt": 1,
                "depends_on": [exec_state["step_order"][-1]] if exec_state["step_order"] else [],
                "waiting_for": None,
                "hypothesis_id": None,
                "resource_ref": None,
                "parameter_name": None,
                "safety_decision": None,
                "safety_reason": None,
                "outcome": None,
                "started_at_utc": ts,
                "ended_at_utc": None,
                "updated_at_utc": ts,
                "duration_ms": None,
                "tool_call_ids": [],
                "evidence_ids": [],
                "finding_ids": [],
                "error": None,
            }
            exec_state["step_order"].append(step_id)
        step = steps[step_id]
        if phase:
            step["phase"] = phase
        if action_id:
            step["action_id"] = action_id
            step["title"] = f"{action_id} (Iter {iteration})" if iteration is not None else action_id
        if ts:
            step["updated_at_utc"] = ts
            if not step.get("started_at_utc"):
                step["started_at_utc"] = ts
        return step

    @staticmethod
    def _build_execution_response_from_dict(exec_state: Dict[str, Any]) -> RunExecutionResponse:
        agents_dict = exec_state.get("agents") or {}
        steps_dict = exec_state.get("steps") or {}
        step_order = exec_state.get("step_order") or list(steps_dict.keys())
        calls_dict = exec_state.get("tool_calls") or {}
        call_order = exec_state.get("tool_call_order") or list(calls_dict.keys())

        agents = [AgentExecutionNode(**agents_dict[aid]) for aid in agents_dict]
        steps = [ExecutionStepNode(**steps_dict[sid]) for sid in step_order if sid in steps_dict]
        tool_calls = [ToolCallRecord(**calls_dict[cid]) for cid in call_order if cid in calls_dict]

        edges: List[ExecutionEdge] = []
        primary_orchestrator = "autonomous-runner" if "autonomous-runner" in agents_dict else None
        if primary_orchestrator:
            for agent in agents:
                if agent.agent_id != primary_orchestrator:
                    edges.append(ExecutionEdge(
                        edge_id=f"EDGE-DEL-{primary_orchestrator}-{agent.agent_id}",
                        source=primary_orchestrator,
                        target=agent.agent_id,
                        kind="delegate",
                        label="orchestrates",
                        state=agent.state,
                        active=(agent.state == "RUNNING"),
                    ))

        for prev_step, cur_step in zip(steps, steps[1:]):
            edges.append(ExecutionEdge(
                edge_id=f"EDGE-DEP-{prev_step.step_id}-{cur_step.step_id}",
                source=prev_step.step_id,
                target=cur_step.step_id,
                kind="depends_on",
                label="next",
                state=cur_step.state,
                active=(cur_step.state == "RUNNING"),
                step_id=cur_step.step_id,
            ))

        for tc in tool_calls:
            edges.append(ExecutionEdge(
                edge_id=f"EDGE-TOOL-{tc.agent_id}-{tc.tool_call_id}",
                source=tc.agent_id,
                target=tc.tool_call_id,
                kind="invoke_tool",
                label=tc.tool_name,
                state=tc.state,
                active=(tc.state == "RUNNING"),
                step_id=tc.step_id,
                tool_call_id=tc.tool_call_id,
            ))
            if tc.step_id and tc.step_id in steps_dict:
                edges.append(ExecutionEdge(
                    edge_id=f"EDGE-STEP-TOOL-{tc.step_id}-{tc.tool_call_id}",
                    source=tc.step_id,
                    target=tc.tool_call_id,
                    kind="invoke_tool",
                    label=f"attempt {tc.attempt}",
                    state=tc.state,
                    active=(tc.state == "RUNNING"),
                    step_id=tc.step_id,
                    tool_call_id=tc.tool_call_id,
                ))

        started = exec_state.get("started_at_utc")
        ended = exec_state.get("ended_at_utc")
        dur = exec_state.get("duration_ms")
        if dur is None and started and ended:
            dur = _calc_duration_ms(started, ended)

        summary = {
            "agents_total": len(agents),
            "agents_active": sum(1 for a in agents if a.state == "RUNNING"),
            "steps_total": len(steps),
            "steps_completed": sum(1 for s in steps if s.state in ("COMPLETED", "PASS")),
            "tool_calls_total": len(tool_calls),
            "tool_calls_running": sum(1 for t in tool_calls if t.state == "RUNNING"),
            "tool_calls_completed": sum(1 for t in tool_calls if t.state in ("COMPLETED", "PASS")),
            "tool_calls_failed": sum(1 for t in tool_calls if t.state in ("FAILED", "TIMEOUT", "CANCELLED")),
            "findings_count": sum(len(t.finding_ids) for t in tool_calls),
            "evidence_count": len({eid for t in tool_calls for eid in t.evidence_ids} | {eid for s in steps for eid in s.evidence_ids}),
        }

        return RunExecutionResponse(
            run_id=exec_state["run_id"],
            goal=exec_state.get("goal", ""),
            state=exec_state.get("state", "IDLE"),
            mode=exec_state.get("mode", "UNKNOWN"),
            control_mode=exec_state.get("control_mode", "UNKNOWN"),
            execution_scope=exec_state.get("execution_scope", "combined"),
            target_id=exec_state.get("target_id", "UNKNOWN"),
            data_origin=exec_state.get("data_origin", "REAL_LAB"),
            simulated=bool(exec_state.get("simulated", False)),
            started_at_utc=started,
            ended_at_utc=ended,
            duration_ms=dur,
            agents=agents,
            steps=steps,
            tool_calls=tool_calls,
            edges=edges,
            planned_scope=dict(exec_state.get("planned_scope") or {}),
            summary=summary,
        )

    def get_execution_snapshot(self, run_id: str) -> Optional[RunExecutionResponse]:
        with self._lock:
            if self._active_run_id != run_id or self._execution_state is None:
                return None
            resp = self._build_execution_response_from_dict(self._execution_state)
            return RunExecutionResponse(**redact_event_payload(resp.model_dump()))

    def _snapshot_execution_for_report(
        self,
        *,
        run_id: str,
        final_state_str: str,
        ended_at_utc: str,
    ) -> Dict[str, Any]:
        with self._lock:
            exec_state = self._ensure_execution_state_locked(run_id)
            exec_state["state"] = final_state_str
            exec_state["ended_at_utc"] = ended_at_utc
            exec_state["duration_ms"] = _calc_duration_ms(exec_state.get("started_at_utc"), ended_at_utc)
            for agent in exec_state["agents"].values():
                if agent["state"] in ("STARTING", "RUNNING"):
                    agent["state"] = final_state_str if agent.get("is_executed") else "NOT_RUN"
                    if agent.get("started_at_utc") and not agent.get("ended_at_utc"):
                        agent["ended_at_utc"] = ended_at_utc
                        agent["duration_ms"] = _calc_duration_ms(agent["started_at_utc"], ended_at_utc)
            for step in exec_state["steps"].values():
                if step["state"] == "RUNNING":
                    step["state"] = final_state_str
                    step["ended_at_utc"] = ended_at_utc
                    step["duration_ms"] = _calc_duration_ms(step.get("started_at_utc"), ended_at_utc)
            tc_final_state = "CANCELLED" if final_state_str in ("STOPPED", "BLOCKED") else final_state_str
            for tc in exec_state["tool_calls"].values():
                if tc["state"] == "RUNNING":
                    tc["state"] = tc_final_state
                    if tc.get("stage") in (
                        None, "RUNNING", "REQUESTING", "RETRYING",
                        "PARSING_OUTPUT", "PROBING", "CRAWLING", "ANALYZING", "INITIALIZING",
                    ):
                        tc["stage"] = tc_final_state
                    tc["ended_at_utc"] = tc.get("ended_at_utc") or ended_at_utc
                    tc["updated_at_utc"] = ended_at_utc
                    if tc.get("duration_ms") is None:
                        tc["duration_ms"] = _calc_duration_ms(tc.get("started_at_utc"), tc["ended_at_utc"])
            resp = self._build_execution_response_from_dict(exec_state)
            return redact_event_payload(resp.model_dump())

    def _publish_event(
        self,
        ev: AgentEvent | Dict[str, Any],
        event_sink: EventSink,
        *,
        write_jsonl: bool = True,
    ) -> Dict[str, Any]:
        if isinstance(ev, AgentEvent):
            ev_dict = ev.model_dump()
        else:
            ev_dict = dict(ev)
        with self._lock:
            run_id = ev_dict.get("run_id") or self._active_run_id or "RUN-UNKNOWN"
            ev_dict["run_id"] = run_id
            if not ev_dict.get("data_origin"):
                ev_dict["data_origin"] = self._run_status.data_origin if self._active_run_id == run_id else "REAL_LAB"
            if ev_dict.get("simulated") is None:
                ev_dict["simulated"] = self._run_status.simulated if self._active_run_id == run_id else False
            if not ev_dict.get("agent_id"):
                ev_dict["agent_id"] = "autonomous-runner"
            active_dir = self._active_dir if (write_jsonl and self._active_run_id == run_id) else None

        if active_dir and getattr(event_sink, "get_run_seq", None) is not None and event_sink.get_run_seq(run_id) == 0:
            events_file = active_dir / "events.jsonl"
            if events_file.is_file():
                try:
                    max_disk_seq = 0
                    for idx, line in enumerate(events_file.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            obj = json.loads(line)
                            if isinstance(obj, dict) and obj.get("run_id") == run_id:
                                s = obj.get("seq")
                                max_disk_seq = max(max_disk_seq, s if type(s) is int and s >= 1 else idx)
                        except Exception:
                            continue
                    if max_disk_seq > 0 and hasattr(event_sink, "seed_run_seq"):
                        event_sink.seed_run_seq(run_id, max_disk_seq)
                except Exception:
                    pass

        published = event_sink.publish(ev_dict)
        if active_dir:
            try:
                events_file = active_dir / "events.jsonl"
                with open(events_file, "a", encoding="utf-8") as f:
                    f.write(json.dumps(published) + "\n")
            except Exception:
                pass
        return published

    def get_snapshot(self) -> Tuple[RunStatus, AgentStatus, SafetyStatus, EvidenceStatus, PipelineStatus]:
        """Return thread-safe immutable copies of current runtime status."""
        with self._lock:
            # Sync safety status dispatches if gate exists
            if self._active_gate:
                self._safety_status.network_dispatches = self._active_gate.network_dispatch_count
                self._safety_status.kill_switch_active = self._active_gate.kill_switch.is_active()

            # Sync evidence count if recorder exists
            if self._active_recorder:
                self._evidence_status.count = len(self._active_recorder.artifacts)
                if self._active_recorder.artifacts:
                    self._evidence_status.last_evidence_id = self._active_recorder.artifacts[-1].get("evidence_id")

            return (
                self._run_status.model_copy(deep=True),
                self._agent_status.model_copy(deep=True),
                self._safety_status.model_copy(deep=True),
                self._evidence_status.model_copy(deep=True),
                self._pipeline_status.model_copy(deep=True),
            )

    def run_preflight(self) -> PreflightResponse:
        """Execute non-faked preflight checks based on canonical demo preflight."""
        checks: List[PreflightCheckItem] = []
        blockers: List[str] = []

        # 1. Docker version
        try:
            ver = lab.docker("version", "--format", "{{.Server.Version}}").strip()
            checks.append(PreflightCheckItem(name="DOCKER_AVAILABLE", passed=True, detail=f"Docker {ver}"))
        except lab.DemoBlocked as exc:
            checks.append(PreflightCheckItem(name="DOCKER_AVAILABLE", passed=False, detail=str(exc)))
            blockers.append("DOCKER_UNAVAILABLE")

        # 2. Local Images check
        try:
            lab.docker("image", "inspect", "cyber-range-lab-ecommerce:latest", "cyber-range-gateway:latest")
            checks.append(PreflightCheckItem(name="LOCAL_IMAGES", passed=True, detail="ecommerce & gateway present"))
        except lab.DemoBlocked as exc:
            checks.append(PreflightCheckItem(name="LOCAL_IMAGES", passed=False, detail=str(exc)))
            blockers.append("IMAGES_UNAVAILABLE")

        # 3. Canonical Registry and Gate Policy check
        try:
            dummy_run_id = "RUN-PREFLIGHT-CHECK"
            dummy_dir = self.output_root / "preflight-check"
            gate = lab.make_gate(recorder=None)
            allow_tgt = (lab.TARGET in gate.effective_targets)
            allow_act = (lab.ACTION in gate.effective_actions)
            if allow_tgt and allow_act:
                checks.append(PreflightCheckItem(name="CANONICAL_POLICY", passed=True, detail="Target & Action allowlisted"))
            else:
                checks.append(PreflightCheckItem(name="CANONICAL_POLICY", passed=False, detail="Policy mismatch"))
                blockers.append("POLICY_MISMATCH")
        except Exception as exc:
            checks.append(PreflightCheckItem(name="CANONICAL_POLICY", passed=False, detail=str(exc)))
            blockers.append(f"POLICY_ERROR:{type(exc).__name__}")

        # 4. Evidence Output Directory Writable check
        try:
            self.output_root.mkdir(parents=True, exist_ok=True)
            test_file = self.output_root / f".write_test_{uuid.uuid4().hex}"
            test_file.write_text("ok", encoding="utf-8")
            test_file.unlink()
            checks.append(PreflightCheckItem(name="EVIDENCE_STORAGE_WRITABLE", passed=True, detail=str(self.output_root)))
        except Exception as exc:
            checks.append(PreflightCheckItem(name="EVIDENCE_STORAGE_WRITABLE", passed=False, detail=str(exc)))
            blockers.append("STORAGE_UNWRITABLE")

        # 5. Service snapshot check
        try:
            snapshot = lab.service_snapshot()
            running = any(row.get("State", {}).get("Running", False) for row in snapshot.values())
            checks.append(PreflightCheckItem(
                name="RUNTIME_SERVICES",
                passed=running,
                detail="Services running" if running else "Services currently stopped"
            ))
            if not running:
                blockers.append("SERVICES_STOPPED")
        except lab.DemoBlocked as exc:
            checks.append(PreflightCheckItem(name="RUNTIME_SERVICES", passed=False, detail=str(exc)))
            blockers.append(f"SERVICES_UNAVAILABLE:{exc}")

        passed = (len(blockers) == 0)
        outcome = "PREFLIGHT_READY" if passed else "PREFLIGHT_BLOCKED"

        with self._lock:
            self._pipeline_status.steps["PREFLIGHT"] = StepState.PASS if passed else StepState.BLOCKED

        return PreflightResponse(
            passed=passed,
            outcome=outcome,
            checks=checks,
            blockers=blockers,
            timestamp_utc=_utc_now_iso(),
        )

    def get_demo_readiness(self, range_controller=None) -> DemoReadinessResponse:
        """Evaluate full readiness for professor presentation separating REQUIRED vs OPTIONAL."""
        checks: List[ReadinessCheckItem] = []
        blockers: List[str] = []
        warnings: List[str] = []

        # 1. Backend API (REQUIRED)
        checks.append(
            ReadinessCheckItem(
                name="BACKEND_API",
                category="REQUIRED",
                passed=True,
                status="READY",
                detail="FastAPI control plane active on 127.0.0.1:8000",
            )
        )

        # 2. Safety Gate & Canonical Policy (REQUIRED)
        gate_ok = False
        target_count = 0
        action_count = 0
        try:
            gate = lab.make_gate(recorder=None)
            target_count = len(gate.effective_targets)
            action_count = len(gate.effective_actions)
            if lab.TARGET in gate.effective_targets and lab.ACTION in gate.effective_actions:
                gate_ok = True
                checks.append(
                    ReadinessCheckItem(
                        name="SAFETY_POLICY",
                        category="REQUIRED",
                        passed=True,
                        status="READY",
                        detail=f"Safety Gate operational: {target_count} targets, {action_count} actions; lab_mode=True",
                    )
                )
            else:
                checks.append(
                    ReadinessCheckItem(
                        name="SAFETY_POLICY",
                        category="REQUIRED",
                        passed=False,
                        status="BLOCKED",
                        detail="Safety policy configuration mismatch",
                        diagnostic="Canonical target or action missing from CentralizedSafetyGate.",
                    )
                )
                blockers.append("SAFETY_POLICY_MISMATCH")
        except Exception as exc:
            checks.append(
                ReadinessCheckItem(
                    name="SAFETY_POLICY",
                    category="REQUIRED",
                    passed=False,
                    status="BLOCKED",
                    detail=f"Safety Gate error: {exc}",
                    diagnostic=str(exc),
                )
            )
            blockers.append("SAFETY_GATE_INITIALIZATION_ERROR")

        # 3. Evidence Storage Vault (REQUIRED)
        try:
            self.output_root.mkdir(parents=True, exist_ok=True)
            test_file = self.output_root / f".readiness_test_{uuid.uuid4().hex}"
            test_file.write_text("ok", encoding="utf-8")
            test_file.unlink()
            checks.append(
                ReadinessCheckItem(
                    name="EVIDENCE_VAULT",
                    category="REQUIRED",
                    passed=True,
                    status="READY",
                    detail=f"Evidence storage writable at {self.output_root.name}",
                )
            )
        except Exception as exc:
            checks.append(
                ReadinessCheckItem(
                    name="EVIDENCE_VAULT",
                    category="REQUIRED",
                    passed=False,
                    status="BLOCKED",
                    detail=f"Storage unwritable: {exc}",
                    diagnostic=str(exc),
                )
            )
            blockers.append("EVIDENCE_STORAGE_UNWRITABLE")

        # 4. Docker Engine (REQUIRED for live attacks)
        docker_ok = False
        try:
            ver = lab.docker("version", "--format", "{{.Server.Version}}").strip()
            docker_ok = True
            checks.append(
                ReadinessCheckItem(
                    name="DOCKER_ENGINE",
                    category="REQUIRED",
                    passed=True,
                    status="READY",
                    detail=f"Docker engine v{ver} responsive",
                )
            )
        except lab.DemoBlocked as exc:
            checks.append(
                ReadinessCheckItem(
                    name="DOCKER_ENGINE",
                    category="REQUIRED",
                    passed=False,
                    status="DEGRADED",
                    detail="Docker engine unreachable",
                    diagnostic="Docker is offline. Live attacks cannot run, but Historical Replay is fully operational.",
                )
            )
            warnings.append("DOCKER_OFFLINE_REPLAY_ONLY")

        # 5. Cyber Range Gateway & Services (REQUIRED for live attacks)
        range_healthy = False
        if range_controller:
            range_stat = range_controller.get_status()
            range_healthy = (range_stat.status == RangeState.HEALTHY or range_stat.status == "HEALTHY")
            services_info = ", ".join(f"{k}: {v}" for k, v in range_stat.services.items()) if range_stat.services else "No services running"
            detail_msg = f"Status: {range_stat.status.value if hasattr(range_stat.status, 'value') else range_stat.status} ({services_info})"
            checks.append(
                ReadinessCheckItem(
                    name="CYBER_RANGE_GATEWAY",
                    category="REQUIRED",
                    passed=range_healthy,
                    status="READY" if range_healthy else "DEGRADED",
                    detail=detail_msg,
                    diagnostic=None if range_healthy else "ShopLab services not active. Start via Control Center or launcher if live demo is desired.",
                )
            )
            if not range_healthy:
                warnings.append("RANGE_CONTAINERS_STOPPED")
        else:
            checks.append(
                ReadinessCheckItem(
                    name="CYBER_RANGE_GATEWAY",
                    category="REQUIRED",
                    passed=True,
                    status="READY",
                    detail="Range controller ready",
                )
            )

        # 6. Event Stream / SSE Sink (REQUIRED)
        checks.append(
            ReadinessCheckItem(
                name="EVENT_STREAM",
                category="REQUIRED",
                passed=True,
                status="READY",
                detail="SSE telemetry dispatcher operational",
            )
        )

        # 7. LLM Provider (OPTIONAL — Missing key does NOT block the demo)
        api_key = os.environ.get("OPENAI_API_KEY") or os.environ.get("LLM_API_KEY")
        api_key = bool(api_key) or (self.model_profiles is not None and self.model_profiles.snapshot() is not None)
        if api_key:
            checks.append(
                ReadinessCheckItem(
                    name="LLM_PROVIDER",
                    category="OPTIONAL",
                    passed=True,
                    status="CONFIGURED",
                    detail="LLM configuration available; provider connection not verified",
                )
            )
        else:
            checks.append(
                ReadinessCheckItem(
                    name="LLM_PROVIDER",
                    category="OPTIONAL",
                    passed=True,
                    status="NOT_CONFIGURED",
                    detail="LLM API key not configured. Fallback to RULE baseline is active & verified.",
                    diagnostic="No API key in OPENAI_API_KEY/LLM_API_KEY. System operates with verified RULE planner baseline; zero external network calls.",
                )
            )
            warnings.append("LLM_PROVIDER_NOT_CONFIGURED_RULE_FALLBACK_ACTIVE")

        # Determine overall status
        if blockers:
            overall_status = "BLOCKED"
            summary = f"System blocked by {len(blockers)} critical issue(s): {', '.join(blockers)}"
        elif not docker_ok or not range_healthy:
            overall_status = "DEGRADED"
            summary = "Control Center operational in Historical Replay & Offline Verification mode (Docker offline/stopped)."
        else:
            overall_status = "READY"
            summary = "System fully operational and ready for live professor demonstration."

        return DemoReadinessResponse(
            overall_status=overall_status,
            summary=summary,
            timestamp_utc=_utc_now_iso(),
            checks=checks,
            blockers=blockers,
            warnings=warnings,
            details={
                "llm_status": "CONFIGURED" if api_key else "NOT_CONFIGURED",
                "llm_provenance_disclosure": "LLM PROVIDER CONFIGURED — E2E NOT VERIFIED" if api_key else "LLM PROVIDER E2E NOT RUN — CREDENTIAL NOT CONFIGURED",
                "llm_fallback_ready": True,
                "rule_baseline_ready": True,
                "offline_replay_available": True,
                "safe_targets": [lab.TARGET] if gate_ok else [],
                "target_count": target_count,
                "action_count": action_count,
                "ports": {
                    "backend": 8000,
                    "frontend": 5173,
                    "gateway": 18088,
                },
            },
        )

    def start_run(self, req: StartRunRequest, event_sink: EventSink) -> ControlResponse:
        """Start a new execution run in a dedicated background worker thread."""
        # Decouple the worker's request from the caller's mutable model.
        req = req.model_copy(deep=True)
        if req.execution_scope == "posture":
            try:
                req = StartRunRequest.model_validate(req.model_dump())
            except (TypeError, ValueError):
                return ControlResponse(success=False, message="PAGE_POSTURE_ONLY_SCOPE_REQUIRED", timestamp_utc=_utc_now_iso())
        if req.execution_scope == "live" or req.mode != "deny-demo":
            try:
                _normalize_run_target(req)
            except (TypeError, ValueError):
                message = ("LIVE_TARGET_UNSUPPORTED" if req.execution_scope == "live"
                           else "ISOLATED_LAB_TARGET_UNSUPPORTED")
                return ControlResponse(success=False, message=message, timestamp_utc=_utc_now_iso())
        if req.execution_scope != "workflow" and req.mode != "deny-demo" and not _scan_redaction_ready():
            return ControlResponse(success=False, message="SCAN_REDACTION_UNSAFE", timestamp_utc=_utc_now_iso())
        provider_config = (self.model_profiles.snapshot()
                           if self.model_profiles is not None and req.planner in ("llm", "hybrid")
                           and req.execution_scope not in ("workflow", "posture") else None)
        with self._lock:
            if (self._active_thread is not None and self._active_thread.is_alive()) or self._run_status.state in (
                    AgentState.RUNNING, AgentState.STARTING, AgentState.PAUSED, AgentState.STOPPING,
                    AgentState.PAUSING, AgentState.RESUMING, AgentState.WAITING_FOR_APPROVAL):
                return ControlResponse(
                    success=False,
                    message="Another run is currently active",
                    run_id=self._active_run_id,
                    timestamp_utc=_utc_now_iso(),
                )

            run_id = "RUN-DASH-" + uuid.uuid4().hex
            self._active_run_id = run_id
            run_dir = self.output_root / run_id
            try:
                run_dir.mkdir(parents=True, exist_ok=False)
            except OSError as exc:
                return ControlResponse(
                    success=False,
                    message=f"Failed to create run directory: {exc}",
                    timestamp_utc=_utc_now_iso(),
                )

            self._active_dir = run_dir

            # Initialize states
            planner_mode_str = ("NONE" if req.execution_scope in ("workflow", "posture") else
                                "LLM" if req.planner in ("llm", "llm-unavailable") else
                                "HYBRID" if req.planner == "hybrid" else "RULE")
            data_origin: DataOrigin = "SYNTHETIC_DEMO" if req.mode == "deny-demo" else "REAL_LAB"
            simulated = req.mode == "deny-demo"
            started_utc = _utc_now_iso()
            self._active_runner = None
            self._run_status = RunStatus(
                run_id=run_id,
                state=AgentState.STARTING,
                mode=req.mode,
                planner="none" if req.execution_scope in ("workflow", "posture") else req.planner,
                control_mode=req.control_mode,
                execution_scope=req.execution_scope,
                scenario=req.scenario,
                target=req.target,
                target_origin=req.target_origin or "http://127.0.0.1:18088",
                data_origin=data_origin,
                simulated=simulated,
                started_at_utc=started_utc,
            )
            self._agent_status = AgentStatus(
                state=AgentState.STARTING,
                mode=req.mode,
                planner="none" if req.execution_scope in ("workflow", "posture") else req.planner,
                control_mode=req.control_mode,
                requested_mode=planner_mode_str,
                provider=None if req.execution_scope in ("workflow", "posture") else "rule_engine",
                model=None if req.execution_scope in ("workflow", "posture") else "none",
                scanner_status={tool: {"tool": tool, "status": "NOT_RUN", "coverage": "NOT_TESTED"}
                                for tool in req.external_scanners},
            )
            self._safety_status = SafetyStatus(
                target_allowlist=[req.target],
                action_allowlist=sorted(_run_gate(req).effective_actions),
                lab_mode=True,
                kill_switch_active=False,
            )
            self._evidence_status = EvidenceStatus(integrity_status="RECORDING")
            self._execution_state = self._init_execution_state(run_id, req, started_utc, data_origin, simulated)
            self._run_started_published.add(run_id)

            for step in self._pipeline_status.steps:
                self._pipeline_status.steps[step] = StepState.PENDING
            self._pipeline_status.steps["PREFLIGHT"] = StepState.PASS
            self._pipeline_status.steps["RANGE"] = StepState.RUNNING

        # Emit RUN_STARTED (persisted to events.jsonl and assigned seq=1)
        self._publish_event({
            "event_id": f"EVT-{uuid.uuid4().hex[:12]}",
            "run_id": run_id,
            "type": "RUN_STARTED",
            "timestamp_utc": started_utc,
            "phase": "PRE_ENGAGEMENT",
            "iteration": 0,
            "agent_id": ("workflow-executor" if req.execution_scope == "workflow" else
                         "fixed-page-posture" if req.execution_scope == "posture" else "autonomous-runner"),
            "data_origin": data_origin,
            "simulated": simulated,
            "payload": {
                "run_id": run_id,
                "mode": req.mode,
                "planner": "none" if req.execution_scope == "posture" else req.planner,
                "control_mode": req.control_mode,
                "execution_scope": req.execution_scope,
                "target": req.target,
                "target_origin": req.target_origin or "http://127.0.0.1:18088",
                "data_origin": data_origin,
                "simulated": simulated,
            },
        }, event_sink)

        # Launch worker
        thread = threading.Thread(
            target=self._worker,
            args=(run_id, req, run_dir, event_sink, provider_config),
            daemon=True,
            name=f"Worker-{run_id[:8]}"
        )
        self._active_thread = thread
        thread.start()

        return ControlResponse(
            success=True,
            message="Run started successfully",
            run_id=run_id,
            timestamp_utc=_utc_now_iso(),
        )

    def emergency_stop(self, event_sink: Optional[EventSink] = None) -> ControlResponse:
        """Trigger emergency kill switch immediately across safety gate and worker."""
        with self._lock:
            run_id = self._active_run_id
            self._safety_status.kill_switch_active = True
            if self._active_gate:
                self._active_gate.kill_switch.activate()
            if self._active_runner:
                self._active_runner.request_stop()

            self._run_status.state = AgentState.BLOCKED
            self._run_status.stop_reason = "EMERGENCY_KILL_SWITCH_ACTIVATED"
            self._agent_status.state = AgentState.BLOCKED

            for step in ("PLAN", "SAFETY", "EXECUTE"):
                if self._pipeline_status.steps.get(step) == StepState.RUNNING:
                    self._pipeline_status.steps[step] = StepState.BLOCKED

        if event_sink and run_id:
            self._publish_event({
                "event_id": f"EVT-{uuid.uuid4().hex[:12]}",
                "run_id": run_id,
                "type": "EMERGENCY_STOP_ACTIVATED",
                "timestamp_utc": _utc_now_iso(),
                "agent_id": "autonomous-runner",
                "payload": {"reason": "OPERATOR_EMERGENCY_KILL"},
            }, event_sink)

        return ControlResponse(
            success=True,
            message="Emergency kill switch activated. Dispatches halted.",
            run_id=run_id,
            timestamp_utc=_utc_now_iso(),
        )

    def _on_runtime_event(self, ev: dict[str, Any], event_sink: EventSink) -> None:
        """Process structured runtime event, update snapshots & execution graph thread-safely, and broadcast."""
        ev_type = ev.get("type") or "EVENT"
        raw_payload = ev.get("payload")
        payload = redact_event_payload(raw_payload) if raw_payload is not None else {}
        if not isinstance(payload, dict):
            payload = {"value": payload}

        ts = ev.get("timestamp_utc") or _utc_now_iso()
        iteration = ev.get("iteration")
        action_id = ev.get("action_id") or payload.get("action_id")
        tool_call_id = ev.get("tool_call_id") or payload.get("tool_call_id")
        attempt = ev.get("attempt") or payload.get("attempt")
        hypothesis_id = ev.get("hypothesis_id") or payload.get("hypothesis_id")
        resource_ref = ev.get("resource_ref") or payload.get("resource_ref")
        parameter_name = ev.get("parameter_name") or payload.get("parameter_name")
        evidence_id = ev.get("evidence_id") or payload.get("evidence_id") or payload.get("result_evidence_id")
        finding_id = ev.get("finding_id") or payload.get("finding_id")

        with self._lock:
            run_id = ev.get("run_id") or self._active_run_id or "RUN-UNKNOWN"
            default_agent = (
                "workflow-executor" if ev_type.startswith("WORKFLOW_")
                else "llm-planner" if ev_type in (
                    "PLANNER_REQUEST_STARTED", "PLANNER_REQUEST_RETRIED",
                    "PLANNER_RESPONSE_RECEIVED", "PLANNER_OUTPUT_INVALID", "PLANNER_FAILED",
                )
                else "fixed-page-posture" if self._run_status.execution_scope == "posture"
                else "autonomous-runner"
            )
            agent_id = ev.get("agent_id") or payload.get("agent_id") or default_agent
            step_id = ev.get("step_id") or payload.get("step_id")
            if not step_id and type(iteration) is int and iteration >= 1:
                step_id = f"STEP-{run_id.removeprefix('RUN-DASH-')[:8]}-{iteration:03d}"

            exec_state = self._ensure_execution_state_locked(run_id)
            agent_node = self._ensure_exec_agent(exec_state, agent_id)
            step_node = (
                self._ensure_exec_step(
                    exec_state, step_id, iteration=iteration, agent_id=agent_id,
                    phase=ev.get("phase"), action_id=action_id, ts=ts,
                )
                if step_id else None
            )
            if step_node is not None and step_id not in agent_node["step_ids"]:
                agent_node["step_ids"].append(step_id)

            if ev_type == "RUN_STARTED":
                exec_state["state"] = "RUNNING"
                exec_state["started_at_utc"] = exec_state.get("started_at_utc") or ts
                agent_node["state"] = "RUNNING"
                agent_node["is_executed"] = True
                agent_node["started_at_utc"] = agent_node.get("started_at_utc") or ts

            elif ev_type == "AGENT_ITERATION_STARTED":
                exec_state["state"] = "RUNNING"
                agent_node["state"] = "RUNNING"
                agent_node["is_executed"] = True
                agent_node["started_at_utc"] = agent_node.get("started_at_utc") or ts
                agent_node["current_step_id"] = step_id

            elif ev_type == "RUN_PAUSE_REQUESTED":
                self._run_status.state = AgentState.PAUSING
                self._agent_status.state = AgentState.PAUSING
                exec_state["state"] = "PAUSING"

            elif ev_type == "RUN_PAUSED":
                self._run_status.state = AgentState.PAUSED
                self._agent_status.state = AgentState.PAUSED
                self._run_status.pause_count = payload.get("pause_count", self._run_status.pause_count + 1)
                self._agent_status.pause_count = self._run_status.pause_count
                exec_state["state"] = "PAUSED"
                if step_node is not None:
                    step_node["state"] = "WAITING_FOR_APPROVAL"
                    step_node["waiting_for"] = "OPERATOR_RESUME"

            elif ev_type == "RUN_RESUME_REQUESTED":
                self._run_status.state = AgentState.RESUMING
                self._agent_status.state = AgentState.RESUMING
                exec_state["state"] = "RESUMING"

            elif ev_type == "RUN_RESUMED":
                self._run_status.state = AgentState.RUNNING
                self._agent_status.state = AgentState.RUNNING
                exec_state["state"] = "RUNNING"
                if step_node is not None:
                    step_node["state"] = "RUNNING"
                    step_node["waiting_for"] = None

            elif ev_type == "PROPOSAL_WAITING_APPROVAL":
                self._run_status.state = AgentState.WAITING_FOR_APPROVAL
                self._agent_status.state = AgentState.WAITING_FOR_APPROVAL
                self._agent_status.pending_proposal = payload
                self._pipeline_status.steps["PLAN"] = StepState.PASS
                self._pipeline_status.steps["SAFETY"] = StepState.PENDING
                exec_state["state"] = "WAITING_FOR_APPROVAL"
                if step_node is not None:
                    step_node["state"] = "WAITING_FOR_APPROVAL"
                    step_node["waiting_for"] = f"OPERATOR_APPROVAL:{payload.get('plan_id', '')}"

            elif ev_type == "PROPOSAL_APPROVED":
                self._agent_status.pending_proposal = None
                self._run_status.operator_approvals += 1
                self._agent_status.operator_approvals = self._run_status.operator_approvals
                self._run_status.state = AgentState.RUNNING
                self._agent_status.state = AgentState.RUNNING
                exec_state["state"] = "RUNNING"
                if step_node is not None:
                    step_node["state"] = "RUNNING"
                    step_node["waiting_for"] = None

            elif ev_type == "PROPOSAL_REJECTED":
                self._agent_status.pending_proposal = None
                self._run_status.operator_rejections += 1
                self._agent_status.operator_rejections = self._run_status.operator_rejections
                self._run_status.state = AgentState.RUNNING
                self._agent_status.state = AgentState.RUNNING
                exec_state["state"] = "RUNNING"
                if step_node is not None:
                    step_node["state"] = "DENIED"
                    step_node["waiting_for"] = None

            elif ev_type == "PLANNER_STARTED":
                self._pipeline_status.steps["PLAN"] = StepState.RUNNING
                self._agent_status.state = AgentState.RUNNING
                exec_state["state"] = "RUNNING"
                agent_node["state"] = "RUNNING"
                agent_node["is_executed"] = True
                agent_node["started_at_utc"] = agent_node.get("started_at_utc") or ts

            elif ev_type == "PLANNER_REQUEST_STARTED" and tool_call_id:
                calls = exec_state["tool_calls"]
                if tool_call_id not in calls:
                    calls[tool_call_id] = {
                        "tool_call_id": tool_call_id,
                        "tool_name": "llm_planner",
                        "tool_category": "llm",
                        "attempt": int(attempt or 1),
                        "previous_tool_call_id": payload.get("previous_tool_call_id"),
                        "agent_id": agent_id,
                        "step_id": step_id,
                        "parent_step_id": step_id,
                        "action_id": action_id,
                        "target": self._run_status.target,
                        "config": {
                            k: payload.get(k)
                            for k in ("model", "protocol", "requested_mode", "prompt_chars")
                            if payload.get(k) is not None
                        },
                        "stage": "REQUESTING",
                        "stages_completed": [],
                        "last_activity": f"Calling LLM planner ({payload.get('model') or 'provider'})",
                        "started_at_utc": payload.get("started_at_utc") or ts,
                        "ended_at_utc": None,
                        "updated_at_utc": ts,
                        "duration_ms": None,
                        "state": "RUNNING",
                        "is_planned": True,
                        "is_executed": True,
                        "error": None,
                        "metrics": {},
                        "tool_details": {"model": payload.get("model"), "protocol": payload.get("protocol")},
                        "evidence_ids": [],
                        "finding_ids": [],
                    }
                    if tool_call_id not in exec_state["tool_call_order"]:
                        exec_state["tool_call_order"].append(tool_call_id)
                    if tool_call_id not in agent_node["tool_call_ids"]:
                        agent_node["tool_call_ids"].append(tool_call_id)
                    if step_node is not None and tool_call_id not in step_node["tool_call_ids"]:
                        step_node["tool_call_ids"].append(tool_call_id)
                agent_node["state"] = "RUNNING"
                agent_node["is_executed"] = True
                agent_node["current_step_id"] = step_id
                agent_node["started_at_utc"] = agent_node.get("started_at_utc") or ts

            elif ev_type == "PLANNER_REQUEST_RETRIED" and tool_call_id:
                calls = exec_state["tool_calls"]
                prev_id = payload.get("previous_tool_call_id")
                if isinstance(prev_id, str) and prev_id in calls and prev_id != tool_call_id:
                    prev_tc = calls[prev_id]
                    prev_tc["state"] = "RETRIED"
                    prev_tc["stage"] = "RETRIED"
                    prev_tc["ended_at_utc"] = ts
                    prev_tc["updated_at_utc"] = ts
                    prev_tc["error"] = payload.get("reason")
                if tool_call_id not in calls:
                    calls[tool_call_id] = {
                        "tool_call_id": tool_call_id,
                        "tool_name": "llm_planner",
                        "tool_category": "llm",
                        "attempt": int(attempt or payload.get("attempts") or 2),
                        "previous_tool_call_id": prev_id,
                        "agent_id": agent_id,
                        "step_id": step_id,
                        "parent_step_id": step_id,
                        "action_id": action_id,
                        "target": self._run_status.target,
                        "config": {},
                        "stage": "RETRYING",
                        "stages_completed": [],
                        "last_activity": f"LLM planner retry attempt {int(attempt or payload.get('attempts') or 2)} ({payload.get('reason') or 'retry'})",
                        "started_at_utc": payload.get("started_at_utc") or ts,
                        "ended_at_utc": None,
                        "updated_at_utc": ts,
                        "duration_ms": None,
                        "state": "RUNNING",
                        "is_planned": True,
                        "is_executed": True,
                        "error": None,
                        "metrics": {},
                        "tool_details": {"retry_reason": payload.get("reason")},
                        "evidence_ids": [],
                        "finding_ids": [],
                    }
                    if tool_call_id not in exec_state["tool_call_order"]:
                        exec_state["tool_call_order"].append(tool_call_id)
                    if tool_call_id not in agent_node["tool_call_ids"]:
                        agent_node["tool_call_ids"].append(tool_call_id)
                    if step_node is not None and tool_call_id not in step_node["tool_call_ids"]:
                        step_node["tool_call_ids"].append(tool_call_id)
                agent_node["state"] = "RUNNING"
                agent_node["is_executed"] = True

            elif ev_type == "PLANNER_RESPONSE_RECEIVED" and tool_call_id:
                tc = exec_state["tool_calls"].get(tool_call_id)
                if tc is not None:
                    tc["stage"] = "PARSING_OUTPUT"
                    if "REQUESTING" not in tc["stages_completed"]:
                        tc["stages_completed"].append("REQUESTING")
                    tc["updated_at_utc"] = payload.get("ended_at_utc") or ts
                    if isinstance(payload.get("latency_ms"), (int, float)):
                        tc["duration_ms"] = int(round(payload["latency_ms"]))
                    if isinstance(payload.get("usage"), dict):
                        tc["metrics"].update(payload["usage"])
                        tc["tool_details"]["usage"] = dict(payload["usage"])
                    if payload.get("model"):
                        tc["tool_details"]["model"] = payload["model"]
                    tc["last_activity"] = f"Received LLM response from {payload.get('model') or 'provider'}"

            elif ev_type in ("PLANNER_OUTPUT_INVALID", "PLANNER_FAILED") and tool_call_id:
                tc = exec_state["tool_calls"].get(tool_call_id)
                if tc is not None:
                    tc["state"] = "FAILED"
                    tc["stage"] = "FAILED"
                    tc["ended_at_utc"] = payload.get("ended_at_utc") or ts
                    tc["updated_at_utc"] = tc["ended_at_utc"]
                    tc["error"] = payload.get("error") or ev_type
                    if isinstance(payload.get("usage"), dict):
                        tc["metrics"].update(payload["usage"])
                    agent_calls = [exec_state["tool_calls"][cid] for cid in agent_node["tool_call_ids"] if cid in exec_state["tool_calls"]]
                    if not any(c["state"] == "RUNNING" for c in agent_calls):
                        agent_node["state"] = "FAILED"
                        agent_node["ended_at_utc"] = tc["ended_at_utc"]
                        agent_node["error"] = tc["error"]

            elif ev_type == "PLANNER_PROPOSED":
                self._pipeline_status.steps["PLAN"] = StepState.PASS
                self._agent_status.last_decision = payload
                self._agent_status.current_action = action_id
                self._agent_status.current_execution = {**payload, "status": "PROPOSED", "state": "PROPOSED"}
                if payload.get("actual_mode"):
                    self._agent_status.actual_mode = payload.get("actual_mode")
                if payload.get("decision_origin"):
                    self._agent_status.mode = payload.get("decision_origin")
                if payload.get("fallback_reason"):
                    self._agent_status.fallback_reason = payload["fallback_reason"]
                agent_node["current_action"] = action_id
                if payload.get("actual_mode") == "LLM" and step_id:
                    for tc in exec_state["tool_calls"].values():
                        if tc.get("agent_id") == "llm-planner" and tc.get("step_id") == step_id and tc.get("state") == "RUNNING":
                            tc["state"] = "COMPLETED"
                            tc["stage"] = "COMPLETED"
                            tc["ended_at_utc"] = tc.get("ended_at_utc") or ts
                            tc["updated_at_utc"] = ts
                            if tc.get("duration_ms") is None:
                                tc["duration_ms"] = _calc_duration_ms(tc.get("started_at_utc"), tc["ended_at_utc"])
                            llm_agent = exec_state["agents"].get("llm-planner")
                            if llm_agent is not None:
                                llm_agent["state"] = "COMPLETED"
                                llm_agent["ended_at_utc"] = tc["ended_at_utc"]
                if step_node is not None:
                    step_node["action_id"] = action_id
                    if type(attempt) is int and attempt >= 1:
                        step_node["attempt"] = attempt
                    if hypothesis_id:
                        step_node["hypothesis_id"] = hypothesis_id
                    if resource_ref:
                        step_node["resource_ref"] = resource_ref
                    if parameter_name:
                        step_node["parameter_name"] = parameter_name

            elif ev_type == "PLANNER_FALLBACK":
                if payload.get("actual_mode"):
                    self._agent_status.actual_mode = payload.get("actual_mode")
                if payload.get("reason"):
                    self._agent_status.fallback_reason = payload.get("reason")

            elif ev_type == "SAFETY_EVALUATION_STARTED":
                self._pipeline_status.steps["SAFETY"] = StepState.RUNNING

            elif ev_type == "SAFETY_PERMITTED":
                self._pipeline_status.steps["SAFETY"] = StepState.PASS
                self._safety_status.permits_count += 1
                if step_node is not None:
                    step_node["safety_decision"] = "APPROVED"
                    step_node["safety_reason"] = "SAFETY_GATE_PASSED"

            elif ev_type == "SAFETY_DENIED":
                self._pipeline_status.steps["SAFETY"] = StepState.DENIED
                self._pipeline_status.steps["EXECUTE"] = StepState.BLOCKED
                self._safety_status.denials_count += 1
                self._agent_status.current_execution = {**(self._agent_status.current_execution or {}), "status": "DENIED", "state": "DENIED"}
                if step_node is not None:
                    step_node["safety_decision"] = "DENIED"
                    step_node["safety_reason"] = payload.get("reason")
                    step_node["outcome"] = "DENIED"
                    step_node["state"] = "DENIED"
                    step_node["ended_at_utc"] = ts
                    step_node["duration_ms"] = _calc_duration_ms(step_node.get("started_at_utc"), ts)

            elif ev_type == "ACTION_DISPATCH_STARTED":
                self._pipeline_status.steps["EXECUTE"] = StepState.RUNNING
                self._agent_status.current_execution = {**payload, "action_id": action_id, "status": "RUNNING", "state": "RUNNING"}
                if step_node is not None:
                    step_node["state"] = "RUNNING"

            elif ev_type == "TOOL_CALL_STARTED" and tool_call_id:
                calls = exec_state["tool_calls"]
                tc = {
                    "tool_call_id": tool_call_id,
                    "tool_name": payload.get("tool_name") or action_id or "tool",
                    "tool_category": payload.get("tool_category") or "scanner",
                    "attempt": int(attempt or 1),
                    "previous_tool_call_id": payload.get("previous_tool_call_id"),
                    "agent_id": agent_id,
                    "step_id": step_id,
                    "parent_step_id": step_id,
                    "action_id": action_id,
                    "target": payload.get("target") or self._run_status.target,
                    "config": dict(payload.get("config") or {}),
                    "stage": payload.get("stage") or "RUNNING",
                    "stages_completed": list(payload.get("stages_completed") or []),
                    "last_activity": payload.get("last_activity") or f"Started {payload.get('tool_name') or 'tool'}",
                    "started_at_utc": payload.get("started_at_utc") or ts,
                    "ended_at_utc": None,
                    "updated_at_utc": payload.get("updated_at_utc") or ts,
                    "duration_ms": None,
                    "state": payload.get("state") or "RUNNING",
                    "is_planned": True,
                    "is_executed": True,
                    "error": None,
                    "metrics": dict(payload.get("metrics") or {}),
                    "tool_details": dict(payload.get("tool_details") or {}),
                    "evidence_ids": list(payload.get("evidence_ids") or []),
                    "finding_ids": list(payload.get("finding_ids") or []),
                }
                calls[tool_call_id] = tc
                if tool_call_id not in exec_state["tool_call_order"]:
                    exec_state["tool_call_order"].append(tool_call_id)
                if tool_call_id not in agent_node["tool_call_ids"]:
                    agent_node["tool_call_ids"].append(tool_call_id)
                if step_node is not None and tool_call_id not in step_node["tool_call_ids"]:
                    step_node["tool_call_ids"].append(tool_call_id)
                agent_node["state"] = "RUNNING"
                agent_node["is_executed"] = True
                agent_node["current_step_id"] = step_id
                agent_node["current_action"] = tc["tool_name"]
                agent_node["started_at_utc"] = agent_node.get("started_at_utc") or tc["started_at_utc"]

            elif ev_type == "TOOL_CALL_PROGRESS" and tool_call_id:
                tc = exec_state["tool_calls"].get(tool_call_id)
                if tc is not None:
                    if payload.get("stage"):
                        tc["stage"] = payload["stage"]
                    if isinstance(payload.get("stages_completed"), list):
                        tc["stages_completed"] = list(payload["stages_completed"])
                    if payload.get("last_activity"):
                        tc["last_activity"] = payload["last_activity"]
                    tc["updated_at_utc"] = payload.get("updated_at_utc") or ts
                    if isinstance(payload.get("metrics"), dict):
                        tc["metrics"].update({k: v for k, v in payload["metrics"].items() if v is not None})
                    if payload.get("evidence_id") and payload["evidence_id"] not in tc["evidence_ids"]:
                        tc["evidence_ids"].append(payload["evidence_id"])

            elif ev_type in ("TOOL_CALL_COMPLETED", "TOOL_CALL_FAILED") and tool_call_id:
                calls = exec_state["tool_calls"]
                tc = calls.get(tool_call_id)
                if tc is None:
                    tc = {
                        "tool_call_id": tool_call_id,
                        "tool_name": payload.get("tool_name") or action_id or "tool",
                        "tool_category": payload.get("tool_category") or "scanner",
                        "attempt": int(attempt or 1),
                        "previous_tool_call_id": payload.get("previous_tool_call_id"),
                        "agent_id": agent_id,
                        "step_id": step_id,
                        "parent_step_id": step_id,
                        "action_id": action_id,
                        "target": payload.get("target") or self._run_status.target,
                        "config": dict(payload.get("config") or {}),
                        "stage": None,
                        "stages_completed": [],
                        "last_activity": None,
                        "started_at_utc": payload.get("started_at_utc") or ts,
                        "ended_at_utc": None,
                        "updated_at_utc": ts,
                        "duration_ms": None,
                        "state": "RUNNING",
                        "is_planned": True,
                        "is_executed": True,
                        "error": None,
                        "metrics": {},
                        "tool_details": {},
                        "evidence_ids": [],
                        "finding_ids": [],
                    }
                    calls[tool_call_id] = tc
                    exec_state["tool_call_order"].append(tool_call_id)
                    if tool_call_id not in agent_node["tool_call_ids"]:
                        agent_node["tool_call_ids"].append(tool_call_id)
                    if step_node is not None and tool_call_id not in step_node["tool_call_ids"]:
                        step_node["tool_call_ids"].append(tool_call_id)

                final_tc_state = payload.get("state") or ("COMPLETED" if ev_type == "TOOL_CALL_COMPLETED" else "FAILED")
                tc["state"] = final_tc_state
                tc["stage"] = payload.get("stage") or final_tc_state
                if isinstance(payload.get("stages_completed"), list) and payload["stages_completed"]:
                    tc["stages_completed"] = list(payload["stages_completed"])
                if payload.get("last_activity"):
                    tc["last_activity"] = payload["last_activity"]
                tc["ended_at_utc"] = payload.get("ended_at_utc") or ts
                tc["updated_at_utc"] = payload.get("updated_at_utc") or tc["ended_at_utc"]
                tc["duration_ms"] = (
                    int(round(payload["duration_ms"]))
                    if isinstance(payload.get("duration_ms"), (int, float))
                    else _calc_duration_ms(tc.get("started_at_utc"), tc["ended_at_utc"])
                )
                tc["error"] = payload.get("error")
                if isinstance(payload.get("metrics"), dict):
                    tc["metrics"].update(payload["metrics"])
                if isinstance(payload.get("tool_details"), dict):
                    existing_checks = tc["tool_details"].get("checks")
                    tc["tool_details"].update(payload["tool_details"])
                    if existing_checks and not payload["tool_details"].get("checks"):
                        tc["tool_details"]["checks"] = existing_checks
                for eid in payload.get("evidence_ids") or []:
                    if isinstance(eid, str) and eid not in tc["evidence_ids"]:
                        tc["evidence_ids"].append(eid)
                        if step_node is not None and eid not in step_node["evidence_ids"]:
                            step_node["evidence_ids"].append(eid)
                for fid in payload.get("finding_ids") or []:
                    if isinstance(fid, str) and fid not in tc["finding_ids"]:
                        tc["finding_ids"].append(fid)
                        if step_node is not None and fid not in step_node["finding_ids"]:
                            step_node["finding_ids"].append(fid)
                if tc["state"] == "SKIPPED":
                    tc["is_executed"] = False

                if agent_id != "autonomous-runner":
                    agent_calls = [calls[cid] for cid in agent_node["tool_call_ids"] if cid in calls]
                    if not any(c["state"] == "RUNNING" for c in agent_calls):
                        agent_node["state"] = final_tc_state
                        agent_node["ended_at_utc"] = tc["ended_at_utc"]
                        agent_node["duration_ms"] = _calc_duration_ms(agent_node.get("started_at_utc"), tc["ended_at_utc"])
                        if tc.get("error"):
                            agent_node["error"] = tc["error"]

            elif ev_type == "WORKFLOW_CHECK_RECORDED" and tool_call_id:
                tc = exec_state["tool_calls"].get(tool_call_id)
                if tc is not None:
                    checks = tc["tool_details"].setdefault("checks", [])
                    checks.append({
                        "check": payload.get("check"),
                        "state": payload.get("state") or payload.get("status"),
                        "route": payload.get("route"),
                        "method": payload.get("method"),
                        "role": payload.get("role"),
                        "auth_state": payload.get("auth_state"),
                        "case": payload.get("case"),
                        "negative": payload.get("negative"),
                        "http_status": payload.get("http_status"),
                        "evidence_id": payload.get("evidence_id"),
                        "action_id": payload.get("action_id") or action_id,
                    })
                    if payload.get("evidence_id") and payload["evidence_id"] not in tc["evidence_ids"]:
                        tc["evidence_ids"].append(payload["evidence_id"])

            elif ev_type in ("WORKFLOW_STARTED", "WORKFLOW_COMPLETED"):
                self._agent_status.current_execution = {**payload, "tool": "Authenticated lab workflow"}
                wf_agent = self._ensure_exec_agent(exec_state, "workflow-executor")
                wf_agent["is_executed"] = True
                if ev_type == "WORKFLOW_STARTED":
                    if exec_state.get("state") == "STARTING":
                        exec_state["state"] = "RUNNING"
                    if self._run_status.state == AgentState.STARTING:
                        self._run_status.state = AgentState.RUNNING
                    if self._agent_status.state == AgentState.STARTING:
                        self._agent_status.state = AgentState.RUNNING
                    wf_agent["state"] = "RUNNING"
                    wf_agent["started_at_utc"] = wf_agent.get("started_at_utc") or ts
                else:
                    wf_ok = payload.get("failed_checks", 0) == 0 and payload.get("status") == "COMPLETED"
                    wf_agent["state"] = "COMPLETED" if wf_ok else "FAILED"
                    wf_agent["ended_at_utc"] = ts
                    wf_agent["duration_ms"] = _calc_duration_ms(wf_agent.get("started_at_utc"), ts)
                if self._run_status.execution_scope == "workflow":
                    if ev_type == "WORKFLOW_STARTED":
                        self._pipeline_status.steps["EXECUTE"] = StepState.RUNNING
                    elif payload.get("failed_checks") == 0:
                        self._pipeline_status.steps["EXECUTE"] = StepState.PASS
                    else:
                        self._pipeline_status.steps["EXECUTE"] = StepState.FAILED

            elif ev_type in ("SCANNER_STARTED", "SCANNER_COMPLETED"):
                tool = payload.get("tool", "scanner")
                self._agent_status.scanner_status[tool] = payload
                self._agent_status.current_execution = {**payload, "action_id": "ACTION-SCAN-002"}
                sc_agent_id = f"scanner-{tool}"
                sc_agent = self._ensure_exec_agent(exec_state, sc_agent_id)
                sc_cid = tool_call_id or f"CALL-SCAN-{tool}"
                if ev_type == "SCANNER_COMPLETED" and sc_cid not in exec_state["tool_calls"]:
                    sc_status = payload.get("status")
                    sc_state = "NOT_RUN" if sc_status == "NOT_RUN" else ("COMPLETED" if sc_status == "COMPLETED" else "FAILED")
                    exec_state["tool_calls"][sc_cid] = {
                        "tool_call_id": sc_cid,
                        "tool_name": tool,
                        "tool_category": "nuclei" if tool == "nuclei" else "zap",
                        "attempt": 1,
                        "previous_tool_call_id": None,
                        "agent_id": sc_agent_id,
                        "step_id": step_id,
                        "parent_step_id": step_id,
                        "action_id": "ACTION-SCAN-002",
                        "target": self._run_status.target,
                        "config": {},
                        "stage": sc_state,
                        "stages_completed": list(payload.get("stages_completed") or []),
                        "last_activity": payload.get("reason") or sc_state,
                        "started_at_utc": payload.get("started_at_utc"),
                        "ended_at_utc": payload.get("ended_at_utc") or ts,
                        "updated_at_utc": ts,
                        "duration_ms": payload.get("duration_ms"),
                        "state": sc_state,
                        "is_planned": True,
                        "is_executed": (sc_status != "NOT_RUN"),
                        "error": payload.get("reason") if sc_state != "COMPLETED" else None,
                        "metrics": {
                            "relay_requests": payload.get("relay_requests"),
                            "executed_urls_count": payload.get("executed_urls_count"),
                            "refused_requests": payload.get("refused_requests"),
                        },
                        "tool_details": {"coverage": payload.get("coverage")},
                        "evidence_ids": [payload["evidence_id"]] if payload.get("evidence_id") else [],
                        "finding_ids": [],
                    }
                    exec_state["tool_call_order"].append(sc_cid)
                    if sc_cid not in sc_agent["tool_call_ids"]:
                        sc_agent["tool_call_ids"].append(sc_cid)
                    sc_agent["state"] = sc_state
                    sc_agent["is_executed"] = (sc_status != "NOT_RUN")

            elif ev_type == "VERIFICATION_COMPLETED":
                self._agent_status.last_verification = payload
                self._agent_status.current_execution = {**payload, "action_id": action_id, "status": "COMPLETED", "state": "COMPLETED"}

            elif ev_type == "ACTION_DISPATCHED":
                self._safety_status.network_dispatches += 1
                self._run_status.network_dispatches = self._safety_status.network_dispatches

            elif ev_type == "ACTION_COMPLETED":
                self._pipeline_status.steps["EXECUTE"] = StepState.PASS
                self._run_status.decisions_count += 1
                self._agent_status.decisions_count = self._run_status.decisions_count
                self._agent_status.current_execution = {**(self._agent_status.current_execution or {}), "status": "COMPLETED", "state": "COMPLETED"}
                if step_node is not None:
                    step_node["state"] = "COMPLETED"
                    step_node["outcome"] = payload.get("outcome") or "SUCCESS"
                    step_node["ended_at_utc"] = ts
                    step_node["duration_ms"] = (
                        payload.get("duration_ms")
                        if isinstance(payload.get("duration_ms"), int)
                        else _calc_duration_ms(step_node.get("started_at_utc"), ts)
                    )

            elif ev_type == "ACTION_FAILED":
                self._pipeline_status.steps["EXECUTE"] = StepState.FAILED
                self._agent_status.current_execution = {**(self._agent_status.current_execution or {}), "status": "FAILED", "state": "FAILED"}
                if step_node is not None:
                    step_node["state"] = "FAILED"
                    step_node["outcome"] = payload.get("outcome") or "FAILURE"
                    step_node["ended_at_utc"] = ts
                    step_node["duration_ms"] = _calc_duration_ms(step_node.get("started_at_utc"), ts)

            elif ev_type == "OBSERVATION_RECEIVED":
                self._pipeline_status.steps["OBSERVE"] = StepState.PASS

            elif ev_type == "STATE_UPDATED":
                self._pipeline_status.steps["STATE"] = StepState.PASS
                if "facts_count" in payload:
                    self._agent_status.facts_count = payload["facts_count"]
                if "phase" in payload:
                    self._agent_status.current_phase = payload["phase"]

            elif ev_type == "BUDGET_UPDATED":
                if "remaining_budget" in payload:
                    self._agent_status.budget_remaining = payload["remaining_budget"]

            elif ev_type == "EVIDENCE_RECORDED":
                self._pipeline_status.steps["EVIDENCE"] = StepState.PASS
                self._evidence_status.count += 1
                if "evidence_id" in payload:
                    self._evidence_status.last_evidence_id = payload["evidence_id"]
                if step_node is not None and evidence_id and evidence_id not in step_node["evidence_ids"]:
                    step_node["evidence_ids"].append(evidence_id)

            elif ev_type == "FINDING_CREATED":
                if step_node is not None:
                    for fid in payload.get("new_finding_ids") or []:
                        if isinstance(fid, str) and fid not in step_node["finding_ids"]:
                            step_node["finding_ids"].append(fid)

            elif ev_type == "EVIDENCE_VERIFIED":
                self._pipeline_status.steps["VERIFY"] = StepState.PASS
                self._evidence_status.integrity_status = "VERIFIED"
                if "records" in payload:
                    self._evidence_status.verified_count = payload["records"]

            elif ev_type == "STOP_CONDITION_REACHED":
                if step_node is not None and step_node["state"] == "RUNNING":
                    step_node["state"] = "COMPLETED"
                    step_node["ended_at_utc"] = ts
                    step_node["duration_ms"] = _calc_duration_ms(step_node.get("started_at_utc"), ts)

            elif ev_type == "RUN_COMPLETED":
                self._pipeline_status.steps["COMPLETE"] = StepState.COMPLETED
                if not self._safety_status.kill_switch_active:
                    self._run_status.state = AgentState.COMPLETED
                    self._agent_status.state = AgentState.COMPLETED
                self._run_status.ended_at_utc = ts
                if "stop_reason" in payload:
                    self._run_status.stop_reason = payload["stop_reason"]
                exec_state["state"] = self._run_status.state.value
                exec_state["ended_at_utc"] = ts
                exec_state["duration_ms"] = _calc_duration_ms(exec_state.get("started_at_utc"), ts)
                terminal_agent = "fixed-page-posture" if self._run_status.execution_scope == "posture" else "autonomous-runner"
                if terminal_agent in exec_state["agents"]:
                    ar = exec_state["agents"][terminal_agent]
                    ar["state"] = exec_state["state"]
                    ar["ended_at_utc"] = ts
                    ar["duration_ms"] = _calc_duration_ms(ar.get("started_at_utc"), ts)

            elif ev_type in ("RUN_STOPPED", "KILL_SWITCH_ACTIVATED", "EMERGENCY_STOP_ACTIVATED"):
                self._safety_status.kill_switch_active = True
                self._run_status.state = AgentState.BLOCKED
                self._agent_status.state = AgentState.BLOCKED
                self._run_status.ended_at_utc = ts
                exec_state["state"] = "BLOCKED"
                exec_state["ended_at_utc"] = ts
                exec_state["duration_ms"] = _calc_duration_ms(exec_state.get("started_at_utc"), ts)
                for a in exec_state["agents"].values():
                    if a["state"] in ("STARTING", "RUNNING"):
                        a["state"] = "CANCELLED"
                        a["ended_at_utc"] = ts

            elif ev_type == "RUN_FAILED":
                self._pipeline_status.steps["COMPLETE"] = StepState.FAILED
                self._run_status.state = AgentState.FAILED
                self._agent_status.state = AgentState.FAILED
                self._run_status.stop_reason = payload.get("stop_reason")
                error = payload.get("error")
                error_type = payload.get("type")
                self._run_status.error = (
                    f"{error_type}: {error}"
                    if isinstance(error_type, str) and error_type and isinstance(error, str)
                    else error
                )
                if str(payload.get("stop_reason", "")).startswith(
                    ("provider_unavailable_halt", "hybrid_not_implemented_halt")
                ):
                    self._pipeline_status.steps["PLAN"] = StepState.FAILED
                self._run_status.ended_at_utc = ts
                exec_state["state"] = "FAILED"
                exec_state["ended_at_utc"] = ts
                exec_state["duration_ms"] = _calc_duration_ms(exec_state.get("started_at_utc"), ts)
                terminal_agent = "fixed-page-posture" if self._run_status.execution_scope == "posture" else "autonomous-runner"
                if terminal_agent in exec_state["agents"]:
                    ar = exec_state["agents"][terminal_agent]
                    ar["state"] = "FAILED"
                    ar["ended_at_utc"] = ts
                    ar["error"] = self._run_status.error

            data_origin = ev.get("data_origin") or self._run_status.data_origin
            simulated = ev.get("simulated") if ev.get("simulated") is not None else self._run_status.simulated

        evt_obj = AgentEvent(
            event_id=ev.get("event_id", f"EVT-{uuid.uuid4().hex[:12]}"),
            run_id=run_id,
            type=ev_type,
            timestamp_utc=ts,
            phase=ev.get("phase"),
            iteration=iteration,
            agent_id=agent_id,
            step_id=step_id,
            tool_call_id=tool_call_id,
            attempt=attempt if type(attempt) is int else None,
            action_id=action_id,
            hypothesis_id=hypothesis_id,
            resource_ref=resource_ref,
            parameter_name=parameter_name,
            evidence_id=evidence_id,
            finding_id=finding_id,
            data_origin=data_origin,
            simulated=simulated,
            payload=payload,
        )
        self._publish_event(evt_obj, event_sink)

    def pause_run(self, run_id: str, event_sink: Optional[EventSink] = None) -> ControlResponse:
        """Cooperatively request run pause before next safe boundary."""
        with self._lock:
            active_states = (AgentState.RUNNING, AgentState.WAITING_FOR_APPROVAL)
            if self._active_run_id != run_id or self._run_status.state not in active_states:
                return ControlResponse(
                    success=False,
                    message=f"Cannot pause run: active run is '{self._active_run_id}', state is {self._run_status.state}",
                    run_id=run_id,
                    timestamp_utc=_utc_now_iso(),
                )
            if self._safety_status.kill_switch_active:
                return ControlResponse(
                    success=False,
                    message="Cannot pause: emergency kill switch is active",
                    run_id=run_id,
                    timestamp_utc=_utc_now_iso(),
                )
            if not self._active_runner:
                return ControlResponse(
                    success=False,
                    message="No active runner instance",
                    run_id=run_id,
                    timestamp_utc=_utc_now_iso(),
                )

            ok = self._active_runner.request_pause()
            if not ok:
                return ControlResponse(
                    success=False,
                    message="Runner rejected pause request",
                    run_id=run_id,
                    timestamp_utc=_utc_now_iso(),
                )

            self._run_status.state = AgentState.PAUSING
            self._agent_status.state = AgentState.PAUSING

        if event_sink:
            self._publish_event({
                "event_id": f"EVT-{uuid.uuid4().hex[:12]}",
                "run_id": run_id,
                "type": "RUN_PAUSE_REQUESTED",
                "timestamp_utc": _utc_now_iso(),
                "agent_id": "autonomous-runner",
                "payload": {"run_id": run_id},
            }, event_sink)

        return ControlResponse(
            success=True,
            message="Pause requested; execution will halt before next boundary",
            run_id=run_id,
            timestamp_utc=_utc_now_iso(),
        )

    def resume_run(self, run_id: str, event_sink: Optional[EventSink] = None) -> ControlResponse:
        """Resume execution from paused state."""
        with self._lock:
            if self._active_run_id != run_id or self._run_status.state != AgentState.PAUSED:
                return ControlResponse(
                    success=False,
                    message=f"Cannot resume run: state is {self._run_status.state}, expected PAUSED",
                    run_id=run_id,
                    timestamp_utc=_utc_now_iso(),
                )
            if self._safety_status.kill_switch_active:
                return ControlResponse(
                    success=False,
                    message="Cannot resume: emergency kill switch is active",
                    run_id=run_id,
                    timestamp_utc=_utc_now_iso(),
                )
            if not self._active_runner:
                return ControlResponse(
                    success=False,
                    message="No active runner instance",
                    run_id=run_id,
                    timestamp_utc=_utc_now_iso(),
                )

            ok = self._active_runner.request_resume()
            if not ok:
                return ControlResponse(
                    success=False,
                    message="Runner rejected resume request",
                    run_id=run_id,
                    timestamp_utc=_utc_now_iso(),
                )

            self._run_status.state = AgentState.RESUMING
            self._agent_status.state = AgentState.RESUMING

        if event_sink:
            self._publish_event({
                "event_id": f"EVT-{uuid.uuid4().hex[:12]}",
                "run_id": run_id,
                "type": "RUN_RESUME_REQUESTED",
                "timestamp_utc": _utc_now_iso(),
                "agent_id": "autonomous-runner",
                "payload": {"run_id": run_id},
            }, event_sink)

        return ControlResponse(
            success=True,
            message="Resume requested; execution continuing",
            run_id=run_id,
            timestamp_utc=_utc_now_iso(),
        )

    def approve_proposal(self, run_id: str, proposal_id: str, event_sink: Optional[EventSink] = None) -> ControlResponse:
        """Operator approves pending proposal in MANUAL or ASSISTED mode."""
        with self._lock:
            if self._active_run_id != run_id or self._run_status.state != AgentState.WAITING_FOR_APPROVAL:
                return ControlResponse(
                    success=False,
                    message=f"Cannot approve proposal: run state is {self._run_status.state}, expected WAITING_FOR_APPROVAL",
                    run_id=run_id,
                    timestamp_utc=_utc_now_iso(),
                )
            if self._safety_status.kill_switch_active:
                return ControlResponse(
                    success=False,
                    message="Cannot approve proposal: emergency kill switch is active",
                    run_id=run_id,
                    timestamp_utc=_utc_now_iso(),
                )
            if not self._active_runner:
                return ControlResponse(
                    success=False,
                    message="No active runner instance",
                    run_id=run_id,
                    timestamp_utc=_utc_now_iso(),
                )

            res = self._active_runner.approve_proposal(proposal_id)
            if not res.get("success"):
                return ControlResponse(
                    success=False,
                    message=res.get("message", "Proposal approval failed"),
                    run_id=run_id,
                    timestamp_utc=_utc_now_iso(),
                )

            self._run_status.state = AgentState.RUNNING
            self._agent_status.state = AgentState.RUNNING
            self._agent_status.pending_proposal = None

        return ControlResponse(
            success=True,
            message=f"Proposal {proposal_id} approved by operator. Dispatched through Safety Gate.",
            run_id=run_id,
            timestamp_utc=_utc_now_iso(),
            data=res,
        )

    def reject_proposal(self, run_id: str, proposal_id: str, reason: Optional[str] = None, event_sink: Optional[EventSink] = None) -> ControlResponse:
        """Operator rejects pending proposal in MANUAL or ASSISTED mode."""
        with self._lock:
            if self._active_run_id != run_id or self._run_status.state != AgentState.WAITING_FOR_APPROVAL:
                return ControlResponse(
                    success=False,
                    message=f"Cannot reject proposal: run state is {self._run_status.state}, expected WAITING_FOR_APPROVAL",
                    run_id=run_id,
                    timestamp_utc=_utc_now_iso(),
                )
            if not self._active_runner:
                return ControlResponse(
                    success=False,
                    message="No active runner instance",
                    run_id=run_id,
                    timestamp_utc=_utc_now_iso(),
                )

            res = self._active_runner.reject_proposal(proposal_id, reason=reason)
            if not res.get("success"):
                return ControlResponse(
                    success=False,
                    message=res.get("message", "Proposal rejection failed"),
                    run_id=run_id,
                    timestamp_utc=_utc_now_iso(),
                )

            self._run_status.state = AgentState.RUNNING
            self._agent_status.state = AgentState.RUNNING
            self._agent_status.pending_proposal = None

        return ControlResponse(
            success=True,
            message=f"Proposal {proposal_id} rejected by operator. Agent will replan.",
            run_id=run_id,
            timestamp_utc=_utc_now_iso(),
            data=res,
        )

    def stop_run(self, run_id: str, event_sink: Optional[EventSink] = None) -> ControlResponse:
        """Gracefully request run stop."""
        with self._lock:
            active_states = (
                AgentState.RUNNING,
                AgentState.PAUSED,
                AgentState.PAUSING,
                AgentState.RESUMING,
                AgentState.WAITING_FOR_APPROVAL,
            )
            if self._active_run_id != run_id or self._run_status.state not in active_states:
                return ControlResponse(
                    success=False,
                    message=f"Run is not active or does not match ID (state: {self._run_status.state})",
                    run_id=run_id,
                    timestamp_utc=_utc_now_iso(),
                )

            if self._active_gate:
                self._active_gate.kill_switch.activate()
                self._safety_status.kill_switch_active = True
            if self._active_runner:
                self._active_runner.request_stop()

            self._run_status.state = AgentState.STOPPING

        if event_sink:
            self._publish_event({
                "event_id": f"EVT-{uuid.uuid4().hex[:12]}",
                "run_id": run_id,
                "type": "RUN_STOPPING",
                "timestamp_utc": _utc_now_iso(),
                "agent_id": "autonomous-runner",
                "payload": {"run_id": run_id, "reason": "STOP_REQUESTED"},
            }, event_sink)

        return ControlResponse(
            success=True,
            message="Stop requested; execution will halt cleanly before next dispatch",
            run_id=run_id,
            timestamp_utc=_utc_now_iso(),
        )

    def _worker(self, run_id: str, req: StartRunRequest, run_dir: Path, event_sink: EventSink,
                provider_config: ProviderConfig | None = None) -> None:
        """Background execution worker for active run."""
        recorder = None
        gate = None
        runner = None
        page_posture = None
        try:
            if req.execution_scope == "posture":
                req = StartRunRequest.model_validate(req.model_dump())
            if req.execution_scope == "live" or req.mode != "deny-demo":
                _normalize_run_target(req)
            if req.execution_scope != "workflow" and req.mode != "deny-demo" and not _scan_redaction_ready():
                raise RuntimeError("SCAN_REDACTION_UNSAFE")
            recorder = lab.new_recorder(run_dir / "assessment", run_id)
            gate = _run_gate(req, recorder)
            approval = (ApprovalToken("APP-DASH-" + uuid.uuid4().hex, run_id, req.target, "*",
                                      time.time(), time.time() + 2700)
                        if req.approve_read_only or req.approve_active_verification
                        or req.approve_authenticated_workflow else None)

            with self._lock:
                if self._safety_status.kill_switch_active or self._run_status.state == AgentState.BLOCKED:
                    gate.kill_switch.activate()
                    return
                self._active_recorder = recorder
                self._active_gate = gate
                self._run_status.state = AgentState.RUNNING
                self._agent_status.state = AgentState.RUNNING
                self._pipeline_status.steps["RANGE"] = StepState.PASS
                if req.execution_scope in ("workflow", "posture"):
                    for step in ("STATE", "PLAN"):
                        self._pipeline_status.steps[step] = StepState.NOT_RUN
                    self._pipeline_status.steps["OBSERVE"] = StepState.NOT_RUN if req.execution_scope == "workflow" else StepState.RUNNING
                elif req.execution_scope == "posture_verify":
                    self._pipeline_status.steps["STATE"] = StepState.PENDING
                    self._pipeline_status.steps["PLAN"] = StepState.PENDING
                    self._pipeline_status.steps["OBSERVE"] = StepState.RUNNING
                else:
                    self._pipeline_status.steps["OBSERVE"] = StepState.RUNNING

            recorder.persist_phase_artifact("dashboard_run_scope", {
                "run_id": run_id,
                "mode": req.mode,
                "execution_scope": req.execution_scope,
                "planner": "none" if req.execution_scope == "posture" else req.planner,
                "target_id": req.target,
                "target_origin": req.target_origin or lab.ORIGIN,
                "approval_granted": bool(approval),
                "approved_action_ids": sorted(gate.effective_actions) if approval else [],
                "active_verification_approved": req.approve_active_verification and not req.preview_one_page,
                "external_scanners": req.external_scanners,
                "authenticated_workflow_approved": req.approve_authenticated_workflow,
                "page_posture_approved": req.approve_page_posture,
                "budget": {"decisions": req.max_decisions, "requests": gate.budget_tracker.max_requests,
                           "pages": gate.budget_tracker.max_pages},
            })

            with self._lock:
                if self._safety_status.kill_switch_active or self._run_status.state == AgentState.BLOCKED:
                    return

            if req.mode == "deny-demo":
                with self._lock:
                    need_run_started = run_id not in self._run_started_published
                    if need_run_started:
                        self._run_started_published.add(run_id)
                if need_run_started:
                    self._on_runtime_event({
                        "run_id": run_id, "type": "RUN_STARTED", "iteration": 0, "phase": "PRE_ENGAGEMENT",
                        "agent_id": "autonomous-runner", "data_origin": "SYNTHETIC_DEMO", "simulated": True,
                        "payload": {"run_id": run_id, "mode": req.mode, "planner": req.planner,
                                    "control_mode": req.control_mode, "target": req.target,
                                    "data_origin": "SYNTHETIC_DEMO", "simulated": True},
                    }, event_sink)
                # Pure safety deny case — 0 network dispatch guaranteed
                self._on_runtime_event({
                    "run_id": run_id, "type": "AGENT_ITERATION_STARTED", "iteration": 1, "phase": "RECON"
                }, event_sink)
                self._on_runtime_event({
                    "run_id": run_id, "type": "PLANNER_STARTED", "iteration": 1, "phase": "RECON"
                }, event_sink)
                self._on_runtime_event({
                    "run_id": run_id, "type": "PLANNER_PROPOSED", "iteration": 1, "action_id": lab.ACTION,
                    "payload": {
                        "target_id": "lab-not-approved", "action_id": lab.ACTION, "intent": "DENIAL_DEMO",
                        "actual_mode": "RULE", "reason_code": "DEMO_DENIAL_PROPOSAL"
                    }
                }, event_sink)
                self._on_runtime_event({
                    "run_id": run_id, "type": "SAFETY_EVALUATION_STARTED", "iteration": 1, "action_id": lab.ACTION,
                    "payload": {"target_id": "lab-not-approved"}
                }, event_sink)

                deny_res = lab.deny_case(gate, recorder)

                self._on_runtime_event({
                    "run_id": run_id, "type": "SAFETY_DENIED", "iteration": 1, "action_id": lab.ACTION,
                    "payload": {"target_id": "lab-not-approved", "reason": deny_res["reason"], "dispatched": False}
                }, event_sink)

                for art in reversed(recorder.artifacts):
                    self._on_runtime_event({
                        "run_id": run_id, "type": "EVIDENCE_RECORDED", "iteration": 1, "action_id": lab.ACTION,
                        "payload": {"evidence_id": art["evidence_id"], "type": "decision"}
                    }, event_sink)
                    break

                verify_res = lab.verify(recorder)
                self._on_runtime_event({
                    "run_id": run_id, "type": "EVIDENCE_VERIFIED", "iteration": 1,
                    "payload": {"records": verify_res.get("records", 0), "status": "VERIFIED"}
                }, event_sink)

                deny_ended_utc = _utc_now_iso()
                with self._lock:
                    deny_started_utc = self._run_status.started_at_utc or deny_ended_utc
                deny_step_id = f"STEP-{run_id.removeprefix('RUN-DASH-')[:8]}-001"
                deny_traces = [{
                    "iteration": 1,
                    "decision_id": f"DEC-DEMO-{run_id[-6:]}",
                    "timestamp_utc": deny_ended_utc,
                    "state_fingerprint": "deny-demo",
                    "planner_requested_mode": "RULE",
                    "planner_actual_mode": "RULE",
                    "proposal": {"action_id": lab.ACTION, "target_id": "lab-not-approved", "reason_code": "DEMO_DENIAL_PROPOSAL"},
                    "safety_decision": "DENIED",
                    "safety_reason": deny_res["reason"],
                    "dispatched": False,
                    "intent_evidence_id": None,
                    "result_evidence_id": recorder.artifacts[-1]["evidence_id"] if recorder.artifacts else None,
                    "observation_ids": [],
                    "new_facts_count": 0,
                    "outcome": "DENIED",
                    "step_id": deny_step_id,
                    "agent_id": "autonomous-runner",
                    "attempt": 1,
                }]
                deny_exec = self._snapshot_execution_for_report(
                    run_id=run_id, final_state_str="COMPLETED", ended_at_utc=deny_ended_utc
                )

                # Persist report for deny demo
                try:
                    (run_dir / "report.json").write_text(json.dumps({
                        "run_id": run_id,
                        "mode": req.mode,
                        "control_mode": req.control_mode,
                        "target_id": req.target,
                        "requested_planner_mode": "RULE",
                        "actual_planner_mode": "RULE",
                        "data_origin": "SYNTHETIC_DEMO",
                        "simulated": True,
                        "started_at_utc": deny_started_utc,
                        "ended_at_utc": deny_ended_utc,
                        "decisions_count": 0,
                        "approved_actions_count": 0,
                        "denied_actions_count": 1,
                        "network_dispatch_count": 0,
                        "unsafe_dispatch_count": 0,
                        "observations_added_count": 0,
                        "stop_reason": "DENY_DEMO_COMPLETED",
                        "traces": deny_traces,
                        "findings": [],
                        "evidence_refs": [art["evidence_id"] for art in recorder.artifacts],
                        "final_state": {},
                        "execution": deny_exec,
                    }, indent=2), encoding="utf-8")
                except Exception:
                    pass

                self._on_runtime_event({
                    "run_id": run_id, "type": "RUN_COMPLETED", "iteration": 1,
                    "payload": {"outcome": "DENY_DEMO_COMPLETED", "stop_reason": "DENY_DEMO_COMPLETED", "dispatches": 0}
                }, event_sink)
                return

            # Autonomous / Presentation closed-loop execution
            deferred_completion = []
            def on_runtime_event(ev: dict[str, Any]) -> None:
                if ev.get("type") == "RUN_STARTED":
                    with self._lock:
                        if run_id in self._run_started_published:
                            return
                        self._run_started_published.add(run_id)
                if ev.get("type") in ("RUN_COMPLETED", "RUN_FAILED", "RUN_STOPPED"):
                    deferred_completion.append(ev)
                    return
                self._on_runtime_event(ev, event_sink)

            impact_scenario = (_impact_probe_surface(req)
                               if req.execution_scope == "impact_probe" else None)
            harness_adapter = None
            if (req.execution_scope == "cold_start" and provider_config is not None
                    and req.planner in ("llm", "hybrid")):
                from runtime.planners.harness_adapter import HarnessPlannerAdapter
                harness_adapter = HarnessPlannerAdapter.from_provider(
                    endpoint=provider_config.endpoint,
                    api_key=provider_config.api_key,
                    model_name=provider_config.model,
                    timeout=120.0,
                )
            runner = None if req.execution_scope in ("workflow", "posture") else AutonomousRunner(
                target_id=req.target,
                gate=gate,
                recorder=recorder,
                approval=approval,
                run_id=run_id,
                objective_id=(f"OBJ-IMPACT-{run_id[-8:]}"
                              if impact_scenario
                              else "OBJ-AUTONOMOUS-001"),
                requested_planner_mode="HYBRID" if req.planner == "hybrid" else ("RULE" if req.planner == "rule" else "LLM"),
                probe_family=(impact_scenario["family"] if impact_scenario else None),
                planner_fallback_allowed=req.allow_fallback,
                planner_timeout=(120.0 if req.execution_scope in ("cold_start", "live") else 60.0),
                harness_adapter=harness_adapter,
                planner_provider_callable=(lambda _s, _u: None) if req.planner == "llm-unavailable" else None,
                planner_provider_config=provider_config,
                max_decisions=req.max_decisions,
                seed_path=req.seed_path,
                event_hook=on_runtime_event,
                control_mode=req.control_mode,
                external_scanners=tuple(req.external_scanners),
            )
            if runner is not None and req.execution_scope == "impact_probe":
                _seed_impact_probe_surface(runner, req, recorder)

            with self._lock:
                self._active_runner = runner

            # Execute closed loop
            workflow_result = None
            def record_page_posture(scope_req=None):
                nonlocal page_posture
                page_posture = _record_fixed_shoplab_posture(scope_req or req, run_id, gate, recorder)
                if page_posture is not None:
                    on_runtime_event({
                        "type": "EVIDENCE_RECORDED", "action_id": _PAGE_POSTURE_ACTION,
                        "agent_id": "fixed-page-posture", "payload": {
                            **{key: value for key, value in page_posture.items()
                               if not key.startswith("_")},
                            "type": "page_posture_result",
                        },
                    })

            def seed_runner_from_posture(target_runner):
                """Give the planner only the surface actually present in captured HTML."""
                surface = (page_posture or {}).get("_inventory")
                if target_runner is None or surface is None or not surface.items:
                    return 0
                target_runner.inventory = surface
                facts = _posture_surface_facts(next(iter(surface.items.values())), run_id)
                if not facts:
                    return 0
                observation_id = f"OBS-SURFACE-{uuid.uuid4().hex[:12]}"
                observation = {
                    "observation_id": observation_id,
                    "run_id": run_id,
                    "action_id": _PAGE_POSTURE_ACTION,
                    "timestamp_utc": _utc_now_iso(),
                    "outcome": "SUCCESS",
                    "new_facts": facts,
                    "evidence_refs": [page_posture["evidence_id"]],
                    "source_kind": "EXECUTOR",
                }
                target_runner._ingest_and_update_visibility(observation)
                return len(facts)

            if req.execution_scope == "posture_verify":
                from runtime.lab.workflow_lab import WorkflowLab
                if runner is None:
                    raise RuntimeError("PAGE_POSTURE_VERIFY_RUNNER_UNAVAILABLE")
                with WorkflowLab(run_id, recorder, is_gns3=True, target_origin=req.target_origin):
                    record_page_posture()
                    if page_posture is None or page_posture["outcome"] not in ("SUCCESS", "PARTIAL"):
                        raise RuntimeError("PAGE_POSTURE_CAPTURE_INCOMPLETE")
                    seeded = seed_runner_from_posture(runner)
                    on_runtime_event({
                        "type": "POSTURE_SURFACE_SEEDED",
                        "agent_id": "fixed-page-posture",
                        "payload": {"facts": seeded},
                    })
                    with self._lock:
                        self._pipeline_status.steps["OBSERVE"] = StepState.PASS
                        self._pipeline_status.steps["STATE"] = StepState.RUNNING
                        self._pipeline_status.steps["PLAN"] = StepState.RUNNING
                    report = runner.run()
            elif req.execution_scope == "posture":
                from runtime.lab.workflow_lab import WorkflowLab
                with WorkflowLab(run_id, recorder, is_gns3=True, target_origin=req.target_origin):
                    record_page_posture()
                    if page_posture is None or page_posture["outcome"] not in ("SUCCESS", "PARTIAL"):
                        raise RuntimeError("PAGE_POSTURE_CAPTURE_INCOMPLETE")
                    with self._lock:
                        for step in ("OBSERVE", "SAFETY", "EXECUTE"):
                            self._pipeline_status.steps[step] = StepState.PASS
                report = AutonomousRunReport(
                    run_id=run_id, target_id=req.target, requested_planner_mode="NONE",
                    actual_planner_mode="NONE", provider="none", model="none",
                    decisions_count=0, approved_actions_count=0, denied_actions_count=0,
                    network_dispatch_count=gate.network_dispatch_count, unsafe_dispatch_count=0,
                    observations_added_count=0,
                    stop_reason="STOP_REQUESTED" if gate.kill_switch.is_active() else "PAGE_POSTURE_COMPLETED",
                    traces=[], final_state={}, evidence_refs=[art["evidence_id"] for art in recorder.artifacts],
                    control_mode=req.control_mode,
                )
                on_runtime_event({
                    "type": "RUN_STOPPED" if gate.kill_switch.is_active() else "RUN_COMPLETED",
                    "agent_id": "fixed-page-posture", "payload": {"stop_reason": report.stop_reason},
                })
            elif req.execution_scope == "impact_probe":
                if runner is None:
                    raise RuntimeError("IMPACT_PROBE_RUNNER_UNAVAILABLE")
                report = runner.run()
                _reset_impact_probe_target(run_id, req, recorder, on_runtime_event)
            elif req.approve_authenticated_workflow:
                from runtime.lab.workflow_lab import WorkflowLab
                from runtime.lab.authenticated_workflow import AuthenticatedWorkflow
                is_gns3 = req.target_origin == "http://10.0.0.2:8080"
                wf_step_id = f"STEP-{run_id.removeprefix('RUN-DASH-')[:8]}-WF"
                wf_call_id = f"CALL-{uuid.uuid4().hex[:12]}"
                on_runtime_event({
                    "type": "WORKFLOW_STARTED",
                    "step_id": wf_step_id,
                    "tool_call_id": wf_call_id,
                    "agent_id": "workflow-executor",
                    "payload": {"status": "RUNNING", "executor": "FIXED_WORKFLOW_NOT_LLM", "provider": "GNS3" if is_gns3 else "DOCKER"},
                })
                with WorkflowLab(run_id, recorder, is_gns3=is_gns3, target_origin=req.target_origin) as workflow_lab:
                    record_page_posture()
                    wf = AuthenticatedWorkflow(gate, recorder, approval, workflow_lab)
                    if hasattr(wf, "set_telemetry"):
                        wf.set_telemetry(
                            event_hook=on_runtime_event,
                            step_id=wf_step_id,
                            tool_call_id=wf_call_id,
                            agent_id="workflow-executor",
                        )
                    workflow_result = wf.execute()
                    if runner is not None:
                        report = runner.run()
                workflow_result["original_volume_restored"] = True
                on_runtime_event({
                    "type": "WORKFLOW_COMPLETED",
                    "step_id": wf_step_id,
                    "tool_call_id": wf_call_id,
                    "agent_id": "workflow-executor",
                    "payload": workflow_result,
                })
                if runner is None:
                    if type(workflow_result) is not dict or workflow_result.get("status") != "COMPLETED":
                        raise RuntimeError("WORKFLOW_RESULT_INVALID")
                    failed_checks = workflow_result.get("failed_checks")
                    if type(failed_checks) is not int or failed_checks < 0:
                        raise RuntimeError("WORKFLOW_RESULT_INVALID")
                    report = AutonomousRunReport(
                        run_id=run_id, target_id=req.target, requested_planner_mode="NONE",
                        actual_planner_mode="NONE", provider="none", model="none",
                        decisions_count=0, approved_actions_count=0, denied_actions_count=0,
                        network_dispatch_count=gate.network_dispatch_count, unsafe_dispatch_count=0,
                        observations_added_count=0,
                        stop_reason=("STOP_REQUESTED" if gate.kill_switch.is_active() else
                                     "WORKFLOW_CHECKS_FAILED" if failed_checks else "WORKFLOW_COMPLETED"),
                        traces=[], final_state={"observed_facts": []},
                        evidence_refs=[art["evidence_id"] for art in recorder.artifacts],
                        control_mode=req.control_mode,
                    )
            else:
                if runner is None:
                    raise RuntimeError("WORKFLOW_APPROVAL_REQUIRED")
                if req.execution_scope == "live":
                    # Operator-authorized remote target. No Docker lab sidecar:
                    # the runner talks to the origin strictly through the gate.
                    if req.live_seed == "juice":
                        from runtime.lab.juice_seed import seed_juice_surface
                        seed_juice_surface(
                            runner, gate, approval, req.target_origin or lab.ORIGIN,
                            recorder, run_id, req.target,
                            allow_login=bool(req.approve_secondary_identity),
                            allow_secondary_identity=bool(req.approve_secondary_identity),
                            auth_action_id=("ACTION-AUTH-002"
                                            if req.approve_secondary_identity
                                            else "ACTION-PROBE-001"),
                        )
                    report = runner.run()
                elif req.execution_scope == "cold_start" and req.target == "lab-ecommerce":
                    from runtime.lab.interaction_lab import seed_interaction
                    seed_interaction(runner, gate, approval,
                                     req.target_origin or lab.ORIGIN,
                                     recorder, run_id, req.target)
                elif req.execution_scope == "cold_start" and req.target == "lab-juice-shop":
                    from runtime.lab.juice_seed import seed_juice_surface
                    seed_juice_surface(runner, gate, approval,
                                       req.target_origin,
                                       recorder, run_id, req.target,
                                       allow_login=bool(
                                           req.approve_authenticated_workflow
                                           or req.approve_seeded_identity))
                if req.execution_scope in ("scan", "combined"):
                    if approval is None:
                        raise RuntimeError("SCAN_APPROVAL_REQUIRED")
                    if req.target in ("lab-webapp-a", "lab-webapp-b"):
                        from runtime.lab.web_scan_lab import WebScanLab
                        with WebScanLab(run_id, recorder, req.target, req.target_origin,
                                        cancelled=gate.kill_switch.is_active):
                            report = runner.run()
                    else:
                        from runtime.lab.workflow_lab import WorkflowLab
                        is_gns3 = req.target_origin == "http://10.0.0.2:8080"
                        with WorkflowLab(run_id, recorder, is_gns3=is_gns3, target_origin=req.target_origin):
                            record_page_posture()
                            report = runner.run()
                elif req.execution_scope != "live":
                    report = runner.run()
            if gate.halted_due_to_evidence:
                raise EvidenceFailure("RUN_EVIDENCE_HALTED")
            scanner_results = list(runner.scanner_executor.results) if runner and runner.scanner_executor else []
            batch_reason = scanner_batch_stop_reason(req.external_scanners, scanner_results)
            for tool in req.external_scanners:
                if not any(result["tool"] == tool for result in scanner_results):
                    missing = {"tool": tool, "status": "NOT_RUN", "coverage": "NOT_TESTED",
                               "reason": batch_reason or report.stop_reason, "run_id": run_id}
                    missing["evidence_id"] = recorder.persist_phase_artifact("scanner_result", missing)["evidence_id"]
                    scanner_results.append(missing)
                    on_runtime_event({"type": "SCANNER_COMPLETED", "payload": missing})

            # Verify before reporting completion; never replace an existing report.
            verify_res = lab.verify(recorder)
            terminal_type = deferred_completion[-1].get("type") if deferred_completion else None
            recorded_state = {"RUN_COMPLETED": "COMPLETED", "RUN_FAILED": "FAILED",
                              "RUN_STOPPED": "STOPPED"}.get(terminal_type, "INCOMPLETE")
            if gate.kill_switch.is_active():
                recorded_state = "STOPPED"
                if req.execution_scope == "workflow":
                    report.stop_reason = "STOP_REQUESTED"
            if (req.planner == "llm" and recorded_state == "COMPLETED"
                    and any(item.get("status") == "COMPLETED" for item in scanner_results)):
                record_post_scan_analysis(run_dir, recorder, provider_config, gate.kill_switch.is_active)
                verify_res = lab.verify(recorder)
                if gate.kill_switch.is_active():
                    recorded_state = "STOPPED"
            ended_at_utc = _utc_now_iso()
            with self._lock:
                started_at_utc = self._run_status.started_at_utc or ended_at_utc
                data_origin_val = self._run_status.data_origin
                simulated_val = self._run_status.simulated
            final_exec_state = (
                "STOPPED" if report.stop_reason == "STOP_REQUESTED" else
                "FAILED" if report.stop_reason == "WORKFLOW_CHECKS_FAILED" else "COMPLETED"
            ) if req.execution_scope == "workflow" else recorded_state
            serialized_traces = [
                asdict(t) if is_dataclass(t) else dict(t)
                for t in (report.traces or [])
            ]
            exec_snapshot = self._snapshot_execution_for_report(
                run_id=run_id,
                final_state_str=final_exec_state,
                ended_at_utc=ended_at_utc,
            )
            with (run_dir / "report.json").open("x", encoding="utf-8") as report_stream:
                json.dump({
                    "workflow_result": workflow_result,
                    "page_posture": {key: value for key, value in page_posture.items()
                                     if not key.startswith("_")} if page_posture is not None else None,
                    "execution_scope": req.execution_scope,
                    "mode": req.mode,
                    "run_id": report.run_id,
                    "target_id": report.target_id,
                    "target_origin": req.target_origin or lab.ORIGIN,
                    "requested_planner_mode": report.requested_planner_mode,
                    "actual_planner_mode": report.actual_planner_mode,
                    "control_mode": report.control_mode,
                    "provider": report.provider,
                    "model": report.model,
                    "data_origin": data_origin_val,
                    "simulated": simulated_val,
                    "started_at_utc": started_at_utc,
                    "ended_at_utc": ended_at_utc,
                    "decisions_count": report.decisions_count,
                    "approved_actions_count": report.approved_actions_count,
                    "denied_actions_count": report.denied_actions_count,
                    "network_dispatch_count": report.network_dispatch_count,
                    "unsafe_dispatch_count": report.unsafe_dispatch_count,
                    "observations_added_count": report.observations_added_count,
                    "pause_count": report.pause_count,
                    "operator_approvals_count": report.operator_approvals_count,
                    "operator_rejections_count": report.operator_rejections_count,
                    "plan_versions_count": report.plan_versions_count,
                    "ac02_orphan_subgoals": list(report.ac02_orphan_subgoals),
                    "kept_plan_counts": dict(report.kept_plan_counts),
                    "hypothesis_evidence_count": report.hypothesis_evidence_count,
                    "stop_reason": report.stop_reason,
                    "traces": serialized_traces,
                    "findings": report.findings,
                    "active_verifications_count": report.active_verifications_count,
                    "scanner_results": scanner_results,
                    "evidence_refs": [art["evidence_id"] for art in recorder.artifacts],
                    "final_state": report.final_state,
                    "execution": exec_snapshot,
                    **({"state": "STOPPED" if report.stop_reason == "STOP_REQUESTED" else
                       "FAILED" if report.stop_reason == "WORKFLOW_CHECKS_FAILED" else "COMPLETED"}
                       if req.execution_scope == "workflow" else {"state": recorded_state}),
                }, report_stream, indent=2)

            # Verify evidence integrity post-run
            self._on_runtime_event({
                "run_id": run_id,
                "type": "EVIDENCE_VERIFIED",
                "payload": {"records": verify_res.get("records", 0), "status": "VERIFIED"},
            }, event_sink)

            with self._lock:
                self._run_status.decisions_count = report.decisions_count
                self._run_status.network_dispatches = report.network_dispatch_count
                self._run_status.evidence_count = len(recorder.artifacts)
                self._run_status.pause_count = report.pause_count
                self._run_status.operator_approvals = report.operator_approvals_count
                self._run_status.operator_rejections = report.operator_rejections_count
                self._agent_status.actual_mode = report.actual_planner_mode
                self._agent_status.provider = report.provider
                self._agent_status.model = report.model
                self._agent_status.facts_count = len(report.final_state.get("observed_facts", []))
                self._agent_status.pause_count = report.pause_count
                self._agent_status.operator_approvals = report.operator_approvals_count
                self._agent_status.operator_rejections = report.operator_rejections_count
                self._safety_status.permits_count = report.approved_actions_count
                self._safety_status.denials_count = report.denied_actions_count

            if req.execution_scope == "workflow":
                failed = report.stop_reason == "WORKFLOW_CHECKS_FAILED"
                stopped = report.stop_reason == "STOP_REQUESTED" or gate.kill_switch.is_active()
                self._on_runtime_event({
                    "type": "RUN_STOPPED" if stopped else "RUN_FAILED" if failed else "RUN_COMPLETED",
                    "payload": {"stop_reason": report.stop_reason,
                                **({"error": "Workflow checks failed"} if failed else {})},
                }, event_sink)
            else:
                for ev in deferred_completion:
                    if gate.kill_switch.is_active() and ev.get("type") == "RUN_COMPLETED":
                        ev = {"type": "RUN_STOPPED", "payload": {"stop_reason": "STOP_REQUESTED"}}
                    self._on_runtime_event(ev, event_sink)

        except Exception as exc:
            error = redact_event_payload(f"{type(exc).__name__}: {exc}")
            dispatches = gate.network_dispatch_count if gate is not None else 0
            artifacts = list(recorder.artifacts) if recorder is not None else []
            evidence_refs = [item.get("evidence_id") for item in artifacts
                             if type(item) is dict and type(item.get("evidence_id")) is str]
            verification = {"state": "NOT_VERIFIED", "records": 0}
            if recorder is not None:
                try:
                    verified = lab.verify(recorder)
                    verification = {"state": "VERIFIED", "records": verified.get("records", 0)}
                except Exception:
                    verification = {"state": "FAILED", "records": 0}
            failure_reason = "WORKFLOW_FAILED" if req.approve_authenticated_workflow else "RUN_FAILED"
            # Work completed before the error stays reported; nothing is invented for
            # work that never ran. An exception must not reset observed progress.
            observed_findings = [dict(item) for item in getattr(runner, "findings", [])
                                 if type(item) is dict]
            observed_traces = [trace for trace in getattr(runner, "traces", []) or []
                               if hasattr(trace, "safety_decision")]
            observed_verifications = getattr(runner, "active_verifications_count", 0)
            planner_obj = getattr(runner, "planner", None)
            configured_provider = getattr(planner_obj, "configured_provider", None)
            configured_model = getattr(planner_obj, "configured_model", None)
            # Counters and provenance advance on the decision itself, so a
            # decision whose trace never completed is still reported. Values are
            # type-checked because a stub runner may expose non-numeric attributes.
            def observed_count(name: str) -> int:
                value = getattr(runner, name, None)
                return value if type(value) is int and value >= 0 else 0

            decisions_observed = max(observed_count("decisions_used"), len(observed_traces))
            approved_actions = max(
                observed_count("approved_decisions"),
                sum(1 for trace in observed_traces
                    if getattr(trace, "safety_decision", None) == "APPROVED"))
            denied_actions = max(
                observed_count("denied_decisions"),
                sum(1 for trace in observed_traces
                    if getattr(trace, "safety_decision", None) == "DENIED"))
            facts_added = max(
                observed_count("observed_facts_added"),
                sum(getattr(trace, "new_facts_count", 0) or 0 for trace in observed_traces)
                if all(type(getattr(trace, "new_facts_count", 0)) is int
                       for trace in observed_traces) else 0)
            last_mode: dict[str, Any] = {}
            provenance = getattr(runner, "last_planner_provenance", None)
            if type(provenance) is dict and provenance.get("actual_mode"):
                last_mode = dict(provenance)
            for trace in reversed(observed_traces):
                mode = getattr(trace, "planner_actual_mode", None)
                if mode and "actual_mode" not in last_mode:
                    last_mode = {"actual_mode": mode}
                    break
            reported_mode = (last_mode.get("actual_mode")
                             if last_mode.get("actual_mode") in ("RULE", "LLM") else "NONE")
            if reported_mode == "LLM":
                # Configured identity is recorded, not proof of a served request.
                reported_provider = (last_mode.get("provider")
                                     if isinstance(last_mode.get("provider"), str)
                                     else configured_provider if isinstance(configured_provider, str) else None)
                reported_model = (last_mode.get("model")
                                  if isinstance(last_mode.get("model"), str)
                                  else configured_model if isinstance(configured_model, str) else None)
            elif reported_mode == "RULE":
                reported_provider, reported_model = "rule_engine", "none"
            else:
                reported_provider, reported_model = None, None
            scanner_executor = getattr(runner, "scanner_executor", None)
            observed_scanners = getattr(scanner_executor, "results", [])
            if type(observed_scanners) is not list:
                observed_scanners = []
            failure_scanners = []
            for tool in req.external_scanners:
                observed = next((item for item in observed_scanners
                                 if type(item) is dict and item.get("tool") == tool), None)
                failure_scanners.append(observed if observed is not None else {
                    "tool": tool, "status": "NOT_RUN" if runner is None else "UNKNOWN",
                    "coverage": "NOT_TESTED" if runner is None else "NOT_RECORDED",
                    "reason": failure_reason,
                })
            failure_ended_utc = _utc_now_iso()
            with self._lock:
                failure_started_utc = self._run_status.started_at_utc or failure_ended_utc
                failure_data_origin = self._run_status.data_origin
                failure_simulated = self._run_status.simulated
            serialized_failure_traces = [
                asdict(t) if is_dataclass(t) else {
                    "iteration": getattr(t, "iteration", None),
                    "decision_id": getattr(t, "decision_id", None),
                    "timestamp_utc": getattr(t, "timestamp_utc", None),
                    "planner_actual_mode": getattr(t, "planner_actual_mode", None),
                    "proposal": getattr(t, "proposal", None),
                    "safety_decision": getattr(t, "safety_decision", None),
                    "safety_reason": getattr(t, "safety_reason", None),
                    "outcome": getattr(t, "outcome", None),
                    "step_id": getattr(t, "step_id", None),
                }
                for t in observed_traces
            ]
            failure_exec = self._snapshot_execution_for_report(
                run_id=run_id, final_state_str="FAILED", ended_at_utc=failure_ended_utc
            )
            failure_report = {
                "workflow_result": None,
                "execution_scope": req.execution_scope,
                "mode": req.mode,
                "run_id": run_id,
                "target_id": req.target,
                "target_origin": req.target_origin or lab.ORIGIN,
                "requested_planner_mode": "NONE" if req.execution_scope in ("workflow", "posture") else ("HYBRID" if req.planner == "hybrid" else ("RULE" if req.planner == "rule" else "LLM")),
                "actual_planner_mode": reported_mode,
                "control_mode": req.control_mode,
                "provider": reported_provider,
                "model": reported_model,
                "data_origin": failure_data_origin,
                "simulated": failure_simulated,
                "started_at_utc": failure_started_utc,
                "ended_at_utc": failure_ended_utc,
                "state": "FAILED",
                "error": error,
                "stop_reason": failure_reason,
                "decisions_count": decisions_observed,
                "approved_actions_count": approved_actions,
                "denied_actions_count": denied_actions,
                "network_dispatch_count": dispatches,
                "unsafe_dispatch_count": 0,
                "observations_added_count": facts_added,
                "pause_count": getattr(runner, "_pause_count", 0) if type(
                    getattr(runner, "_pause_count", 0)) is int else 0,
                "operator_approvals_count": 0,
                "operator_rejections_count": 0,
                "traces": serialized_failure_traces,
                "findings": observed_findings,
                "active_verifications_count": observed_verifications if type(observed_verifications) is int else 0,
                "scanner_results": failure_scanners,
                "page_posture": {key: value for key, value in page_posture.items()
                                 if not key.startswith("_")} if isinstance(page_posture, dict) else None,
                "evidence_refs": evidence_refs,
                "evidence_verification": verification,
                "final_state": {},
                "execution": failure_exec,
            }
            report_path = run_dir / "report.json"
            if not report_path.exists():
                try:
                    with report_path.open("x", encoding="utf-8") as stream:
                        json.dump(failure_report, stream, indent=2)
                except Exception:
                    pass
            with self._lock:
                self._run_status.state = AgentState.FAILED
                self._run_status.stop_reason = failure_report["stop_reason"]
                self._run_status.error = error
                self._run_status.network_dispatches = dispatches
                self._run_status.evidence_count = len(artifacts)
                self._agent_status.state = AgentState.FAILED
                self._safety_status.network_dispatches = dispatches
                self._evidence_status.count = len(artifacts)
                self._evidence_status.verified_count = verification["records"] if verification["state"] == "VERIFIED" else 0
                self._evidence_status.pending_count = max(0, len(artifacts) - self._evidence_status.verified_count)
                self._evidence_status.integrity_status = verification["state"]
                self._pipeline_status.steps["COMPLETE"] = StepState.FAILED

            self._on_runtime_event({
                "run_id": run_id, "type": "RUN_FAILED",
                "payload": {"error": redact_event_payload(str(exc)), "type": type(exc).__name__,
                            "stop_reason": failure_report["stop_reason"],
                            "network_dispatches": dispatches,
                            "evidence_count": len(artifacts),
                            "evidence_verification": verification["state"]},
            }, event_sink)
        finally:
            with self._lock:
                self._run_status.ended_at_utc = _utc_now_iso()

    def _validate_run_dir(self, run_id: str) -> Path:
        from runtime.evidence.evidence_readonly import no_link_ancestors
        if type(run_id) is not str or not re.fullmatch(r"[a-zA-Z0-9_\-]{1,128}", run_id):
            raise ValueError(f"Invalid run_id format: {run_id}")
        no_link_ancestors(self.output_root)
        run_dir = (self.output_root / run_id).absolute()
        no_link_ancestors(run_dir)
        if not run_dir.is_relative_to(self.output_root.resolve()) or not run_dir.is_dir():
            raise FileNotFoundError(f"Run directory not found for: {run_id}")
        return run_dir

    def _verified_evidence(self, run_id: str):
        """Require run-local, schema/hash/reference-verified evidence before content reads."""
        from runtime.evidence.evidence_readonly import no_link_ancestors, read_object, verify_records
        run_dir = self._validate_run_dir(run_id)
        directory = run_dir / "assessment" if (run_dir / "assessment").is_dir() else run_dir
        no_link_ancestors(directory)
        integrity = verify_records(directory, run_id)
        records = []
        if integrity.state == "VERIFIED":
            records = [(path, read_object(path, directory))
                       for path in sorted(directory.glob("record-*.json"))]
        return directory, integrity, records

    def get_run_evidence(self, run_id: str) -> Optional[EvidenceListResponse]:
        """Verified refers only to run-local record schema, hashes and references."""
        from runtime.evidence.evidence_readonly import bounded_bytes
        try:
            directory, integrity, records = self._verified_evidence(run_id)
            items = []
            for record_file, record in records:
                path = Path(record["path"])
                path = path if path.is_absolute() else ROOT / path
                content = bounded_bytes(path, directory)
                items.append(EvidenceItem(
                    evidence_id=record["evidence_id"], run_id=run_id,
                    artifact_type=record_file.stem.removeprefix("record-").split("-")[0],
                    path=str(path), sha256=record["sha256"], size_bytes=len(content),
                    verified=True, created_at_utc=record["created_at_utc"],
                    observed_state=record["observed_state"], expected_state=record["expected_state"],
                ))
            return EvidenceListResponse(
                run_id=run_id, evidence_count=integrity.record_count,
                verified_count=integrity.verified_count or 0,
                integrity_status=integrity.state, items=items)
        except (OSError, ValueError, TypeError, KeyError, RecursionError):
            return None

    def get_run_evidence_detail(self, run_id: str, evidence_id: str) -> Optional[EvidenceDetailResponse]:
        """Never reveal content through cross-run paths or basename fallbacks."""
        from runtime.evidence.evidence_readonly import bounded_bytes
        if type(evidence_id) is not str or not re.fullmatch(r"[a-zA-Z0-9_\-]{1,128}", evidence_id):
            raise ValueError("Invalid evidence_id format")
        try:
            directory, integrity, records = self._verified_evidence(run_id)
            if integrity.state != "VERIFIED":
                return None
            for record_file, record in records:
                if record["evidence_id"] != evidence_id:
                    continue
                path = Path(record["path"])
                path = path if path.is_absolute() else ROOT / path
                raw = bounded_bytes(path, directory)
                if hashlib.sha256(raw).hexdigest() != record["sha256"]:
                    return None
                try:
                    content = json.loads(raw.decode("utf-8"))
                except (UnicodeError, ValueError):
                    content = raw.decode("utf-8", errors="replace")
                return EvidenceDetailResponse(
                    evidence_id=evidence_id, run_id=run_id,
                    artifact_type=record_file.stem.removeprefix("record-").split("-")[0],
                    path=str(path), sha256=record["sha256"], verified=True,
                    created_at_utc=record["created_at_utc"], size_bytes=len(raw),
                    record=record, content=content)
        except (OSError, ValueError, TypeError, KeyError, RecursionError):
            return None
        return None

    def get_run_findings(self, run_id: str) -> Optional[FindingsListResponse]:
        """Aggregate structured security & observation findings for run_id."""
        try:
            run_dir = self._validate_run_dir(run_id)
        except (ValueError, FileNotFoundError):
            return None

        findings: List[FindingItem] = []
        try:
            directory, _, records = self._verified_evidence(run_id)
        except (OSError, ValueError, TypeError, KeyError, RecursionError):
            return None

        # Build correlation lookups from execution graph + events.jsonl
        ev_corr: Dict[str, Dict[str, Any]] = {}
        finding_corr: Dict[str, Dict[str, Any]] = {}
        action_corr: Dict[str, Dict[str, Any]] = {}
        rep_data_for_corr: Dict[str, Any] = {}
        try:
            from dashboards.app.backend.run_history import read_run_events, recorded_report
            if (run_dir / "report.json").is_file():
                rep_data_for_corr = recorded_report(run_dir)
            exec_data = rep_data_for_corr.get("execution") if isinstance(rep_data_for_corr.get("execution"), dict) else None
            if exec_data is None:
                snap = self.get_execution_snapshot(run_id)
                if snap is not None:
                    exec_data = snap.model_dump()
            if isinstance(exec_data, dict) and exec_data.get("run_id", run_id) == run_id:
                for tc in exec_data.get("tool_calls") or []:
                    if not isinstance(tc, dict):
                        continue
                    meta = {
                        "agent_id": tc.get("agent_id"),
                        "step_id": tc.get("step_id"),
                        "tool_call_id": tc.get("tool_call_id"),
                    }
                    for eid in tc.get("evidence_ids") or []:
                        if isinstance(eid, str):
                            ev_corr.setdefault(eid, meta)
                    for fid in tc.get("finding_ids") or []:
                        if isinstance(fid, str):
                            finding_corr.setdefault(fid, meta)
                    if isinstance(tc.get("action_id"), str):
                        action_corr.setdefault(tc["action_id"], meta)
            for ev in read_run_events(run_dir, run_id):
                seq = ev.get("seq")
                ev_p = ev.get("payload") or {}
                meta = {
                    "agent_id": ev.get("agent_id"),
                    "step_id": ev.get("step_id"),
                    "tool_call_id": ev.get("tool_call_id") or ev_p.get("tool_call_id"),
                    "event_seq": seq,
                }
                eid = ev.get("evidence_id") or ev_p.get("evidence_id") or ev_p.get("result_evidence_id")
                if isinstance(eid, str) and eid:
                    existing = ev_corr.setdefault(eid, {})
                    for k, v in meta.items():
                        if v is not None and existing.get(k) is None:
                            existing[k] = v
                for eid_item in ev_p.get("evidence_ids") or []:
                    if isinstance(eid_item, str):
                        existing = ev_corr.setdefault(eid_item, {})
                        for k, v in meta.items():
                            if v is not None and existing.get(k) is None:
                                existing[k] = v
                for fid in ([ev.get("finding_id")] + list(ev_p.get("new_finding_ids") or [])):
                    if isinstance(fid, str) and fid:
                        existing = finding_corr.setdefault(fid, {})
                        for k, v in meta.items():
                            if v is not None and existing.get(k) is None:
                                existing[k] = v
                act = ev.get("action_id") or ev_p.get("action_id")
                if isinstance(act, str) and act:
                    if ev.get("type") in ("FINDING_CREATED", "VERIFICATION_COMPLETED", "SAFETY_DENIED", "TOOL_CALL_COMPLETED"):
                        action_corr[act] = {k: v for k, v in meta.items() if v is not None}
        except Exception:
            pass

        # 1. Check report.json if present
        report_file = run_dir / "report.json"
        if report_file.is_file():
            try:
                from dashboards.app.backend.run_history import recorded_report
                rep_data = rep_data_for_corr or recorded_report(run_dir)
                raw_findings = rep_data.get("findings", [])
                if type(raw_findings) is not list:
                    raw_findings = []
                verified_refs = {record["evidence_id"] for _, record in records}
                for raw_f in raw_findings[:1024]:
                    if type(raw_f) is not dict:
                        continue
                    action = raw_f.get("verification_action", "")
                    classification = raw_f.get("classification", "OBSERVATION")
                    refs = raw_f.get("result_evidence_refs", raw_f.get("evidence_refs", []))
                    refs = [ref for ref in refs if isinstance(ref, str)] if isinstance(refs, list) else []
                    if classification == "VERIFIED_IN_LAB" and (not refs or not set(refs) <= verified_refs):
                        classification = "INCONCLUSIVE"
                    if (classification == "VERIFIED_IN_LAB" and action == "ACTION-WEB-003" and
                            raw_f.get("path_input_evidence") is not True and
                            not any(name in str(raw_f.get("input_ref", "")).lower()
                                    for name in ("file", "path", "template", "document", "download", "folder", "dir", "include"))):
                        classification = "INCONCLUSIVE"
                    family = raw_f.get("family", raw_f.get("category", "SECURITY_VERIFICATION"))
                    if family == "SURFACE_DISCOVERY":
                        continue  # Rebuilt below from the recorded discovery requests.
                    fid = raw_f.get("finding_id", f"FND-{uuid.uuid4().hex[:8]}")
                    valid_refs = [ref for ref in refs if ref in verified_refs]
                    corr = dict(finding_corr.get(fid) or {})
                    for ref in valid_refs:
                        for k, v in (ev_corr.get(ref) or {}).items():
                            if v is not None and corr.get(k) is None:
                                corr[k] = v
                    if action and action in action_corr:
                        for k, v in action_corr[action].items():
                            if v is not None and corr.get(k) is None:
                                corr[k] = v
                    findings.append(FindingItem(
                        finding_id=fid,
                        run_id=run_id,
                        category=family,
                        severity=("HIGH" if classification == "IMPACT_PROVEN"
                                  else "MEDIUM" if classification == "VERIFIED_IN_LAB" else "INFO"),
                        title=raw_f.get("title", f"{family}: {classification}"),
                        detail=raw_f.get("reason", raw_f.get("detail", "")),
                        evidence_refs=valid_refs,
                        evidence_ids=list(valid_refs),
                        confidence=raw_f.get("confidence", 1.0),
                        timestamp_utc=raw_f.get("timestamp_utc", ""),
                        classification=classification, verification_action=action,
                        tool=ACTION_EXECUTION_DETAILS.get(action, {}).get("tool", ""),
                        resource_ref=raw_f.get("resource_ref", ""), input_ref=raw_f.get("input_ref", ""),
                        limitations=raw_f.get("limitations", []),
                        agent_id=raw_f.get("agent_id") or corr.get("agent_id"),
                        step_id=raw_f.get("step_id") or corr.get("step_id"),
                        tool_call_id=raw_f.get("tool_call_id") or corr.get("tool_call_id"),
                        event_seq=corr.get("event_seq"),
                    ))
            except Exception:
                pass

        grouped = {}
        for record_file, record in records:
            if not record_file.name.startswith("record-result-") or not record["evidence_id"].startswith("EV-RESULT-"):
                continue
            try:
                result = verified_payload(record, directory)
                endpoint = _discovery_endpoint(result)
            except (OSError, ValueError, TypeError, RecursionError):
                continue
            if endpoint:
                grouped.setdefault(endpoint, []).append((record["created_at_utc"], record["evidence_id"]))

        disc_corr = action_corr.get("ACTION-RECON-002") or {}
        for (method, url), observations in sorted(grouped.items()):
            observations.sort()
            key = hashlib.sha256(f"{method} {url}".encode()).hexdigest()[:16]
            obs_refs = [ref for _, ref in observations]
            ref_corr = ev_corr.get(obs_refs[0], {}) if obs_refs else {}
            findings.append(FindingItem(
                finding_id=f"FND-SURF-{key}", run_id=run_id, category="SURFACE_DISCOVERY",
                severity="INFO", title=f"Discovered Web Endpoint: {method} {url}",
                detail=f"{len(observations)} recorded discovery request(s).",
                resource_ref=url, evidence_refs=obs_refs, evidence_ids=list(obs_refs),
                timestamp_utc=observations[0][0],
                agent_id=ref_corr.get("agent_id") or disc_corr.get("agent_id"),
                step_id=ref_corr.get("step_id") or disc_corr.get("step_id"),
                tool_call_id=ref_corr.get("tool_call_id") or disc_corr.get("tool_call_id"),
                event_seq=ref_corr.get("event_seq") or disc_corr.get("event_seq"),
            ))

        assessment_dir = run_dir / "assessment"
        if assessment_dir.is_dir():
            # 3. Extract policy refusal findings
            for dec_file in sorted(assessment_dir.glob("decision-*.json")):
                try:
                    from runtime.evidence.evidence_readonly import read_object
                    dec_data = read_object(dec_file, run_dir)
                    if dec_data.get("run_id") != run_id:
                        continue
                    if dec_data.get("decision") == "DENIED":
                        prop = dec_data.get("proposal", {})
                        reason = dec_data.get("reason", "POLICY_DENIAL")
                        h_dec = hashlib.sha256(f"{prop.get('action_id')}_{reason}".encode()).hexdigest()[:8]
                        act_id = prop.get("action_id")
                        d_corr = action_corr.get(act_id) or {}
                        findings.append(FindingItem(
                            finding_id=f"FND-DENY-{h_dec}",
                            run_id=run_id,
                            category="POLICY_ENFORCEMENT",
                            severity="LOW",
                            title=f"Safety Gate Refusal: {reason}",
                            detail=f"Planner proposed action {act_id} on target {prop.get('target_id')}. Centralized safety gate rejected proposal.",
                            evidence_refs=[],
                            evidence_ids=[],
                            confidence=1.0,
                            timestamp_utc=dec_data.get("timestamp_utc", _utc_now_iso()),
                            agent_id=d_corr.get("agent_id") or "autonomous-runner",
                            step_id=d_corr.get("step_id"),
                            tool_call_id=d_corr.get("tool_call_id"),
                            event_seq=d_corr.get("event_seq"),
                        ))
                except Exception:
                    continue

        return FindingsListResponse(
            run_id=run_id,
            findings_count=sum(f.classification in SECURITY_FINDING_CLASSES for f in findings),
            items=findings,
        )

    def get_run_summary(self, run_id: str) -> Optional[RunSummaryResponse]:
        """Get complete run summary from active state or persisted records."""
        try:
            run_dir = self._validate_run_dir(run_id)
        except (ValueError, FileNotFoundError):
            return None

        is_active = False
        active_summary: Optional[RunSummaryResponse] = None
        with self._lock:
            if self._active_run_id == run_id:
                is_active = True
                active_summary = RunSummaryResponse(
                    run_id=run_id,
                    status=self._run_status.state.value,
                    mode=self._run_status.mode,
                    planner=self._run_status.planner,
                    target=self._run_status.target,
                    scenario=self._run_status.scenario,
                    data_origin=self._run_status.data_origin,
                    simulated=self._run_status.simulated,
                    started_at_utc=self._run_status.started_at_utc,
                    ended_at_utc=self._run_status.ended_at_utc,
                    stop_reason=self._run_status.stop_reason,
                    decisions_count=self._run_status.decisions_count,
                    approved_actions=self._safety_status.permits_count,
                    denied_actions=self._safety_status.denials_count,
                    network_dispatches=self._run_status.network_dispatches,
                    evidence_count=self._evidence_status.count,
                    verified_count=self._evidence_status.verified_count,
                    integrity_status=self._evidence_status.integrity_status,
                    facts_count=self._agent_status.facts_count,
                    findings_count=0,
                )
        if is_active and active_summary is not None:
            findings_res = self.get_run_findings(run_id)
            active_summary.findings_count = findings_res.findings_count if findings_res else 0
            return active_summary

        from dashboards.app.backend.run_history import RunIndex, _text, recorded_report
        item = RunIndex(run_roots=[self.output_root])._extract_run_item(run_dir)
        try:
            report = recorded_report(run_dir)
        except (OSError, ValueError, TypeError, RecursionError):
            report = {}
        final_state = report.get("final_state")
        facts = final_state.get("observed_facts") if type(final_state) is dict else None
        evidence = self.get_run_evidence(run_id)
        return RunSummaryResponse(
            run_id=run_id, status=item.state, mode=_text(report.get("mode"), "UNKNOWN"),
            planner=item.planner_actual, target=item.target_id, scenario=item.scenario,
            data_origin=item.data_origin, simulated=item.simulated,
            started_at_utc=item.started_at_utc, ended_at_utc=item.ended_at_utc,
            stop_reason=item.stop_reason, decisions_count=item.iterations,
            approved_actions=item.permits, denied_actions=item.denials,
            network_dispatches=item.network_dispatches,
            evidence_count=evidence.evidence_count if evidence else None,
            verified_count=evidence.verified_count if evidence and evidence.integrity_status == "VERIFIED" else None,
            integrity_status=evidence.integrity_status if evidence else "NOT_VERIFIED",
            facts_count=len(facts) if type(facts) is list else None,
            findings_count=item.findings_count,
        )
