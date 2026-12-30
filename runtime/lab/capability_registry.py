"""Canonical bounded capability registry and safe verifiers for isolated ShopLab.

Enforces:
  - Bounded capability catalog strictly mapped to canonical action IDs.
  - ZERO DIRECT HTTP TRANSPORT: all network probes flow exclusively through CentralizedSafetyGate.
  - Input injection (ACTION-WEB-001): bounded inert test-vectors, differential analysis, zero arbitrary SQL.
  - Script injection (ACTION-WEB-002): inert marker fixtures, encoding detection, zero arbitrary JS/cookie theft.
  - Path traversal (ACTION-WEB-003): safe fixture sentinel only, NEVER /etc/passwd or host files.
  - Finding classification: NEGATIVE, SIGNAL, VERIFIED_IN_LAB, INCONCLUSIVE, REFUSED.
  - Provenance: resource and input parameters must resolve to observed inventory.
"""
from __future__ import annotations

import contextvars
import base64
import copy
import hashlib
import json
import re
import time
import urllib.parse
import uuid
from http.cookies import SimpleCookie
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Literal

from actions.catalog.action_registry import get_action_registry
from shared.schema_validation import validate_shape

# Names describe the actual internal implementation, not external scanners.
ACTION_EXECUTION_DETAILS = {
    "ACTION-RECON-001": {"tool": "AutonomousRunner HTTP health probe", "family": "DISCOVERY"},
    "ACTION-RECON-002": {"tool": "ObservationDrivenDiscovery", "family": "DISCOVERY"},
    "ACTION-SCAN-001": {"tool": "PassiveSurfaceAnalyzer", "family": "PASSIVE_ANALYSIS"},
    "ACTION-SCAN-002": {"tool": "Isolated ZAP / Nuclei", "family": "BOUNDED_WEB_SCAN"},
    "ACTION-SCAN-003": {"tool": "IsolatedBrowserPagePosture", "family": "PAGE_POSTURE"},
    "ACTION-WEB-001": {"tool": "SafeInputVerificationExecutor", "family": "SQL_INJECTION"},
    "ACTION-WEB-002": {"tool": "SafeReflectionVerificationExecutor", "family": "SCRIPT_INJECTION"},
    "ACTION-WEB-003": {"tool": "SafePathFixtureVerificationExecutor", "family": "PATH_TRAVERSAL"},
    "ACTION-WEB-004": {"tool": "SafeRedirectVerificationExecutor", "family": "OPEN_REDIRECT"},
    "ACTION-WEB-005": {"tool": "SafeObjectAuthorizationExecutor", "family": "BROKEN_ACCESS_CONTROL"},
    "ACTION-LOGIC-001": {"tool": "SafeBusinessLogicVerificationExecutor", "family": "BUSINESS_LOGIC"},
    "ACTION-PROBE-001": {"tool": "FreeFormProbeExecutor", "family": "IMPACT_PROBE"},
}

from runtime.discovery.discovery_engine import InventoryItem, InventoryStore
from runtime.analysis.analyst_browser import _driver, _normalized_headers
from runtime.analysis.analyst_context import chromium_plan
from runtime.analysis.analyst_triage import guard_decisions
from runtime.lab.authenticated_workflow import Forms
from runtime.lab.free_form_probe import FreeFormProbeExecutor
from runtime.safety.discovery_gate import (
    ApprovalToken,
    CentralizedSafetyGate,
    DiscoveryRequest,
    DispatchResponse,
    _POSTURE_HEADERS,
)
from runtime.evidence.discovery_recorder import (
    DurableEvidenceRecorder,
    EvidenceFailure,
    redact_secrets,
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


_TOOL_PROGRESS_CALLBACK: contextvars.ContextVar[Callable[[dict[str, Any]], None] | None] = contextvars.ContextVar(
    "_TOOL_PROGRESS_CALLBACK", default=None
)


def set_tool_progress_callback(cb: Callable[[dict[str, Any]], None] | None) -> contextvars.Token:
    return _TOOL_PROGRESS_CALLBACK.set(cb)


def reset_tool_progress_callback(token: contextvars.Token) -> None:
    _TOOL_PROGRESS_CALLBACK.reset(token)


def emit_tool_progress(event: dict[str, Any]) -> None:
    cb = _TOOL_PROGRESS_CALLBACK.get()
    if cb is not None:
        try:
            cb(event)
        except Exception:
            pass


@dataclass
class VerificationFinding:
    """Standardized finding record adhering to Section 16 confirmation semantics."""
    finding_id: str
    family: str           # "SQL_INJECTION", "SCRIPT_INJECTION", "PATH_TRAVERSAL", "INPUT_VALIDATION"
    classification: str   # "OBSERVATION", "CANDIDATE", "SIGNAL", "VERIFIED_IN_LAB", "NEGATIVE_RESULT", "INCONCLUSIVE"
    resource_ref: str
    input_ref: str
    source_observation_refs: list[str]
    verification_action: str
    result_evidence_refs: list[str]
    confidence: float
    limitations: list[str]
    reason: str
    path_input_evidence: bool | None = None


@dataclass
class CapabilityExecutionResult:
    """Normalized output from bounded capability execution."""
    action_id: str
    target_id: str
    outcome: str          # "SUCCESS", "FAILURE", "DENIED"
    classification: str   # "NEGATIVE", "SIGNAL", "VERIFIED_IN_LAB", "INCONCLUSIVE", "REFUSED"
    findings: list[VerificationFinding] = field(default_factory=list)
    new_facts: list[dict[str, Any]] = field(default_factory=list)
    network_dispatch_count: int = 0
    intent_evidence_id: str | None = None
    result_evidence_id: str | None = None
    details: dict[str, Any] = field(default_factory=dict)
    started_at_utc: str | None = None
    ended_at_utc: str | None = None
    duration_ms: int | None = None
    evidence_ids: list[str] = field(default_factory=list)
    probes: list[dict[str, Any]] = field(default_factory=list)


class BaseCapabilityExecutor:
    """Abstract base executor interface for bounded capabilities."""

    def execute(
        self,
        proposal: dict[str, Any],
        gate: CentralizedSafetyGate,
        recorder: DurableEvidenceRecorder,
        run_id: str,
        target_id: str,
        inventory: InventoryStore,
        approval: ApprovalToken | None,
    ) -> CapabilityExecutionResult:
        raise NotImplementedError


class ReconProbeExecutor(BaseCapabilityExecutor):
    """Executor for ACTION-RECON-001 (Target Identification Probe)."""

    def execute(
        self,
        proposal: dict[str, Any],
        gate: CentralizedSafetyGate,
        recorder: DurableEvidenceRecorder,
        run_id: str,
        target_id: str,
        inventory: InventoryStore,
        approval: ApprovalToken | None,
    ) -> CapabilityExecutionResult:
        started_at_utc = _utc_now_iso()
        t0 = time.monotonic()
        registry = getattr(gate, "target_registry", None) or {}
        entry = registry.get(target_id) if isinstance(registry, dict) else None
        if not (isinstance(entry, dict) and isinstance(entry.get("health_path"), str)):
            from runtime.safety.discovery_gate import load_canonical_target_registry
            entry = load_canonical_target_registry().get(target_id, entry)
        health_path = "/health"
        if isinstance(entry, dict) and isinstance(entry.get("health_path"), str):
            health_path = entry["health_path"] or "/health"
        req = DiscoveryRequest(
            run_id=run_id,
            target_id=target_id,
            action_id="ACTION-RECON-001",
            url=f"{gate.base_origin}{health_path}",
            method="GET",
            approval=approval,
        )
        resp: DispatchResponse = gate.dispatch(req)
        if gate.halted_due_to_evidence or (
            not resp.durable_confirmed and "EVIDENCE" in (resp.refusal_reason or "")
        ):
            raise EvidenceFailure(resp.refusal_reason or "Gate halted due to evidence failure")

        intent_art_id = None
        result_art_id = None
        for art in reversed(recorder.artifacts):
            ev = art.get("evidence_id", "")
            if not result_art_id and "result" in ev.lower():
                result_art_id = ev
            elif not intent_art_id and "intent" in ev.lower():
                intent_art_id = ev
            if intent_art_id and result_art_id:
                break

        probe = {
            "stage": "PROBE_HEALTH",
            "method": "GET",
            "path": health_path,
            "http_status": resp.status_code,
            "outcome": resp.outcome,
            "intent_evidence_id": intent_art_id,
            "result_evidence_id": result_art_id,
        }
        emit_tool_progress({
            "stage": "PROBE_HEALTH",
            "last_activity": f"GET {health_path} -> HTTP {resp.status_code}",
            "dispatches_made": 1,
            "http_status": resp.status_code,
            "evidence_id": result_art_id,
        })

        outcome = "SUCCESS" if resp.status_code == 200 else "FAILURE"
        classification = "VERIFIED_IN_LAB" if resp.status_code == 200 else "NEGATIVE"
        facts = [
            {
                "fact_id": f"FACT-TGT-{target_id}",
                "fact_type": "TARGET",
                "subject": target_id,
                "value": target_id,
                "confidence": 1.0,
            }
        ]
        if resp.status_code == 200:
            facts.append({
                "fact_id": f"FACT-SVC-{target_id}",
                "fact_type": "SERVICE",
                "subject": target_id,
                "value": "HTTP",
                "confidence": 1.0,
            })
            facts.append({
                "fact_id": f"FACT-EP-ROOT-{target_id}",
                "fact_type": "ENDPOINT",
                "subject": target_id,
                "value": health_path,
                "confidence": 0.9,
            })
        ended_at_utc = _utc_now_iso()
        duration_ms = int(round((time.monotonic() - t0) * 1000))
        evidence_ids = [eid for eid in (intent_art_id, result_art_id) if eid]
        return CapabilityExecutionResult(
            action_id="ACTION-RECON-001",
            target_id=target_id,
            outcome=outcome,
            classification=classification,
            new_facts=facts,
            network_dispatch_count=1,
            intent_evidence_id=intent_art_id,
            result_evidence_id=result_art_id,
            details={"status_code": resp.status_code},
            started_at_utc=started_at_utc,
            ended_at_utc=ended_at_utc,
            duration_ms=duration_ms,
            evidence_ids=evidence_ids,
            probes=[probe],
        )


class PassiveSurfaceAnalyzer(BaseCapabilityExecutor):
    """Executor for ACTION-SCAN-001 (Passive Inventory Analysis — zero network dispatches)."""

    def execute(
        self,
        proposal: dict[str, Any],
        gate: CentralizedSafetyGate,
        recorder: DurableEvidenceRecorder,
        run_id: str,
        target_id: str,
        inventory: InventoryStore,
        approval: ApprovalToken | None,
    ) -> CapabilityExecutionResult:
        started_at_utc = _utc_now_iso()
        t0 = time.monotonic()
        candidate_facts: list[dict[str, Any]] = []
        seen_facts: set[tuple[Any, ...]] = set()

        def add_fact(key: tuple[Any, ...], fact: dict[str, Any]) -> None:
            # Scope deduplication to this analysis and to a single inventory
            # observation. Distinct pages, methods and form structures remain
            # distinct even when they happen to expose the same input.
            if key not in seen_facts:
                seen_facts.add(key)
                candidate_facts.append(fact)

        for path, item in inventory.items.items():
            clean_url = item.canonical_url.split("?")[0].split("#")[0]
            source_key = (item.source_observation_id, item.canonical_url, item.method)
            parsed_query = urllib.parse.urlsplit(item.path).query
            # Record query inputs on visited endpoint
            if parsed_query:
                for qk, qv in urllib.parse.parse_qsl(parsed_query, keep_blank_values=False):
                    add_fact((*source_key, "query", clean_url, str(qk)), {
                        "fact_id": f"FACT-PARAM-{uuid.uuid4().hex[:8]}",
                        "fact_type": "PARAMETER",
                        "subject": clean_url,
                        "value": str(qk),
                        "confidence": 0.85,
                    })
                    # An observed value that names a file/path is evidence the
                    # input carries a filesystem reference. Only a minimized
                    # marker is recorded; the value itself stays out of state.
                    from runtime.planners.web_planning_context import looks_like_path_value
                    if looks_like_path_value(qv):
                        marker_resource = urllib.parse.urlsplit(clean_url).path or "/"
                        if marker_resource != "/":
                            marker_resource = marker_resource.rstrip("/") or "/"
                        add_fact((*source_key, "query_path", clean_url, str(qk)), {
                            "fact_id": f"FACT-CAND-{uuid.uuid4().hex[:8]}",
                            "fact_type": "CANDIDATE_FINDING",
                            "subject": marker_resource,
                            "value": f"path_like_input_{qk}",
                            "confidence": 0.60,
                        })

            # Record form inputs with strict action and method provenance
            if item.forms:
                for form in item.forms:
                    raw_action = form.get("action", "").strip()
                    form_method = form.get("method", "GET").upper().strip()
                    form_target = urllib.parse.urljoin(item.canonical_url, raw_action) if raw_action else item.canonical_url
                    clean_form_target = form_target.split("?")[0].split("#")[0]
                    inputs = form.get("inputs", [])
                    is_credential_form = form_method == "POST" and any(
                        str(inp.get("type", "")).lower() == "password"
                        or any(part in str(inp.get("name", "")).lower()
                               for part in ("password", "passwd", "credential"))
                        for inp in inputs
                    )
                    # The whole observed form is part of the identity: two
                    # forms sharing an input name may carry different context.
                    form_key = json.dumps(form, sort_keys=True, ensure_ascii=True, separators=(",", ":"))

                    for inp in inputs:
                        inp_name = inp.get("name", "").strip()
                        if not inp_name:
                            continue
                        if form_method == "GET":
                            # Safe read-only query parameter input on actual form action endpoint
                            add_fact((*source_key, "form", clean_form_target, form_method, form_key, inp_name), {
                                "fact_id": f"FACT-PARAM-{uuid.uuid4().hex[:8]}",
                                "fact_type": "PARAMETER",
                                "subject": clean_form_target,
                                "value": str(inp_name),
                                "confidence": 0.85,
                            })
                        elif not is_credential_form:
                            # POST/mutating form input: record finding as CANDIDATE_FINDING (zero conversion to synthetic GET query parameter)
                            add_fact((*source_key, "form", clean_form_target, form_method, form_key, inp_name), {
                                "fact_id": f"FACT-CAND-{uuid.uuid4().hex[:8]}",
                                "fact_type": "CANDIDATE_FINDING",
                                "subject": clean_form_target,
                                "value": f"post_form_input_{inp_name}",
                                "confidence": 0.50,
                            })

                add_fact((*source_key, "form_summary", clean_url), {
                    "fact_id": f"FACT-CAND-{uuid.uuid4().hex[:8]}",
                    "fact_type": "CANDIDATE_FINDING",
                    "subject": clean_url,
                    "value": f"forms_inputs_count_{len(item.forms)}",
                    "confidence": 0.50,
                })

        if not candidate_facts:
            candidate_facts.append({
                "fact_id": f"FACT-NEG-{uuid.uuid4().hex[:8]}",
                "fact_type": "CONTROL",
                "subject": target_id,
                "value": "passive_clean_surface",
                "confidence": 0.90,
            })

        art = recorder.persist_phase_artifact("passive_scan_result", {
            "run_id": run_id,
            "target_id": target_id,
            "candidate_facts_count": len(candidate_facts),
        })
        emit_tool_progress({
            "stage": "ANALYZE_INVENTORY",
            "last_activity": f"Analyzed {len(inventory.items)} inventory item(s), {len(candidate_facts)} fact(s)",
            "dispatches_made": 0,
            "evidence_id": art["evidence_id"],
        })
        ended_at_utc = _utc_now_iso()
        duration_ms = int(round((time.monotonic() - t0) * 1000))

        return CapabilityExecutionResult(
            action_id="ACTION-SCAN-001",
            target_id=target_id,
            outcome="SUCCESS",
            classification="NEGATIVE",
            new_facts=candidate_facts,
            network_dispatch_count=0,
            result_evidence_id=art["evidence_id"],
            details={
                "candidate_facts_count": len(candidate_facts),
                "inventory_items_analyzed": len(inventory.items),
            },
            started_at_utc=started_at_utc,
            ended_at_utc=ended_at_utc,
            duration_ms=duration_ms,
            evidence_ids=[art["evidence_id"]],
        )


def _clean_form_target(item: InventoryItem, form: dict[str, Any]) -> str:
    target = urllib.parse.urljoin(item.canonical_url, form.get("action") or item.canonical_url)
    return urllib.parse.urlsplit(target).path.rstrip("/") or "/"


def _find_observed_form(
    inventory: InventoryStore,
    resource: str,
    parameter: str,
    method: str,
) -> tuple[InventoryItem, dict[str, Any]] | None:
    resource_path = urllib.parse.urlsplit(resource).path.rstrip("/") or "/"
    for item in inventory.items.values():
        for form in item.forms:
            if str(form.get("method", "GET")).upper() != method:
                continue
            if _clean_form_target(item, form) != resource_path:
                continue
            names = {str(inp.get("name", "")) for inp in form.get("inputs", [])}
            if parameter in names:
                return item, form
    return None


def _probe_form_method(
    inventory: InventoryStore,
    resource: str,
    parameter: str,
) -> str:
    """Pick the observation-proven method for one input.

    Provenance order: a query parameter on an observed GET URL, then a GET
    form, then a POST form. A query input therefore stays a GET probe even
    when the same resource also exposes an unrelated POST form with the same
    name. POST is only used when nothing GET-observable exposes the input.
    """
    if _observed_query_parameter(resource, parameter):
        return "GET"
    # The planner usually strips the query from resource_ref, so also look for
    # the parameter on URLs this run actually observed for the same path.
    if _observed_query_in_inventory(inventory, resource, parameter):
        return "GET"
    if _find_observed_form(inventory, resource, parameter, "GET") is not None:
        return "GET"
    if _find_observed_form(inventory, resource, parameter, "POST") is not None:
        return "POST"
    return "GET"


def _observed_query_in_inventory(
    inventory: InventoryStore,
    resource: str,
    parameter: str,
) -> bool:
    """True when a recorded GET URL for this path carried the parameter."""
    resource_path = urllib.parse.urlsplit(resource).path.rstrip("/") or "/"
    for item in inventory.items.values():
        if (urllib.parse.urlsplit(item.canonical_url).path.rstrip("/") or "/") != resource_path:
            continue
        query = urllib.parse.urlsplit(item.path).query
        if query and parameter in {name for name, _ in urllib.parse.parse_qsl(query)}:
            return True
    return False


def _observed_query_parameter(resource: str, parameter: str) -> bool:
    """True when the candidate URL itself carries this query parameter."""
    query = urllib.parse.urlsplit(resource).query
    if not query:
        return False
    return parameter in {name for name, _ in urllib.parse.parse_qsl(query)}


def observed_path_evidence(inventory: InventoryStore) -> set[tuple[str, str]]:
    """Collect (resource, parameter) pairs whose observed value looks like a path.

    The value is read from bounded inventory metadata that is already in memory.
    It is never copied into planner state or evidence; only membership leaves
    this function.
    """
    from runtime.planners.web_planning_context import looks_like_path_value

    evidence: set[tuple[str, str]] = set()
    for item in inventory.items.values():
        query = urllib.parse.urlsplit(item.path).query
        if not query:
            continue
        resource = urllib.parse.urlsplit(item.canonical_url).path or "/"
        if resource != "/":
            resource = resource.rstrip("/") or "/"
        for name, value in urllib.parse.parse_qsl(query, keep_blank_values=False):
            if looks_like_path_value(value):
                evidence.add((resource, name))
    return evidence


def _has_path_evidence(evidence: set[tuple[str, str]], resource: Any, parameter: Any) -> bool:
    """Match observed evidence for both relative and absolute resource forms."""
    from runtime.planners.web_planning_context import _canonical_resource

    canonical = _canonical_resource(resource)
    return (canonical, parameter) in evidence or (str(resource), parameter) in evidence


def _observed_get_baseline(
    inventory: InventoryStore,
    resource: str,
    parameter: str,
) -> str:
    # Prefer the value the target actually served for this input: a fabricated
    # baseline can turn a healthy endpoint into a 404 and mask every check.
    resource_path = urllib.parse.urlsplit(resource).path.rstrip("/") or "/"
    for item in inventory.items.values():
        if (urllib.parse.urlsplit(item.canonical_url).path.rstrip("/") or "/") != resource_path:
            continue
        for name, value in urllib.parse.parse_qsl(
                urllib.parse.urlsplit(item.path).query, keep_blank_values=False):
            if name == parameter and value:
                return value
    matched = _find_observed_form(inventory, resource, parameter, "GET")
    if matched is None:
        return "probe_test"
    _, form = matched
    for inp in form.get("inputs", []):
        if inp.get("name") != parameter:
            continue
        options = inp.get("options") or []
        selected = [str(opt.get("value", "")) for opt in options if opt.get("selected")]
        nonempty = [str(opt.get("value", "")) for opt in options if str(opt.get("value", ""))]
        if selected and selected[0]:
            return selected[0]
        if nonempty:
            return nonempty[0]
    return "probe_test"


def _prepare_observed_post_form(
    *,
    inventory: InventoryStore,
    resource: str,
    parameter: str,
    action_id: str,
    gate: CentralizedSafetyGate,
    run_id: str,
    target_id: str,
    approval: ApprovalToken | None,
) -> tuple[dict[str, str], dict[str, str], DispatchResponse | None, str | None]:
    """Refresh an observed form and keep its CSRF/session values in memory only."""
    matched = _find_observed_form(inventory, resource, parameter, "POST")
    if matched is None:
        return {}, {}, None, None
    item, metadata = matched
    response = gate.dispatch(DiscoveryRequest(
        run_id=run_id,
        target_id=target_id,
        action_id=action_id,
        url=item.canonical_url,
        method="GET",
        approval=approval,
    ))
    if (not response.durable_confirmed or response.outcome != "SUCCESS"
            or response.status_code != 200 or response.truncated or response.error_message):
        return {}, {}, response, "Observed POST form could not be refreshed safely"

    parsed = Forms(response.body)
    resource_path = urllib.parse.urlsplit(resource).path.rstrip("/") or "/"
    fields: dict[str, str] | None = None
    for form in parsed.forms:
        target = urllib.parse.urljoin(item.canonical_url, form.get("action") or item.canonical_url)
        target_path = urllib.parse.urlsplit(target).path.rstrip("/") or "/"
        candidate = {str(k): str(v) for k, v in form.get("fields", {}).items()}
        if form.get("method") == "POST" and target_path == resource_path and parameter in candidate:
            fields = candidate
            break
    if fields is None:
        return {}, {}, response, "Observed POST form changed before verification"

    input_types = {
        str(inp.get("name", "")): str(inp.get("type", "")).lower()
        for inp in metadata.get("inputs", [])
    }
    for name, value in list(fields.items()):
        if value:
            continue
        lowered = name.lower()
        if any(part in lowered for part in ("csrf", "token", "session", "secret")):
            return {}, {}, response, "Observed POST form control value is unavailable"
        if input_types.get(name) in {"number", "range", "hidden"} or lowered.endswith("_id") or lowered == "quantity":
            fields[name] = "1"
        else:
            fields[name] = "test"

    headers: dict[str, str] = {}
    cookie_header = response.headers.get("Set-Cookie") or response.headers.get("set-cookie") or ""
    if cookie_header:
        jar = SimpleCookie()
        try:
            jar.load(cookie_header)
        except Exception:
            return {}, {}, response, "Observed POST form session cookie is malformed"
        if "session" in jar and jar["session"].value:
            headers["Cookie"] = "session=" + jar["session"].value
    if any("csrf" in name.lower() for name in fields) and "Cookie" not in headers:
        return {}, {}, response, "Observed POST form session cookie is unavailable"
    return fields, headers, response, None


def _validated_probe_arguments(proposal: dict[str, Any], action_id: str) -> dict[str, Any]:
    """Resolve closed catalog choices before a verifier can dispatch."""
    arguments = proposal.get("arguments", {})
    action = get_action_registry().get_action(action_id)
    if action is None or not isinstance(arguments, dict) or validate_shape(arguments, action.argument_schema or {
        "type": "object", "additionalProperties": False,
    }):
        raise ValueError("INVALID_ACTION_ARGUMENTS")
    return arguments


def _selected_probe_method(
    arguments: dict[str, Any], inventory: InventoryStore, resource: str, parameter: str,
) -> str:
    method = arguments.get("method")
    if method is None:
        return _probe_form_method(inventory, resource, parameter)
    if (_find_observed_form(inventory, resource, parameter, method) is not None
            or method == "GET" and _observed_query_in_inventory(inventory, resource, parameter)):
        return method
    raise ValueError("INVALID_ACTION_ARGUMENTS:UNOBSERVED_PROBE_METHOD")


class SafeInputVerificationExecutor(BaseCapabilityExecutor):
    """Executor for ACTION-WEB-001 (Safe Input Injection / SQLi Verification).

    Enforces:
      - Bounded cyber-range test vectors only; zero arbitrary SQL generation.
      - Strictly dispatches through CentralizedSafetyGate.
      - Differential analysis: compares baseline response with syntax probe vectors.
      - Classification: NEGATIVE, SIGNAL, VERIFIED_IN_LAB, INCONCLUSIVE, REFUSED.
    """

    SQL_SYNTAX_ERROR_PATTERNS = [
        re.compile(r"syntax error", re.IGNORECASE),
        re.compile(r"sqlite3\.operationalerror", re.IGNORECASE),
        re.compile(r"unrecognized token", re.IGNORECASE),
        re.compile(r"sql logic error", re.IGNORECASE),
        re.compile(r"database error", re.IGNORECASE),
    ]

    def execute(
        self,
        proposal: dict[str, Any],
        gate: CentralizedSafetyGate,
        recorder: DurableEvidenceRecorder,
        run_id: str,
        target_id: str,
        inventory: InventoryStore,
        approval: ApprovalToken | None,
    ) -> CapabilityExecutionResult:
        started_at_utc = _utc_now_iso()
        t0 = time.monotonic()
        resource = proposal.get("resource_ref", "/")
        param = proposal.get("parameter_name", "q")
        clean_path = urllib.parse.urlsplit(str(resource)).path or "/"

        arguments = _validated_probe_arguments(proposal, "ACTION-WEB-001")

        responses: dict[str, DispatchResponse] = {}
        last_intent_id = None
        result_ids: list[str] = []
        all_evidence_ids: list[str] = []
        probes: list[dict[str, Any]] = []
        initial_dispatch_count = gate.network_dispatch_count
        dispatches_made = 0
        classification = "INCONCLUSIVE"
        reason = "Incomplete response set during bounded differential probe"
        # Structural evidence for decision-layer review; raw bodies never leave
        # this scope. Both default to False so an aborted probe is unverifiable.
        control_complete = False
        signal_observed = False

        is_post_form = _selected_probe_method(arguments, inventory, resource, param) == "POST"
        default_form_fields: dict[str, str] = {}
        request_headers: dict[str, str] = {}
        can_probe = True
        if is_post_form:
            initial_artifact_count = len(recorder.artifacts)
            default_form_fields, request_headers, bootstrap, preparation_error = _prepare_observed_post_form(
                inventory=inventory,
                resource=resource,
                parameter=param,
                action_id="ACTION-WEB-001",
                gate=gate,
                run_id=run_id,
                target_id=target_id,
                approval=approval,
            )
            dispatches_made = gate.network_dispatch_count - initial_dispatch_count
            boot_intent_id = None
            boot_result_id = None
            for artifact in recorder.artifacts[initial_artifact_count:]:
                evidence_id = artifact.get("evidence_id", "")
                if evidence_id:
                    all_evidence_ids.append(evidence_id)
                if evidence_id.startswith("EV-RESULT-"):
                    result_ids.append(evidence_id)
                    boot_result_id = evidence_id
                elif evidence_id.startswith("EV-INTENT-"):
                    last_intent_id = evidence_id
                    boot_intent_id = evidence_id
            if bootstrap is not None:
                probes.append({
                    "stage": "POST_FORM_REFRESH",
                    "method": "GET",
                    "path": clean_path,
                    "http_status": bootstrap.status_code,
                    "outcome": bootstrap.outcome,
                    "intent_evidence_id": boot_intent_id,
                    "result_evidence_id": boot_result_id,
                })
                emit_tool_progress({
                    "stage": "POST_FORM_REFRESH",
                    "last_activity": f"Refreshed POST form at {clean_path} -> HTTP {bootstrap.status_code}",
                    "dispatches_made": dispatches_made,
                    "http_status": bootstrap.status_code,
                    "evidence_id": boot_result_id,
                })
            if bootstrap is not None and (gate.halted_due_to_evidence or (
                not bootstrap.durable_confirmed and (
                    bootstrap.outcome != "DENIED" or "EVIDENCE" in (bootstrap.refusal_reason or "")
                )
            )):
                raise EvidenceFailure(bootstrap.refusal_reason or "Gate halted due to evidence failure")
            if preparation_error:
                can_probe = False
                if bootstrap is not None and (bootstrap.outcome == "DENIED" or bootstrap.refusal_reason):
                    classification = "REFUSED"
                    reason = "Safety Gate refused POST form refresh: " + (bootstrap.refusal_reason or bootstrap.outcome)
                else:
                    reason = preparation_error

        baseline_value = (
            default_form_fields.get(param, "test") if is_post_form
            else _observed_get_baseline(inventory, resource, param)
        )
        vectors = [
            ("baseline", baseline_value),
            ("quote", baseline_value + "'"),
            ("balance", baseline_value + "''"),
        ]
        family = arguments.get("probe_family")
        if family is not None:
            # The balanced differential needs both preceding controls.
            vectors = vectors[:{"baseline": 1, "quote": 2, "balance": 3}[family]]

        for label, vector_val in vectors if can_probe else []:
            if is_post_form:
                form_payload = dict(default_form_fields)
                form_payload[param] = vector_val
                full_url = f"{gate.base_origin}{clean_path}"
                req = DiscoveryRequest(
                    run_id=run_id,
                    target_id=target_id,
                    action_id="ACTION-WEB-001",
                    url=full_url,
                    method="POST",
                    headers=request_headers,
                    form=form_payload,
                    approval=approval,
                )
            else:
                parsed = urllib.parse.urlsplit(resource)
                query_dict = dict(urllib.parse.parse_qsl(parsed.query))
                query_dict[param] = vector_val
                encoded_query = urllib.parse.urlencode(query_dict)
                full_path = f"{parsed.path}?{encoded_query}"
                full_url = f"{gate.base_origin}{full_path}"

                req = DiscoveryRequest(
                    run_id=run_id,
                    target_id=target_id,
                    action_id="ACTION-WEB-001",
                    url=full_url,
                    method="GET",
                    approval=approval,
                )
            initial_artifact_count = len(recorder.artifacts)
            resp = gate.dispatch(req)
            dispatches_made = gate.network_dispatch_count - initial_dispatch_count

            # A pre-dispatch refusal has no dispatched result to confirm durably.
            if gate.halted_due_to_evidence or (
                not resp.durable_confirmed and (
                    resp.outcome != "DENIED" or "EVIDENCE" in (resp.refusal_reason or "")
                )
            ):
                raise EvidenceFailure(resp.refusal_reason or "Gate halted due to evidence failure")

            responses[label] = resp

            # Each control/probe must refer to its own newly recorded evidence.
            probe_intent_id = None
            probe_result_id = None
            for art in recorder.artifacts[initial_artifact_count:]:
                ev = art.get("evidence_id", "")
                if ev:
                    all_evidence_ids.append(ev)
                if ev.startswith("EV-RESULT-"):
                    result_ids.append(ev)
                    last_result_id = ev
                    probe_result_id = ev
                elif ev.startswith("EV-INTENT-"):
                    last_intent_id = ev
                    probe_intent_id = ev
            stage_name = f"PROBE_{label.upper()}"
            probes.append({
                "stage": stage_name,
                "method": req.method,
                "path": clean_path,
                "http_status": resp.status_code,
                "outcome": resp.outcome,
                "intent_evidence_id": probe_intent_id,
                "result_evidence_id": probe_result_id,
            })
            emit_tool_progress({
                "stage": stage_name,
                "last_activity": f"SQLi {label} probe {req.method} {clean_path} ({param}) -> HTTP {resp.status_code}",
                "dispatches_made": dispatches_made,
                "http_status": resp.status_code,
                "evidence_id": probe_result_id,
            })

            if resp.outcome == "DENIED" or resp.refusal_reason:
                classification = "REFUSED"
                reason = "Safety Gate refused bounded SQL syntax probe: " + (resp.refusal_reason or resp.outcome)
                break
            if resp.outcome not in {"SUCCESS", "FAILURE"} or resp.error_message or not 100 <= resp.status_code <= 599:
                reason = f"Incomplete {label} response during bounded SQL syntax probe"
                break
            if resp.truncated:
                reason = f"Truncated {label} response during bounded SQL syntax probe"
                break
            accepted_control_statuses = {200} if not is_post_form else {200, 201, 204, 302, 303}
            validation_rejected = resp.status_code in {400, 409, 422} and resp.outcome == "FAILURE"
            if label == "baseline":
                if resp.status_code not in accepted_control_statuses or resp.outcome != "SUCCESS" or any(
                    p.search(resp.body) for p in self.SQL_SYNTAX_ERROR_PATTERNS
                ):
                    reason = f"Invalid {label} control during bounded SQL syntax probe"
                    break
            elif label == "quote" and not (
                resp.status_code == 200 and resp.outcome == "SUCCESS"
                or 500 <= resp.status_code <= 599
                or validation_rejected
            ):
                reason = "Invalid quote response during bounded SQL syntax probe"
                break
            elif label == "balance" and not (
                resp.status_code in accepted_control_statuses
                and resp.outcome == "SUCCESS"
                and not any(pattern.search(resp.body) for pattern in self.SQL_SYNTAX_ERROR_PATTERNS)
                or validation_rejected and responses["quote"].status_code in {400, 409, 422}
            ):
                reason = "Invalid balance control during bounded SQL syntax probe"
                break
        else:
            if not can_probe or "quote" not in responses:
                resp_quote = None
                quote_has_err = False
            else:
                # ponytail: verifies syntax-error differentials only; impact needs a separately approved capability.
                resp_quote = responses["quote"]
                quote_has_err = any(p.search(resp_quote.body) for p in self.SQL_SYNTAX_ERROR_PATTERNS)
            # The three probes must have survived the per-probe validation above,
            # which is what makes the differential interpretable at all.
            control_complete = can_probe and set(responses) == {"baseline", "quote", "balance"}
            signal_observed = quote_has_err

            if not can_probe:
                pass
            elif "balance" not in responses:
                reason = "Selected SQL syntax vector lacks the full differential control set"
            elif (
                resp_quote.status_code in {400, 409, 422}
                and responses["balance"].status_code in {400, 409, 422}
            ):
                classification = "NEGATIVE"
                reason = "Bounded syntax vectors were rejected consistently by observed input validation"
            elif quote_has_err:
                classification = "VERIFIED_IN_LAB"
                reason = "Differential SQL syntax error observed on unescaped quote with recovery on balanced quote"
            elif resp_quote.status_code >= 500:
                classification = "SIGNAL"
                reason = "HTTP 5xx status differential observed on probe quote; syntax error signature unverified"
            else:
                # Bounded differential probe observed no syntax errors
                classification = "NEGATIVE"
                reason = "No SQL syntax anomaly observed for bounded syntax probe vectors (probe_test', probe_test'')"

        finding_id = f"FIND-SQLI-{uuid.uuid4().hex[:8]}"
        conf = 0.95 if classification == "VERIFIED_IN_LAB" else (0.60 if classification == "NEGATIVE" else 0.50)
        finding = VerificationFinding(
            finding_id=finding_id,
            family="SQL_INJECTION",
            classification=classification,
            resource_ref=resource,
            input_ref=param,
            source_observation_refs=proposal.get("evidence_refs", []),
            verification_action="ACTION-WEB-001",
            result_evidence_refs=result_ids,
            confidence=conf,
            limitations=[
                "Bounded differential probing with harmless syntax vectors only; zero arbitrary SQL execution",
                "Syntax-error differential only; does not demonstrate data access or authentication bypass",
            ],
            reason=reason,
        )

        fact = {
            "fact_id": f"FACT-SQLI-{uuid.uuid4().hex[:8]}",
            "fact_type": "ACTION_OUTCOME",
            "subject": f"ACTION-WEB-001:{resource}:{param}",
            "value": classification,
            "confidence": finding.confidence,
        }

        # Persist summary verification artifact
        art = recorder.persist_phase_artifact("action_web_001_verification", {
            "run_id": run_id,
            "target_id": target_id,
            "action_id": "ACTION-WEB-001",
            "resource": resource,
            "parameter": param,
            "classification": classification,
            "reason": reason,
            "finding": asdict(finding),
            "dispatches_made": dispatches_made,
            "guard_inputs": {
                "control_complete": control_complete,
                "signal_observed": signal_observed,
                "probe_count": len(probes),
                "expected_probe_count": 3,
            },
        })
        all_evidence_ids.append(art["evidence_id"])
        ended_at_utc = _utc_now_iso()
        duration_ms = int(round((time.monotonic() - t0) * 1000))

        return CapabilityExecutionResult(
            action_id="ACTION-WEB-001",
            target_id=target_id,
            outcome="DENIED" if classification == "REFUSED" else (
                "FAILURE" if classification == "INCONCLUSIVE" else "SUCCESS"
            ),
            classification=classification,
            findings=[finding],
            new_facts=[fact],
            network_dispatch_count=dispatches_made,
            intent_evidence_id=last_intent_id,
            result_evidence_id=art["evidence_id"],
            details={"reason": reason, "classification": classification},
            started_at_utc=started_at_utc,
            ended_at_utc=ended_at_utc,
            duration_ms=duration_ms,
            evidence_ids=list(dict.fromkeys(all_evidence_ids)),
            probes=probes,
        )


class SafeReflectionVerificationExecutor(BaseCapabilityExecutor):
    """Executor for ACTION-WEB-002 (Safe Script Injection / Reflection Verification).

    Enforces:
      - Harmless inert marker fixtures only; zero executable JS, zero cookie theft.
      - Evaluates reflection, context, and HTML output encoding.
      - Classification: NEGATIVE, SIGNAL, VERIFIED_IN_LAB, INCONCLUSIVE.
    """

    def execute(
        self,
        proposal: dict[str, Any],
        gate: CentralizedSafetyGate,
        recorder: DurableEvidenceRecorder,
        run_id: str,
        target_id: str,
        inventory: InventoryStore,
        approval: ApprovalToken | None,
    ) -> CapabilityExecutionResult:
        started_at_utc = _utc_now_iso()
        t0 = time.monotonic()
        resource = proposal.get("resource_ref", "/")
        param = proposal.get("parameter_name", "q")
        clean_path = urllib.parse.urlsplit(str(resource)).path or "/"

        arguments = _validated_probe_arguments(proposal, "ACTION-WEB-002")

        # Inert markers
        marker_id = uuid.uuid4().hex[:8]
        inert_tag_marker = f"<shoplab_sentinel_{marker_id}>"
        escaped_tag_marker = f"&lt;shoplab_sentinel_{marker_id}&gt;"
        probe_family = arguments.get("probe_family", "inert_tag_marker")
        probe_marker = {"inert_tag_marker": inert_tag_marker,
                        "escaped_tag_marker": escaped_tag_marker}[probe_family]
        # Sending an already-escaped marker cannot prove the server escapes input:
        # an unchanged echo reproduces it verbatim. Only the raw-marker family
        # carries the differential control needed to infer server-side escaping.
        sent_raw_marker = probe_family == "inert_tag_marker"

        last_intent_id = None
        last_result_id = None
        result_ids: list[str] = []
        all_evidence_ids: list[str] = []
        probes: list[dict[str, Any]] = []
        initial_dispatch_count = gate.network_dispatch_count
        dispatches_made = 0
        classification = "INCONCLUSIVE"
        reason = "Incomplete response during bounded reflection probe"
        # Raw-marker family carries the differential control; an escaped echo
        # proves nothing. Both flags express what the body showed, not a label.
        control_complete = False
        signal_observed = False

        # Check if input belongs to a discovered POST form
        is_post_form = _selected_probe_method(arguments, inventory, resource, param) == "POST"
        default_form_fields: dict[str, str] = {}
        request_headers: dict[str, str] = {}
        can_probe = True
        preparation_error: str | None = None
        if is_post_form:
            initial_artifact_count = len(recorder.artifacts)
            default_form_fields, request_headers, bootstrap, preparation_error = _prepare_observed_post_form(
                inventory=inventory,
                resource=resource,
                parameter=param,
                action_id="ACTION-WEB-002",
                gate=gate,
                run_id=run_id,
                target_id=target_id,
                approval=approval,
            )
            dispatches_made = gate.network_dispatch_count - initial_dispatch_count
            boot_intent_id = None
            boot_result_id = None
            for artifact in recorder.artifacts[initial_artifact_count:]:
                evidence_id = artifact.get("evidence_id", "")
                if evidence_id:
                    all_evidence_ids.append(evidence_id)
                if evidence_id.startswith("EV-RESULT-"):
                    result_ids.append(evidence_id)
                    last_result_id = evidence_id
                    boot_result_id = evidence_id
                elif evidence_id.startswith("EV-INTENT-"):
                    last_intent_id = evidence_id
                    boot_intent_id = evidence_id
            if bootstrap is not None:
                probes.append({
                    "stage": "POST_FORM_REFRESH",
                    "method": "GET",
                    "path": clean_path,
                    "http_status": bootstrap.status_code,
                    "outcome": bootstrap.outcome,
                    "intent_evidence_id": boot_intent_id,
                    "result_evidence_id": boot_result_id,
                })
                emit_tool_progress({
                    "stage": "POST_FORM_REFRESH",
                    "last_activity": f"Refreshed POST form at {clean_path} -> HTTP {bootstrap.status_code}",
                    "dispatches_made": dispatches_made,
                    "http_status": bootstrap.status_code,
                    "evidence_id": boot_result_id,
                })
            if bootstrap is not None and (gate.halted_due_to_evidence or (
                not bootstrap.durable_confirmed and (
                    bootstrap.outcome != "DENIED" or "EVIDENCE" in (bootstrap.refusal_reason or "")
                )
            )):
                raise EvidenceFailure(bootstrap.refusal_reason or "Gate halted due to evidence failure")
            if preparation_error:
                can_probe = False
                if bootstrap is not None and (bootstrap.outcome == "DENIED" or bootstrap.refusal_reason):
                    classification = "REFUSED"
                    reason = "Safety Gate refused POST form refresh: " + (bootstrap.refusal_reason or bootstrap.outcome)
                else:
                    reason = preparation_error

        if not can_probe:
            if bootstrap is not None and (bootstrap.outcome == "DENIED" or bootstrap.refusal_reason):
                classification = "REFUSED"
                reason = "Safety Gate refused POST form refresh: " + (bootstrap.refusal_reason or bootstrap.outcome)
            else:
                classification = "INCONCLUSIVE"
                reason = preparation_error or "Observed POST form could not be refreshed safely"
        else:
            if is_post_form:
                form_payload = dict(default_form_fields)
                form_payload[param] = probe_marker
                full_url = f"{gate.base_origin}{clean_path}"
                req = DiscoveryRequest(
                    run_id=run_id,
                    target_id=target_id,
                    action_id="ACTION-WEB-002",
                    url=full_url,
                    method="POST",
                    headers=request_headers,
                    form=form_payload,
                    approval=approval,
                )
            else:
                parsed = urllib.parse.urlsplit(resource)
                query_dict = dict(urllib.parse.parse_qsl(parsed.query))
                query_dict[param] = probe_marker
                encoded_query = urllib.parse.urlencode(query_dict)
                full_path = f"{parsed.path}?{encoded_query}"
                full_url = f"{gate.base_origin}{full_path}"

                req = DiscoveryRequest(
                    run_id=run_id,
                    target_id=target_id,
                    action_id="ACTION-WEB-002",
                    url=full_url,
                    method="GET",
                    approval=approval,
                )

            initial_artifact_count = len(recorder.artifacts)
            resp = gate.dispatch(req)
            dispatches_made = gate.network_dispatch_count - initial_dispatch_count
            if gate.halted_due_to_evidence or (
                not resp.durable_confirmed and (
                    resp.outcome != "DENIED" or "EVIDENCE" in (resp.refusal_reason or "")
                )
            ):
                raise EvidenceFailure(resp.refusal_reason or "Gate halted due to evidence failure")

            probe_intent_id = None
            probe_result_id = None
            for art in recorder.artifacts[initial_artifact_count:]:
                ev = art.get("evidence_id", "")
                if ev:
                    all_evidence_ids.append(ev)
                if ev.startswith("EV-RESULT-"):
                    result_ids.append(ev)
                    last_result_id = ev
                    probe_result_id = ev
                elif ev.startswith("EV-INTENT-"):
                    last_intent_id = ev
                    probe_intent_id = ev
            probes.append({
                "stage": "PROBE_REFLECTION",
                "method": req.method,
                "path": clean_path,
                "http_status": resp.status_code,
                "outcome": resp.outcome,
                "intent_evidence_id": probe_intent_id,
                "result_evidence_id": probe_result_id,
            })
            emit_tool_progress({
                "stage": "PROBE_REFLECTION",
                "last_activity": f"XSS reflection probe {req.method} {clean_path} ({param}) -> HTTP {resp.status_code}",
                "dispatches_made": dispatches_made,
                "http_status": resp.status_code,
                "evidence_id": probe_result_id,
            })

            body = resp.body or ""
            content_type = resp.headers.get("Content-Type") or resp.headers.get("content-type") or ""

            if resp.outcome == "DENIED" or resp.refusal_reason:
                classification = "REFUSED"
                reason = "Safety Gate refused bounded reflection probe: " + (resp.refusal_reason or resp.outcome)
            elif (
                resp.outcome not in {"SUCCESS", "FAILURE"}
                or resp.error_message
                or resp.truncated
                or not 100 <= resp.status_code <= 599
            ):
                classification = "INCONCLUSIVE"
                reason = "Incomplete response during bounded reflection probe"
            elif resp.status_code not in ({200, 201, 204, 302, 303} if is_post_form else {200}) and not (
                resp.status_code in {400, 409, 422} and resp.outcome == "FAILURE"
            ):
                classification = "INCONCLUSIVE"
                reason = f"Unexpected HTTP status {resp.status_code} during bounded reflection probe"
            elif inert_tag_marker in body and "text/html" in content_type.lower():
                # Raw unencoded tag marker reflected in HTML body
                classification = "VERIFIED_IN_LAB"
                reason = "Inert HTML sentinel reflected unescaped in HTML response body"
            elif escaped_tag_marker in body and sent_raw_marker:
                # Server turned the RAW marker into its escaped form: real evidence.
                classification = "NEGATIVE"
                reason = "Inert sentinel is properly HTML-escaped (&lt;...&gt;) in observed response body context"
            elif escaped_tag_marker in body:
                # The escaped family was sent; its echo proves nothing about escaping.
                classification = "INCONCLUSIVE"
                reason = ("Escaped marker family was submitted; an unchanged echo reproduces it, "
                          "so this response cannot evidence server-side escaping")
            elif marker_id in body:
                # Substring reflected in non-HTML or neutral text context
                classification = "SIGNAL"
                reason = "Inert marker reflected in response body without raw HTML tag execution context"
            elif resp.status_code in {400, 409, 422} and resp.outcome == "FAILURE":
                classification = "NEGATIVE"
                reason = "Inert probe marker was rejected by observed target input validation"
            else:
                # Marker not reflected
                classification = "NEGATIVE"
                reason = "Inert probe marker was not reflected in observed target response body"

            # Structural reading of the same body, independent of the label above.
            usable_probe = (resp.outcome in {"SUCCESS", "FAILURE"}
                            and not resp.error_message and not resp.truncated
                            and 100 <= resp.status_code <= 599)
            control_complete = bool(can_probe and usable_probe and sent_raw_marker)
            signal_observed = bool(inert_tag_marker in body and "text/html" in content_type.lower())

        finding_id = f"FIND-XSS-{uuid.uuid4().hex[:8]}"
        conf = 0.95 if classification == "VERIFIED_IN_LAB" else (
            0.75 if "escaped" in reason else (0.50 if classification in {"INCONCLUSIVE", "REFUSED"} else 0.60)
        )
        finding = VerificationFinding(
            finding_id=finding_id,
            family="SCRIPT_INJECTION",
            classification=classification,
            resource_ref=resource,
            input_ref=param,
            source_observation_refs=proposal.get("evidence_refs", []),
            verification_action="ACTION-WEB-002",
            result_evidence_refs=result_ids if result_ids else ([last_result_id] if last_result_id else []),
            confidence=conf,
            limitations=["Inert marker fixtures only; zero executable JS, zero token extraction, zero browser takeover"],
            reason=reason,
        )

        fact = {
            "fact_id": f"FACT-XSS-{uuid.uuid4().hex[:8]}",
            "fact_type": "ACTION_OUTCOME",
            "subject": f"ACTION-WEB-002:{resource}:{param}",
            "value": classification,
            "confidence": finding.confidence,
        }

        art = recorder.persist_phase_artifact("action_web_002_verification", {
            "run_id": run_id,
            "target_id": target_id,
            "action_id": "ACTION-WEB-002",
            "resource": resource,
            "parameter": param,
            "classification": classification,
            "reason": reason,
            "finding": asdict(finding),
            "dispatches_made": dispatches_made,
            "guard_inputs": {
                "control_complete": control_complete,
                "signal_observed": signal_observed,
                "probe_count": len(probes),
                "expected_probe_count": 1,
            },
        })
        all_evidence_ids.append(art["evidence_id"])
        ended_at_utc = _utc_now_iso()
        duration_ms = int(round((time.monotonic() - t0) * 1000))

        return CapabilityExecutionResult(
            action_id="ACTION-WEB-002",
            target_id=target_id,
            outcome="DENIED" if classification == "REFUSED" else (
                "FAILURE" if classification == "INCONCLUSIVE" else "SUCCESS"
            ),
            classification=classification,
            findings=[finding],
            new_facts=[fact],
            network_dispatch_count=dispatches_made,
            intent_evidence_id=last_intent_id,
            result_evidence_id=art["evidence_id"],
            details={"reason": reason, "classification": classification},
            started_at_utc=started_at_utc,
            ended_at_utc=ended_at_utc,
            duration_ms=duration_ms,
            evidence_ids=list(dict.fromkeys(all_evidence_ids)),
            probes=probes,
        )


class SafePathFixtureVerificationExecutor(BaseCapabilityExecutor):
    """Executor for ACTION-WEB-003 (Safe Path Handling / Traversal Verification).

    Enforces:
      - NEVER reads /etc/passwd, win.ini, .env, SSH keys, credentials, or host filesystem.
      - Probes exclusively with approved lab fixture sentinel (LAB_TRAVERSAL_SENTINEL).
      - If sentinel fixture is unavailable or host files are required: CAPABILITY_BLOCKED.
      - Classification: NEGATIVE, SIGNAL, VERIFIED_IN_LAB, INCONCLUSIVE, REFUSED.
    """

    SAFE_SENTINEL = "LAB_TRAVERSAL_SENTINEL"

    def execute(
        self,
        proposal: dict[str, Any],
        gate: CentralizedSafetyGate,
        recorder: DurableEvidenceRecorder,
        run_id: str,
        target_id: str,
        inventory: InventoryStore,
        approval: ApprovalToken | None,
    ) -> CapabilityExecutionResult:
        started_at_utc = _utc_now_iso()
        t0 = time.monotonic()
        resource = proposal.get("resource_ref", "/")
        param = proposal.get("parameter_name", "file")
        clean_path = urllib.parse.urlsplit(str(resource)).path or "/"
        arguments = _validated_probe_arguments(proposal, "ACTION-WEB-003")
        if "method" in arguments:
            _selected_probe_method(arguments, inventory, resource, param)
        from runtime.planners.web_planning_context import is_path_like
        # Evidence comes from the observed inventory, not from the route name.
        # The raw value stays in memory; only a boolean is recorded.
        evidence = observed_path_evidence(inventory)
        if not is_path_like(str(resource), param, evidence=evidence):
            reason = "Observed input is not file/path-like; bounded path traversal verification was not dispatched"
            finding = VerificationFinding(
                finding_id=f"FIND-PATH-{uuid.uuid4().hex[:8]}", family="PATH_TRAVERSAL",
                classification="INCONCLUSIVE", resource_ref=resource, input_ref=param,
                source_observation_refs=proposal.get("evidence_refs", []),
                verification_action="ACTION-WEB-003", result_evidence_refs=[], confidence=0.3,
                limitations=["Requires an observed file/path-like input before dispatch"], reason=reason,
            )
            artifact = recorder.persist_phase_artifact("action_web_003_verification", {
                "run_id": run_id, "target_id": target_id, "action_id": "ACTION-WEB-003",
                "resource": resource, "parameter": param, "classification": "INCONCLUSIVE",
                "reason": reason, "finding": asdict(finding), "dispatches_made": 0,
                "guard_inputs": {
                    "control_complete": False, "signal_observed": False,
                    "probe_count": 0, "expected_probe_count": 1,
                },
            })
            finding.result_evidence_refs = [artifact["evidence_id"]]
            ended_at_utc = _utc_now_iso()
            duration_ms = int(round((time.monotonic() - t0) * 1000))
            return CapabilityExecutionResult(
                action_id="ACTION-WEB-003", target_id=target_id, outcome="NOT_APPLICABLE",
                classification="INCONCLUSIVE", findings=[finding], network_dispatch_count=0,
                new_facts=[{"fact_id": f"FACT-PATH-{uuid.uuid4().hex[:8]}",
                            "fact_type": "ACTION_OUTCOME", "subject": f"ACTION-WEB-003:{resource}:{param}",
                            "value": "INCONCLUSIVE", "confidence": 1.0}],
                result_evidence_id=artifact["evidence_id"], details={"reason": reason},
                started_at_utc=started_at_utc, ended_at_utc=ended_at_utc, duration_ms=duration_ms,
                evidence_ids=[artifact["evidence_id"]], probes=[],
            )

        # Construct bounded traversal probe using SAFE sentinel ONLY
        traversal_probe = {"traversal_probe": f"../../../{self.SAFE_SENTINEL}"}[
            arguments.get("probe_family", "traversal_probe")]

        parsed = urllib.parse.urlsplit(resource)
        query_dict = dict(urllib.parse.parse_qsl(parsed.query))
        query_dict[param] = traversal_probe
        encoded_query = urllib.parse.urlencode(query_dict)
        full_path = f"{parsed.path}?{encoded_query}"
        full_url = f"{gate.base_origin}{full_path}"

        req = DiscoveryRequest(
            run_id=run_id,
            target_id=target_id,
            action_id="ACTION-WEB-003",
            url=full_url,
            method="GET",
            approval=approval,
        )
        initial_dispatch_count = gate.network_dispatch_count
        initial_artifact_count = len(recorder.artifacts)
        resp = gate.dispatch(req)
        dispatches_made = gate.network_dispatch_count - initial_dispatch_count
        if gate.halted_due_to_evidence or (
            not resp.durable_confirmed and "EVIDENCE" in (resp.refusal_reason or "")
        ):
            raise EvidenceFailure(resp.refusal_reason or "Gate halted due to evidence failure")

        last_intent_id = None
        last_result_id = None
        all_evidence_ids: list[str] = []
        # Only artifacts created by this dispatch belong to this probe.
        for art in recorder.artifacts[initial_artifact_count:]:
            ev = art.get("evidence_id", "")
            if ev:
                all_evidence_ids.append(ev)
            if ev.startswith("EV-RESULT-"):
                last_result_id = ev
            elif ev.startswith("EV-INTENT-"):
                last_intent_id = ev
        probes = [{
            "stage": "PROBE_TRAVERSAL",
            "method": "GET",
            "path": clean_path,
            "http_status": resp.status_code,
            "outcome": resp.outcome,
            "intent_evidence_id": last_intent_id,
            "result_evidence_id": last_result_id,
        }]
        emit_tool_progress({
            "stage": "PROBE_TRAVERSAL",
            "last_activity": f"Path traversal probe GET {clean_path} ({param}) -> HTTP {resp.status_code}",
            "dispatches_made": dispatches_made,
            "http_status": resp.status_code,
            "evidence_id": last_result_id,
        })

        body = resp.body or ""

        # A search page may echo the submitted traversal string. Treat that as
        # a signal only; confirmation requires the sentinel independently of
        # the supplied probe text.
        reflected_probe = traversal_probe in body or urllib.parse.quote(traversal_probe) in body
        # Every conclusion needs a usable control: the endpoint must have
        # answered the probe with HTTP 200. A 5xx, an unfollowed redirect, a
        # 4xx from an unproven control and a truncated body prove nothing, and
        # a sentinel inside such a body is not proof of traversal either.
        eligible_response = (
            resp.outcome == "SUCCESS" and resp.status_code == 200
            and not resp.error_message and not resp.truncated
        )
        if resp.outcome == "DENIED" or resp.refusal_reason:
            # A refusal before dispatch proves nothing about the input.
            classification = "REFUSED"
            reason = "Safety Gate refused bounded path traversal probe: " + (
                resp.refusal_reason or resp.outcome)
        elif (resp.outcome not in {"SUCCESS", "FAILURE"} or resp.error_message
              or not 100 <= resp.status_code <= 599):
            classification = "INCONCLUSIVE"
            reason = "Incomplete response during bounded path traversal probe"
        elif resp.truncated:
            classification = "INCONCLUSIVE"
            reason = "Truncated response during bounded path traversal probe"
        elif not eligible_response:
            classification = "INCONCLUSIVE"
            reason = f"Ineligible HTTP {resp.status_code} response during bounded path traversal probe"
        elif self.SAFE_SENTINEL in body and not reflected_probe:
            classification = "VERIFIED_IN_LAB"
            reason = "Approved lab traversal sentinel was successfully retrieved via traversal sequence"
        elif reflected_probe:
            classification = "SIGNAL"
            reason = "Traversal probe was reflected by the response; sentinel file retrieval was not demonstrated"
        else:
            classification = "NEGATIVE"
            reason = "No sentinel disclosure observed for bounded LAB_TRAVERSAL_SENTINEL fixture probe"

        control_complete = bool(eligible_response)
        signal_observed = bool(self.SAFE_SENTINEL in body and not reflected_probe)

        finding_id = f"FIND-PATH-{uuid.uuid4().hex[:8]}"
        conf = (0.95 if classification == "VERIFIED_IN_LAB"
                else 0.60 if classification == "NEGATIVE" else 0.30)
        finding = VerificationFinding(
            finding_id=finding_id,
            family="PATH_TRAVERSAL",
            classification=classification,
            resource_ref=resource,
            input_ref=param,
            source_observation_refs=proposal.get("evidence_refs", []),
            verification_action="ACTION-WEB-003",
            result_evidence_refs=[last_result_id] if last_result_id else [],
            confidence=conf,
            limitations=["Harmless LAB_TRAVERSAL_SENTINEL probe only; zero host file access (/etc/passwd, win.ini forbidden)"],
            reason=reason,
            path_input_evidence=_has_path_evidence(evidence, resource, param),
        )

        fact = {
            "fact_id": f"FACT-PATH-{uuid.uuid4().hex[:8]}",
            "fact_type": "ACTION_OUTCOME",
            "subject": f"ACTION-WEB-003:{resource}:{param}",
            "value": classification,
            "confidence": finding.confidence,
        }

        art = recorder.persist_phase_artifact("action_web_003_verification", {
            "run_id": run_id,
            "target_id": target_id,
            "action_id": "ACTION-WEB-003",
            "resource": resource,
            "parameter": param,
            "classification": classification,
            "reason": reason,
            "finding": asdict(finding),
            "dispatches_made": dispatches_made,
            "path_input_evidence": _has_path_evidence(evidence, resource, param),
            "guard_inputs": {
                "control_complete": control_complete,
                "signal_observed": signal_observed,
                "probe_count": len(probes),
                "expected_probe_count": 1,
            },
        })
        all_evidence_ids.append(art["evidence_id"])
        ended_at_utc = _utc_now_iso()
        duration_ms = int(round((time.monotonic() - t0) * 1000))

        return CapabilityExecutionResult(
            action_id="ACTION-WEB-003",
            target_id=target_id,
            outcome="DENIED" if classification == "REFUSED" else (
                "FAILURE" if classification == "INCONCLUSIVE" else "SUCCESS"
            ),
            classification=classification,
            findings=[finding],
            new_facts=[fact],
            network_dispatch_count=dispatches_made,
            intent_evidence_id=last_intent_id,
            result_evidence_id=art["evidence_id"],
            details={"reason": reason, "classification": classification},
            started_at_utc=started_at_utc,
            ended_at_utc=ended_at_utc,
            duration_ms=duration_ms,
            evidence_ids=list(dict.fromkeys(all_evidence_ids)),
            probes=probes,
        )


def _header_value(headers: Any, name: str) -> str:
    """Case-insensitive response header lookup on a plain mapping."""
    if not isinstance(headers, dict):
        return ""
    wanted = name.lower()
    for key, value in headers.items():
        if str(key).lower() == wanted and isinstance(value, str):
            return value
    return ""


def _is_complete_dispatch(resp: Any) -> bool:
    return bool(
        resp is not None
        and getattr(resp, "durable_confirmed", False) is True
        and getattr(resp, "outcome", "") in {"SUCCESS", "FAILURE"}
        and isinstance(getattr(resp, "status_code", None), int)
        and 100 <= resp.status_code <= 599
        and not getattr(resp, "error_message", None)
        and not getattr(resp, "truncated", False)
    )


def _location_is_off_origin(location: str, base_origin: str) -> bool:
    """True only for an absolute http(s) Location whose origin differs from base."""
    text = str(location or "").strip()
    if not text or any(ord(char) < 32 or ord(char) == 127 for char in text):
        return False
    try:
        parsed = urllib.parse.urlsplit(text)
        base = urllib.parse.urlsplit(base_origin)
    except ValueError:
        return False
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        return False
    if parsed.username is not None or parsed.password is not None:
        return False

    def port_of(parts: urllib.parse.SplitResult) -> int:
        try:
            return parts.port or (443 if parts.scheme.lower() == "https" else 80)
        except ValueError:
            return -1

    return (
        parsed.hostname.lower() != (base.hostname or "").lower()
        or port_of(parsed) != port_of(base)
    )


class SafeRedirectVerificationExecutor(BaseCapabilityExecutor):
    """Executor for ACTION-WEB-004 (bounded open-redirect verification).

    Closed vectors only. The payload embeds the shipped Juice Shop allowlist
    string after an off-origin loopback URL, so the target's allowlist check
    accepts it while the redirect target is not the lab origin. The Safety Gate
    never follows redirects; the proof is the differential status + Location
    header, not the body.
    """

    PROBE_VALUE = "http://127.0.0.1:9/?pbl6=1&ref=https://github.com/juice-shop/juice-shop"
    CONTROL_VALUE = "https://example.invalid/pbl6-control"
    ARTIFACT_NAME = "action_web_004_verification"

    def execute(
        self,
        proposal: dict[str, Any],
        gate: CentralizedSafetyGate,
        recorder: DurableEvidenceRecorder,
        run_id: str,
        target_id: str,
        inventory: InventoryStore,
        approval: ApprovalToken | None,
    ) -> CapabilityExecutionResult:
        started_at_utc = _utc_now_iso()
        t0 = time.monotonic()
        resource = str(proposal.get("resource_ref", "/") or "/")
        param = str(proposal.get("parameter_name", "to") or "to")
        _validated_probe_arguments(proposal, "ACTION-WEB-004")
        from runtime.planners.web_planning_context import is_redirect_like

        def not_applicable(reason: str) -> CapabilityExecutionResult:
            finding = VerificationFinding(
                finding_id=f"FIND-REDIRECT-{uuid.uuid4().hex[:8]}",
                family="OPEN_REDIRECT",
                classification="INCONCLUSIVE",
                resource_ref=resource,
                input_ref=param,
                source_observation_refs=proposal.get("evidence_refs", []),
                verification_action="ACTION-WEB-004",
                result_evidence_refs=[],
                confidence=0.30,
                limitations=["Requires an observed redirect-like input before dispatch"],
                reason=reason,
            )
            artifact = recorder.persist_phase_artifact(self.ARTIFACT_NAME, {
                "run_id": run_id,
                "target_id": target_id,
                "action_id": "ACTION-WEB-004",
                "resource": resource,
                "parameter": param,
                "classification": "INCONCLUSIVE",
                "reason": reason,
                "finding": asdict(finding),
                "dispatches_made": 0,
                "guard_inputs": {
                    "control_complete": False, "signal_observed": False,
                    "impact_observed": False, "sentinel_match": False,
                    "probe_count": 0, "expected_probe_count": 2,
                },
            })
            finding.result_evidence_refs = [artifact["evidence_id"]]
            ended_at_utc = _utc_now_iso()
            return CapabilityExecutionResult(
                action_id="ACTION-WEB-004", target_id=target_id, outcome="NOT_APPLICABLE",
                classification="INCONCLUSIVE", findings=[finding], network_dispatch_count=0,
                new_facts=[{
                    "fact_id": f"FACT-REDIRECT-{uuid.uuid4().hex[:8]}",
                    "fact_type": "ACTION_OUTCOME",
                    "subject": f"ACTION-WEB-004:{resource}:{param}",
                    "value": "INCONCLUSIVE", "confidence": 1.0,
                }],
                result_evidence_id=artifact["evidence_id"], details={"reason": reason},
                started_at_utc=started_at_utc, ended_at_utc=ended_at_utc,
                duration_ms=int(round((time.monotonic() - t0) * 1000)),
                evidence_ids=[artifact["evidence_id"]], probes=[],
            )

        if not is_redirect_like(resource, param):
            return not_applicable(
                "Observed input is not redirect-like; bounded open-redirect verification was not dispatched")

        parsed = urllib.parse.urlsplit(resource)
        path = parsed.path or "/"
        base_query = dict(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))

        def url_for(value: str) -> str:
            query = dict(base_query)
            query[param] = value
            encoded = urllib.parse.urlencode(query)
            return f"{gate.base_origin}{path}?{encoded}" if encoded else f"{gate.base_origin}{path}"

        probes: list[dict[str, Any]] = []
        result_ids: list[str] = []
        all_evidence_ids: list[str] = []
        last_intent_id: str | None = None
        initial_dispatch_count = gate.network_dispatch_count

        def dispatch(label: str, value: str) -> DispatchResponse | None:
            nonlocal last_intent_id
            before = len(recorder.artifacts)
            req = DiscoveryRequest(
                run_id=run_id, target_id=target_id, action_id="ACTION-WEB-004",
                url=url_for(value), method="GET", approval=approval,
            )
            resp = gate.dispatch(req)
            if gate.halted_due_to_evidence or (
                not getattr(resp, "durable_confirmed", False)
                and (getattr(resp, "outcome", "") != "DENIED"
                     or "EVIDENCE" in (getattr(resp, "refusal_reason", "") or ""))
            ):
                raise EvidenceFailure(getattr(resp, "refusal_reason", None)
                                      or "Gate halted due to evidence failure")
            new_result_id = None
            for art in recorder.artifacts[before:]:
                ev = art.get("evidence_id", "") if isinstance(art, dict) else ""
                if not ev:
                    continue
                all_evidence_ids.append(ev)
                if ev.startswith("EV-RESULT-"):
                    result_ids.append(ev)
                    new_result_id = ev
                elif ev.startswith("EV-INTENT-"):
                    last_intent_id = ev
            probes.append({
                "stage": label,
                "method": "GET",
                "path": path,
                "http_status": getattr(resp, "status_code", 0),
                "outcome": getattr(resp, "outcome", "ERROR"),
                "intent_evidence_id": last_intent_id,
                "result_evidence_id": new_result_id,
            })
            emit_tool_progress({
                "stage": label,
                "last_activity": f"Open-redirect {label} GET {path} ({param}) -> HTTP {getattr(resp, 'status_code', 0)}",
                "dispatches_made": gate.network_dispatch_count - initial_dispatch_count,
                "http_status": getattr(resp, "status_code", 0),
                "evidence_id": new_result_id,
            })
            return resp

        payload_resp = dispatch("PROBE_PAYLOAD", self.PROBE_VALUE)
        classification = "INCONCLUSIVE"
        reason = "Open-redirect probe did not complete a payload/control pair"
        payload_loc = ""
        control_loc = ""
        control_resp: DispatchResponse | None = None

        if payload_resp is not None and (
                payload_resp.outcome == "DENIED" or payload_resp.refusal_reason):
            classification = "REFUSED"
            reason = "Safety Gate refused bounded open-redirect payload: " + (
                payload_resp.refusal_reason or payload_resp.outcome)
        else:
            control_resp = dispatch("PROBE_CONTROL", self.CONTROL_VALUE)
            if control_resp is not None and (
                    control_resp.outcome == "DENIED" or control_resp.refusal_reason):
                classification = "REFUSED"
                reason = "Safety Gate refused bounded open-redirect control: " + (
                    control_resp.refusal_reason or control_resp.outcome)
            else:
                payload_complete = _is_complete_dispatch(payload_resp)
                control_complete = _is_complete_dispatch(control_resp)
                payload_loc = _header_value(getattr(payload_resp, "headers", {}), "Location")
                control_loc = _header_value(getattr(control_resp, "headers", {}), "Location")
                payload_redirect = bool(
                    payload_complete and 300 <= payload_resp.status_code < 400
                    and payload_resp.outcome == "SUCCESS")
                payload_off = payload_redirect and _location_is_off_origin(
                    payload_loc, gate.base_origin)
                control_off = bool(
                    control_complete and 300 <= control_resp.status_code < 400
                    and _location_is_off_origin(control_loc, gate.base_origin))
                if not payload_complete or not control_complete:
                    classification = "INCONCLUSIVE"
                    reason = "Incomplete payload or control response during bounded open-redirect probe"
                elif payload_off and not control_off:
                    classification = "IMPACT_PROVEN"
                    reason = (
                        "Open redirect observed: payload returned HTTP "
                        f"{payload_resp.status_code} with an off-origin Location while "
                        f"the control returned HTTP {control_resp.status_code} without "
                        "an off-origin redirect")
                elif payload_off and control_off:
                    classification = "NEGATIVE"
                    reason = ("Both payload and control redirected off-origin; no differential "
                              "allowlist bypass was proven")
                elif not payload_redirect:
                    classification = "NEGATIVE"
                    reason = ("No redirect status observed for the bounded payload: HTTP "
                              f"{payload_resp.status_code}")
                else:
                    classification = "NEGATIVE"
                    reason = ("Payload redirect Location stayed on the target origin or was absent; "
                              "no off-origin redirect was proven")

        payload_complete = _is_complete_dispatch(payload_resp)
        control_complete = _is_complete_dispatch(control_resp)
        impact = classification == "IMPACT_PROVEN"
        guard_inputs = {
            "control_complete": bool(
                payload_complete and control_complete and payload_resp is not None
                and payload_resp.outcome != "DENIED"),
            "signal_observed": bool(impact),
            "impact_observed": bool(impact),
            "sentinel_match": bool(impact),
            "probe_count": len(probes),
            "expected_probe_count": 2,
        }
        payload_hash = hashlib.sha256(payload_loc.encode("utf-8")).hexdigest() if payload_loc else ""
        control_hash = hashlib.sha256(control_loc.encode("utf-8")).hexdigest() if control_loc else ""
        conf = 0.95 if classification == "IMPACT_PROVEN" else (
            0.60 if classification == "NEGATIVE" else 0.40 if classification == "INCONCLUSIVE" else 0.0)
        finding = VerificationFinding(
            finding_id=f"FIND-REDIRECT-{uuid.uuid4().hex[:8]}",
            family="OPEN_REDIRECT",
            classification=classification,
            resource_ref=resource,
            input_ref=param,
            source_observation_refs=proposal.get("evidence_refs", []),
            verification_action="ACTION-WEB-004",
            result_evidence_refs=list(result_ids),
            confidence=conf,
            limitations=[
                "Closed allowlist-substring redirect vector only; no arbitrary destination list",
                "The Safety Gate never follows redirects; proof is the Location header differential",
            ],
            reason=reason,
        )
        artifact = recorder.persist_phase_artifact(
            self.ARTIFACT_NAME,
            {
                "run_id": run_id,
                "target_id": target_id,
                "action_id": "ACTION-WEB-004",
                "resource": resource,
                "parameter": param,
                "classification": classification,
                "reason": reason,
                "payload_status": getattr(payload_resp, "status_code", 0),
                "control_status": getattr(control_resp, "status_code", 0),
                "payload_location_sha256": payload_hash,
                "control_location_sha256": control_hash,
                "payload_location_host": (urllib.parse.urlsplit(payload_loc).hostname or "")
                if payload_loc else "",
                "control_location_host": (urllib.parse.urlsplit(control_loc).hostname or "")
                if control_loc else "",
                "finding": asdict(finding),
                "dispatches_made": gate.network_dispatch_count - initial_dispatch_count,
                "guard_inputs": guard_inputs,
            },
            derived_from=list(dict.fromkeys(result_ids)),
            source="EXECUTOR",
        )
        all_evidence_ids.append(artifact["evidence_id"])
        ended_at_utc = _utc_now_iso()
        return CapabilityExecutionResult(
            action_id="ACTION-WEB-004",
            target_id=target_id,
            outcome="DENIED" if classification == "REFUSED" else (
                "FAILURE" if classification == "INCONCLUSIVE" else "SUCCESS"),
            classification=classification,
            findings=[finding],
            new_facts=[{
                "fact_id": f"FACT-REDIRECT-{uuid.uuid4().hex[:8]}",
                "fact_type": "ACTION_OUTCOME",
                "subject": f"ACTION-WEB-004:{resource}:{param}",
                "value": classification,
                "confidence": finding.confidence,
            }],
            network_dispatch_count=gate.network_dispatch_count - initial_dispatch_count,
            intent_evidence_id=last_intent_id,
            result_evidence_id=artifact["evidence_id"],
            details={"reason": reason, "classification": classification},
            started_at_utc=started_at_utc,
            ended_at_utc=ended_at_utc,
            duration_ms=int(round((time.monotonic() - t0) * 1000)),
            evidence_ids=list(dict.fromkeys(all_evidence_ids)),
            probes=probes,
        )


class SafeObjectAuthorizationExecutor(BaseCapabilityExecutor):
    """Executor for ACTION-WEB-005 (bounded cross-identity object read).

    Requires two distinct pre-established lab sessions on the gate: the owner
    (``gate.session_context``) and a disposable secondary actor
    (``gate.secondary_session_context``). Sends the same observed object GET
    with owner, actor, and anonymous sessions; proof is equality of the owner
    and actor responses while anonymous is refused.
    """

    ARTIFACT_NAME = "action_web_005_verification"

    def execute(
        self,
        proposal: dict[str, Any],
        gate: CentralizedSafetyGate,
        recorder: DurableEvidenceRecorder,
        run_id: str,
        target_id: str,
        inventory: InventoryStore,
        approval: ApprovalToken | None,
    ) -> CapabilityExecutionResult:
        started_at_utc = _utc_now_iso()
        t0 = time.monotonic()
        resource = str(proposal.get("resource_ref", "/") or "/")
        param = str(proposal.get("parameter_name", "bid") or "bid")
        _validated_probe_arguments(proposal, "ACTION-WEB-005")
        from runtime.lab.http_executor import HttpExecutor
        from runtime.planners.web_planning_context import is_object_id_like

        owner = getattr(gate, "session_context", None)
        actor = getattr(gate, "secondary_session_context", None)
        owner_identity = getattr(owner, "identity", None)
        actor_identity = getattr(actor, "identity", None)
        parsed = urllib.parse.urlsplit(resource)
        path = parsed.path or "/"

        def not_applicable(reason: str) -> CapabilityExecutionResult:
            finding = VerificationFinding(
                finding_id=f"FIND-IDOR-{uuid.uuid4().hex[:8]}",
                family="BROKEN_ACCESS_CONTROL",
                classification="INCONCLUSIVE",
                resource_ref=resource,
                input_ref=param,
                source_observation_refs=proposal.get("evidence_refs", []),
                verification_action="ACTION-WEB-005",
                result_evidence_refs=[],
                confidence=0.30,
                limitations=["Requires two distinct pre-established lab sessions and an observed object path"],
                reason=reason,
            )
            artifact = recorder.persist_phase_artifact(self.ARTIFACT_NAME, {
                "run_id": run_id,
                "target_id": target_id,
                "action_id": "ACTION-WEB-005",
                "resource": resource,
                "parameter": param,
                "classification": "INCONCLUSIVE",
                "reason": reason,
                "finding": asdict(finding),
                "dispatches_made": 0,
                "guard_inputs": {
                    "control_complete": False, "signal_observed": False,
                    "impact_observed": False, "sentinel_match": False,
                    "probe_count": 0, "expected_probe_count": 3,
                },
            })
            finding.result_evidence_refs = [artifact["evidence_id"]]
            ended_at_utc = _utc_now_iso()
            return CapabilityExecutionResult(
                action_id="ACTION-WEB-005", target_id=target_id, outcome="NOT_APPLICABLE",
                classification="INCONCLUSIVE", findings=[finding], network_dispatch_count=0,
                new_facts=[{
                    "fact_id": f"FACT-IDOR-{uuid.uuid4().hex[:8]}",
                    "fact_type": "ACTION_OUTCOME",
                    "subject": f"ACTION-WEB-005:{resource}:{param}",
                    "value": "INCONCLUSIVE", "confidence": 1.0,
                }],
                result_evidence_id=artifact["evidence_id"], details={"reason": reason},
                started_at_utc=started_at_utc, ended_at_utc=ended_at_utc,
                duration_ms=int(round((time.monotonic() - t0) * 1000)),
                evidence_ids=[artifact["evidence_id"]], probes=[],
            )

        if not is_object_id_like(path, param):
            return not_applicable(
                "Observed input is not a bounded basket object path; object-authorization verification was not dispatched")
        if (owner is None or actor is None
                or not isinstance(owner_identity, str) or not owner_identity
                or not isinstance(actor_identity, str) or not actor_identity
                or owner_identity == actor_identity
                or "anonymous" in (owner_identity, actor_identity)):
            return not_applicable(
                "Two distinct authenticated lab sessions are required before an object-authorization check; no request was sent")

        probes: list[dict[str, Any]] = []
        result_ids: list[str] = []
        all_evidence_ids: list[str] = []
        last_intent_id: str | None = None
        initial_dispatch_count = gate.network_dispatch_count
        target_url = f"{gate.base_origin}{path}"

        def dispatch(label: str, session: Any) -> DispatchResponse | None:
            nonlocal last_intent_id
            before = len(recorder.artifacts)
            req = DiscoveryRequest(
                run_id=run_id, target_id=target_id, action_id="ACTION-WEB-005",
                url=target_url, method="GET", approval=approval,
            )
            resp = HttpExecutor(gate, session).send(req)
            if gate.halted_due_to_evidence or (
                not getattr(resp, "durable_confirmed", False)
                and (getattr(resp, "outcome", "") != "DENIED"
                     or "EVIDENCE" in (getattr(resp, "refusal_reason", "") or ""))
            ):
                raise EvidenceFailure(getattr(resp, "refusal_reason", None)
                                      or "Gate halted due to evidence failure")
            new_result_id = None
            for art in recorder.artifacts[before:]:
                ev = art.get("evidence_id", "") if isinstance(art, dict) else ""
                if not ev:
                    continue
                all_evidence_ids.append(ev)
                if ev.startswith("EV-RESULT-"):
                    result_ids.append(ev)
                    new_result_id = ev
                elif ev.startswith("EV-INTENT-"):
                    last_intent_id = ev
            probes.append({
                "stage": label,
                "method": "GET",
                "path": path,
                "http_status": getattr(resp, "status_code", 0),
                "outcome": getattr(resp, "outcome", "ERROR"),
                "intent_evidence_id": last_intent_id,
                "result_evidence_id": new_result_id,
            })
            emit_tool_progress({
                "stage": label,
                "last_activity": f"Object authorization {label} GET {path} -> HTTP {getattr(resp, 'status_code', 0)}",
                "dispatches_made": gate.network_dispatch_count - initial_dispatch_count,
                "http_status": getattr(resp, "status_code", 0),
                "evidence_id": new_result_id,
            })
            return resp

        actor_resp: DispatchResponse | None = None
        anonymous_resp: DispatchResponse | None = None
        refusals: list[Any] = []
        owner_resp = dispatch("PROBE_OWNER", owner)
        if owner_resp is not None and (owner_resp.outcome == "DENIED" or owner_resp.refusal_reason):
            refusals = [owner_resp]
        else:
            actor_resp = dispatch("PROBE_ACTOR", actor)
            if actor_resp is not None and (actor_resp.outcome == "DENIED" or actor_resp.refusal_reason):
                refusals = [actor_resp]
                anonymous_resp = None
            else:
                anonymous_resp = dispatch("PROBE_ANONYMOUS", None)
                refusals = ([anonymous_resp] if anonymous_resp is not None and (
                    anonymous_resp.outcome == "DENIED" or anonymous_resp.refusal_reason) else [])

        classification = "INCONCLUSIVE"
        reason = "Object-authorization check did not complete the owner/actor/anonymous set"
        if refusals:
            classification = "REFUSED"
            first = refusals[0]
            reason = "Safety Gate refused bounded object-authorization probe: " + (
                first.refusal_reason or first.outcome)
        else:
            owner_ok = _is_complete_dispatch(owner_resp)
            actor_ok = _is_complete_dispatch(actor_resp)
            anon_ok = _is_complete_dispatch(anonymous_resp)
            owner_body = owner_resp.body if isinstance(getattr(owner_resp, "body", None), str) else ""
            actor_body = actor_resp.body if isinstance(getattr(actor_resp, "body", None), str) else ""
            owner_hash = hashlib.sha256(owner_body.encode("utf-8")).hexdigest() if owner_body else ""
            actor_hash = hashlib.sha256(actor_body.encode("utf-8")).hexdigest() if actor_body else ""
            anon_hash = hashlib.sha256(
                (anonymous_resp.body or "").encode("utf-8")).hexdigest() \
                if isinstance(getattr(anonymous_resp, "body", None), str) and anonymous_resp.body else ""
            if not (owner_ok and actor_ok and anon_ok):
                classification = "INCONCLUSIVE"
                reason = "Incomplete response set during bounded object-authorization check"
            elif owner_resp.status_code != 200:
                classification = "INCONCLUSIVE"
                reason = f"Owner control did not return HTTP 200 (got {owner_resp.status_code})"
            elif actor_resp.status_code == 200 and owner_body and actor_hash == owner_hash:
                if anonymous_resp.status_code in (401, 403):
                    classification = "IMPACT_PROVEN"
                    reason = (
                        "Cross-identity object read: actor identity received HTTP 200 with the same "
                        f"response hash as the owner for {path} while anonymous was refused "
                        f"(HTTP {anonymous_resp.status_code})")
                else:
                    classification = "INCONCLUSIVE"
                    reason = (
                        "Actor received the same response hash as the owner, but anonymous was not "
                        f"refused (HTTP {anonymous_resp.status_code}); resource is not identity-bound")
            elif actor_resp.status_code in (401, 403):
                classification = "NEGATIVE"
                reason = (
                    f"Owner-only read: actor session was refused HTTP {actor_resp.status_code} "
                    f"while the owner received HTTP {owner_resp.status_code}")
            elif actor_resp.status_code == 200:
                classification = "NEGATIVE"
                reason = ("Actor session received HTTP 200 but a different representation than the "
                          "owner; no cross-identity read was proven")
            else:
                classification = "NEGATIVE"
                reason = f"Actor session did not receive the owner's object (HTTP {actor_resp.status_code})"

        owner_body = owner_resp.body if owner_resp is not None and isinstance(getattr(owner_resp, "body", None), str) else ""
        actor_body = actor_resp.body if actor_resp is not None and isinstance(getattr(actor_resp, "body", None), str) else ""
        anon_body = anonymous_resp.body if anonymous_resp is not None and isinstance(getattr(anonymous_resp, "body", None), str) else ""
        owner_hash = hashlib.sha256(owner_body.encode("utf-8")).hexdigest() if owner_body else ""
        actor_hash = hashlib.sha256(actor_body.encode("utf-8")).hexdigest() if actor_body else ""
        anon_hash = hashlib.sha256(anon_body.encode("utf-8")).hexdigest() if anon_body else ""
        complete_all = all(_is_complete_dispatch(r) for r in (owner_resp, actor_resp, anonymous_resp))
        owner_actor_equal = bool(
            complete_all and owner_resp.status_code == 200 and actor_resp.status_code == 200
            and owner_body and actor_hash == owner_hash)
        impact = classification == "IMPACT_PROVEN"
        guard_inputs = {
            "control_complete": bool(complete_all and owner_resp.status_code == 200
                                     and not refusals),
            "signal_observed": owner_actor_equal,
            "impact_observed": bool(impact),
            "sentinel_match": bool(impact),
            "probe_count": len(probes),
            "expected_probe_count": 3,
        }
        conf = 0.95 if classification == "IMPACT_PROVEN" else (
            0.60 if classification == "NEGATIVE" else 0.40 if classification == "INCONCLUSIVE" else 0.0)
        finding = VerificationFinding(
            finding_id=f"FIND-IDOR-{uuid.uuid4().hex[:8]}",
            family="BROKEN_ACCESS_CONTROL",
            classification=classification,
            resource_ref=resource,
            input_ref=param,
            source_observation_refs=proposal.get("evidence_refs", []),
            verification_action="ACTION-WEB-005",
            result_evidence_refs=list(result_ids),
            confidence=conf,
            limitations=[
                "Bounded GET on one observed object resource using two disposable lab sessions only",
                "No mutation, credential disclosure, or object body stored; equality is hash-based",
            ],
            reason=reason,
        )
        artifact = recorder.persist_phase_artifact(
            self.ARTIFACT_NAME,
            {
                "run_id": run_id,
                "target_id": target_id,
                "action_id": "ACTION-WEB-005",
                "resource": resource,
                "parameter": param,
                "classification": classification,
                "reason": reason,
                "owner_identity": owner_identity,
                "actor_identity": actor_identity,
                "owner_status": getattr(owner_resp, "status_code", 0),
                "actor_status": getattr(actor_resp, "status_code", 0),
                "anonymous_status": getattr(anonymous_resp, "status_code", 0),
                "owner_body_sha256": owner_hash,
                "actor_body_sha256": actor_hash,
                "anonymous_body_sha256": anon_hash,
                "finding": asdict(finding),
                "dispatches_made": gate.network_dispatch_count - initial_dispatch_count,
                "guard_inputs": guard_inputs,
            },
            derived_from=list(dict.fromkeys(result_ids)),
            source="EXECUTOR",
        )
        all_evidence_ids.append(artifact["evidence_id"])
        ended_at_utc = _utc_now_iso()
        return CapabilityExecutionResult(
            action_id="ACTION-WEB-005",
            target_id=target_id,
            outcome="DENIED" if classification == "REFUSED" else (
                "FAILURE" if classification == "INCONCLUSIVE" else "SUCCESS"),
            classification=classification,
            findings=[finding],
            new_facts=[{
                "fact_id": f"FACT-IDOR-{uuid.uuid4().hex[:8]}",
                "fact_type": "ACTION_OUTCOME",
                "subject": f"ACTION-WEB-005:{resource}:{param}",
                "value": classification,
                "confidence": finding.confidence,
            }],
            network_dispatch_count=gate.network_dispatch_count - initial_dispatch_count,
            intent_evidence_id=last_intent_id,
            result_evidence_id=artifact["evidence_id"],
            details={"reason": reason, "classification": classification},
            started_at_utc=started_at_utc,
            ended_at_utc=ended_at_utc,
            duration_ms=int(round((time.monotonic() - t0) * 1000)),
            evidence_ids=list(dict.fromkeys(all_evidence_ids)),
            probes=probes,
        )


class SafeBusinessLogicVerificationExecutor(BaseCapabilityExecutor):
    """Executor for ACTION-LOGIC-001 (Safe Business Logic & Transactional Verification).

    Enforces:
      - Bounded verification of business logic flaws:
        * Value tampering / numeric underflow (e.g. quantity = -1, zero, or float)
        * Idempotency & deduplication (replaying duplicate transaction tokens)
        * State consistency under sequential rapid probe
      - ZERO destructive payloads; zero arbitrary code/command injection.
      - All dispatches flow exclusively through CentralizedSafetyGate.
      - Classification: NEGATIVE, SIGNAL, VERIFIED_IN_LAB, INCONCLUSIVE, REFUSED.
    """

    def execute(
        self,
        proposal: dict[str, Any],
        gate: CentralizedSafetyGate,
        recorder: DurableEvidenceRecorder,
        run_id: str,
        target_id: str,
        inventory: InventoryStore,
        approval: ApprovalToken | None,
    ) -> CapabilityExecutionResult:
        started_at_utc = _utc_now_iso()
        t0 = time.monotonic()
        resource = proposal.get("resource_ref", "/")
        param = proposal.get("parameter_name", "quantity")
        clean_path = urllib.parse.urlsplit(str(resource)).path or "/"

        arguments = _validated_probe_arguments(proposal, "ACTION-LOGIC-001")

        last_intent_id = None
        last_result_id = None
        result_ids: list[str] = []
        all_evidence_ids: list[str] = []
        probes: list[dict[str, Any]] = []
        initial_dispatch_count = gate.network_dispatch_count
        dispatches_made = 0
        classification = "INCONCLUSIVE"
        reason = "Incomplete response set during business logic verification probe"

        is_post_form = _selected_probe_method(arguments, inventory, resource, param) == "POST"
        default_form_fields: dict[str, str] = {}
        request_headers: dict[str, str] = {}
        can_probe = True

        if is_post_form:
            initial_artifact_count = len(recorder.artifacts)
            default_form_fields, request_headers, bootstrap, preparation_error = _prepare_observed_post_form(
                inventory=inventory,
                resource=resource,
                parameter=param,
                action_id="ACTION-LOGIC-001",
                gate=gate,
                run_id=run_id,
                target_id=target_id,
                approval=approval,
            )
            dispatches_made = gate.network_dispatch_count - initial_dispatch_count
            boot_intent_id = None
            boot_result_id = None
            for artifact in recorder.artifacts[initial_artifact_count:]:
                evidence_id = artifact.get("evidence_id", "")
                if evidence_id:
                    all_evidence_ids.append(evidence_id)
                if evidence_id.startswith("EV-RESULT-"):
                    result_ids.append(evidence_id)
                    last_result_id = evidence_id
                    boot_result_id = evidence_id
                elif evidence_id.startswith("EV-INTENT-"):
                    last_intent_id = evidence_id
                    boot_intent_id = evidence_id
            if bootstrap is not None:
                probes.append({
                    "stage": "POST_FORM_REFRESH",
                    "method": "GET",
                    "path": clean_path,
                    "http_status": bootstrap.status_code,
                    "outcome": bootstrap.outcome,
                    "intent_evidence_id": boot_intent_id,
                    "result_evidence_id": boot_result_id,
                })
                emit_tool_progress({
                    "stage": "POST_FORM_REFRESH",
                    "last_activity": f"Refreshed POST form at {clean_path} -> HTTP {bootstrap.status_code}",
                    "dispatches_made": dispatches_made,
                    "http_status": bootstrap.status_code,
                    "evidence_id": boot_result_id,
                })

            if bootstrap is not None and (gate.halted_due_to_evidence or (
                not bootstrap.durable_confirmed and (
                    bootstrap.outcome != "DENIED" or "EVIDENCE" in (bootstrap.refusal_reason or "")
                )
            )):
                raise EvidenceFailure(bootstrap.refusal_reason or "Gate halted due to evidence failure")

            if preparation_error:
                can_probe = False
                if bootstrap is not None and (bootstrap.outcome == "DENIED" or bootstrap.refusal_reason):
                    classification = "REFUSED"
                    reason = "Safety Gate refused POST form refresh: " + (bootstrap.refusal_reason or bootstrap.outcome)
                else:
                    reason = preparation_error

        # Determine probe vectors based on parameter semantics
        p_lower = param.lower()
        is_numeric_or_quantity = any(k in p_lower for k in ("quantity", "qty", "amount", "count", "num", "balance", "price"))
        is_idempotency = any(k in p_lower for k in ("idempotency", "token", "nonce", "order_key", "ref"))
        family = arguments.get("probe_family")
        if family is not None:
            is_numeric_or_quantity = family in {"negative_boundary", "zero_boundary"}
            is_idempotency = family in {"idempotency_first", "idempotency_duplicate"}

        vectors: list[tuple[str, str]] = []
        if is_numeric_or_quantity:
            # Boundary underflow & invalid type vectors
            vectors = [
                ("negative_boundary", "-1"),
                ("zero_boundary", "0"),
            ]
        elif is_idempotency:
            fixed_key = f"probe-idemp-{uuid.uuid4().hex[:8]}"
            vectors = [
                ("idempotency_first", fixed_key),
                ("idempotency_duplicate", fixed_key),
            ]
        else:
            # General business logic boundary check
            vectors = [
                ("tamper_boundary", "-1"),
                ("tamper_null", ""),
            ]

        responses: list[tuple[str, str, DispatchResponse]] = []
        if family is not None:
            vectors = [(label, value) for label, value in vectors if label == family
                       or family == "idempotency_duplicate" and label == "idempotency_first"]
        for label, vector_val in vectors if can_probe else []:
            initial_count = len(recorder.artifacts)
            if is_post_form:
                payload = dict(default_form_fields)
                payload[param] = vector_val
                full_url = f"{gate.base_origin}{clean_path}"
                req = DiscoveryRequest(
                    run_id=run_id,
                    target_id=target_id,
                    action_id="ACTION-LOGIC-001",
                    url=full_url,
                    method="POST",
                    headers=request_headers,
                    form=payload,
                    approval=approval,
                )
            else:
                parsed = urllib.parse.urlsplit(resource)
                query_dict = dict(urllib.parse.parse_qsl(parsed.query))
                query_dict[param] = vector_val
                encoded_query = urllib.parse.urlencode(query_dict)
                full_path = f"{parsed.path}?{encoded_query}"
                full_url = f"{gate.base_origin}{full_path}"
                req = DiscoveryRequest(
                    run_id=run_id,
                    target_id=target_id,
                    action_id="ACTION-LOGIC-001",
                    url=full_url,
                    method="GET",
                    approval=approval,
                )

            resp = gate.dispatch(req)
            dispatches_made += 1
            probe_intent_id = None
            probe_result_id = None
            for artifact in recorder.artifacts[initial_count:]:
                evidence_id = artifact.get("evidence_id", "")
                if evidence_id:
                    all_evidence_ids.append(evidence_id)
                if evidence_id.startswith("EV-RESULT-"):
                    result_ids.append(evidence_id)
                    last_result_id = evidence_id
                    probe_result_id = evidence_id
                elif evidence_id.startswith("EV-INTENT-"):
                    last_intent_id = evidence_id
                    probe_intent_id = evidence_id
            stage_name = f"PROBE_{label.upper()}"
            probes.append({
                "stage": stage_name,
                "method": req.method,
                "path": clean_path,
                "http_status": resp.status_code,
                "outcome": resp.outcome,
                "intent_evidence_id": probe_intent_id,
                "result_evidence_id": probe_result_id,
            })
            emit_tool_progress({
                "stage": stage_name,
                "last_activity": f"Business logic {label} probe {req.method} {clean_path} ({param}) -> HTTP {resp.status_code}",
                "dispatches_made": dispatches_made,
                "http_status": resp.status_code,
                "evidence_id": probe_result_id,
            })

            if gate.halted_due_to_evidence or (
                not resp.durable_confirmed and (
                    resp.outcome != "DENIED" or "EVIDENCE" in (resp.refusal_reason or "")
                )
            ):
                raise EvidenceFailure(resp.refusal_reason or "Gate halted due to evidence failure")

            responses.append((label, vector_val, resp))

        # Evaluate responses
        if can_probe and responses:
            statuses = [resp.status_code for _, _, resp in responses]

            if any(s == 500 for s in statuses):
                classification = "SIGNAL"
                reason = "Unhandled server error (HTTP 500) observed during business logic boundary probe"
            elif any(resp.outcome == "DENIED" for _, _, resp in responses):
                classification = "REFUSED"
                denied_resp = next(r for _, _, r in responses if r.outcome == "DENIED")
                reason = f"Safety Gate denied business logic probe: {denied_resp.refusal_reason}"
            elif is_numeric_or_quantity:
                # Check negative boundary response
                neg_resps = [r for lbl, _, r in responses if lbl == "negative_boundary"]
                if neg_resps:
                    neg_resp = neg_resps[0]
                    # If target returns success (200/302) and no validation error message
                    if neg_resp.status_code in {200, 302, 303} and not any(err in neg_resp.body.lower() for err in ("invalid", "error", "greater than", "positive", "cannot")):
                        classification = "VERIFIED_IN_LAB"
                        reason = f"Business logic flaw verified: target accepted negative value for parameter {param}"
                    elif neg_resp.status_code in {400, 409, 422} or any(err in neg_resp.body.lower() for err in ("invalid", "error", "must be", "greater than", "cannot")):
                        classification = "NEGATIVE"
                        reason = f"Target correctly validates parameter {param} and rejects negative/invalid boundary"
                    else:
                        classification = "NEGATIVE"
                        reason = f"Target responded with status {neg_resp.status_code} rejecting invalid logic state"
                else:
                    classification = "NEGATIVE"
                    reason = "Target handled numeric boundary values without state anomalies"
            elif is_idempotency:
                idemp_resps = [r for lbl, _, r in responses if lbl.startswith("idempotency_")]
                if len(idemp_resps) >= 2:
                    first, second = idemp_resps[0], idemp_resps[1]
                    first_loc = first.headers.get("location", "")
                    second_loc = second.headers.get("location", "")
                    # Both redirecting to the exact same order or second rejected 409/400
                    if (first_loc and first_loc == second_loc) or second.status_code in {400, 409, 422}:
                        classification = "NEGATIVE"
                        reason = "Idempotency verified: duplicate submission deduplicated to identical resource or rejected"
                    elif first.status_code in {200, 302} and second.status_code in {200, 302} and first_loc != second_loc:
                        classification = "VERIFIED_IN_LAB"
                        reason = f"Broken idempotency verified: identical idempotency key created distinct resources ({first_loc} vs {second_loc})"
                    else:
                        classification = "NEGATIVE"
                        reason = "Target handled duplicate idempotency token safely"
                else:
                    classification = "INCONCLUSIVE"
                    reason = "Insufficient responses to verify idempotency contract"
            else:
                classification = "NEGATIVE"
                reason = "Target enforced input and business logic boundaries safely"

        finding_id = f"FIND-LOGIC-{uuid.uuid4().hex[:8]}"
        conf = 0.95 if classification == "VERIFIED_IN_LAB" else (
            0.85 if classification == "NEGATIVE" else (0.50 if classification in {"INCONCLUSIVE", "REFUSED"} else 0.65)
        )
        finding = VerificationFinding(
            finding_id=finding_id,
            family="BUSINESS_LOGIC",
            classification=classification,
            resource_ref=resource,
            input_ref=param,
            source_observation_refs=proposal.get("evidence_refs", []),
            verification_action="ACTION-LOGIC-001",
            result_evidence_refs=result_ids if result_ids else ([last_result_id] if last_result_id else []),
            confidence=conf,
            limitations=["Bounded business logic verification; zero destructive payload, zero arbitrary code execution"],
            reason=reason,
        )

        fact = {
            "fact_id": f"FACT-LOGIC-{uuid.uuid4().hex[:8]}",
            "fact_type": "ACTION_OUTCOME",
            "subject": f"ACTION-LOGIC-001:{resource}:{param}",
            "value": classification,
            "confidence": finding.confidence,
        }

        art = recorder.persist_phase_artifact("action_logic_001_verification", {
            "run_id": run_id,
            "target_id": target_id,
            "action_id": "ACTION-LOGIC-001",
            "resource": resource,
            "parameter": param,
            "classification": classification,
            "reason": reason,
            "finding": asdict(finding),
            "dispatches_made": dispatches_made,
        })
        all_evidence_ids.append(art["evidence_id"])
        ended_at_utc = _utc_now_iso()
        duration_ms = int(round((time.monotonic() - t0) * 1000))

        return CapabilityExecutionResult(
            action_id="ACTION-LOGIC-001",
            target_id=target_id,
            outcome="DENIED" if classification == "REFUSED" else (
                "FAILURE" if classification == "INCONCLUSIVE" else "SUCCESS"
            ),
            classification=classification,
            findings=[finding],
            new_facts=[fact],
            network_dispatch_count=dispatches_made,
            intent_evidence_id=last_intent_id,
            result_evidence_id=art["evidence_id"],
            details={"reason": reason, "classification": classification},
            started_at_utc=started_at_utc,
            ended_at_utc=ended_at_utc,
            duration_ms=duration_ms,
            evidence_ids=list(dict.fromkeys(all_evidence_ids)),
            probes=probes,
        )


class IsolatedBrowserPagePostureExecutor(BaseCapabilityExecutor):
    """Two gate captures and, when useful, isolated views of those exact bytes."""

    action_id = "ACTION-SCAN-003"
    _BROWSER_LAUNCH_LIMIT = 3

    def __init__(self):
        # CapabilityRegistry owns this executor for the lifetime of one run.
        self._browser_launches_used = 0

    def execute(self, proposal, gate, recorder, run_id, target_id, inventory, approval):
        started_at_utc, started = _utc_now_iso(), time.monotonic()
        first_artifact = len(recorder.artifacts)
        initial_dispatches = gate.network_dispatch_count
        raw_resource = proposal.get("resource_ref")
        canonical = None
        try:
            if isinstance(raw_resource, str):
                canonical = gate.canonicalizer.canonicalize(raw_resource)
        except (ValueError, TypeError):
            pass
        url = canonical.canonical_url if canonical and canonical.is_valid and not canonical.redacted else None
        resource = "/"
        if url:
            parsed = urllib.parse.urlsplit(url)
            resource = parsed.path + ("?" + parsed.query if parsed.query else "")
        observed = url is not None and any(
            item.canonical_url == url and item.method == "GET" and item.status_code == 200
            and "text/html" in item.content_type.lower() and item.truncated is False
            for item in inventory.items.values()
        )
        facts, summaries, documents = [], [], {}
        limitations = [
            "Passive page posture only; missing headers do not prove exploitability.",
            "Chromium uses captured HTML in memory with JavaScript and subresources blocked.",
            "No model proposal, cookies, raw packets or application interaction were used.",
        ]
        browser = {"tool": "NOT_RUN", "version": None, "browser_actual": False}
        browser_error = None
        plan = {"run": False, "reason": "RESOURCE_NOT_OBSERVED", "pass_ids": []}
        if observed:
            for pass_id in ("P1", "P2"):
                response = gate.dispatch(DiscoveryRequest(
                    run_id=run_id, target_id=target_id, action_id=self.action_id, url=url,
                    method="GET", approval=approval, redirect_hops=0, depth=0, capture_posture=True,
                ))
                headers, pass_limits = _normalized_headers({
                    name: value.strip() if isinstance(value, str) else value
                    for name, value in response.headers.items()
                })
                counts = response.posture_header_counts
                counts_valid = (isinstance(counts, dict) and all(
                    name in _POSTURE_HEADERS and type(count) is int and count >= 1
                    for name, count in counts.items()))
                if not counts_valid:
                    pass_limits.append("POSTURE_HEADER_COUNTS_UNAVAILABLE")
                else:
                    for name, count in counts.items():
                        if name in _POSTURE_HEADERS - {"content-type", "content-encoding"} and count > 1:
                            headers.pop(name, None)
                            pass_limits.append("REPEATED_POSTURE_HEADER:" + name)
                content = {name.lower(): value for name, value in response.headers.items()}
                body = response.body_bytes
                valid = (response.durable_confirmed is True and response.status_code == 200
                         and response.outcome == "SUCCESS" and response.truncated is False
                         and response.canonical_url == url
                         and not response.refusal_reason and not response.error_message
                         and counts_valid and counts.get("content-type") == 1
                         and content.get("content-type", "").split(";", 1)[0].strip().lower() == "text/html"
                         and counts.get("content-encoding", 0) <= 1
                         and content.get("content-encoding", "identity").strip().lower() == "identity"
                         and isinstance(body, bytes) and 0 < len(body) <= 65536
                         and not any(limit.startswith("REPEATED_POSTURE_HEADER:") for limit in pass_limits))
                if valid:
                    try:
                        body.decode("utf-8", errors="strict")
                    except UnicodeDecodeError:
                        valid = False
                        pass_limits.append("DOCUMENT_NOT_UTF8")
                if not valid:
                    pass_limits.append("CAPTURE_UNUSABLE")
                body_hash = hashlib.sha256(body).hexdigest() if isinstance(body, bytes) else None
                fact = {"pass_id": pass_id, "status": response.status_code, "headers": headers,
                        "limitations": pass_limits, "capture_valid": valid, "capture_source": "LAB_GATE_GET",
                        "view": "SKIPPED" if valid else "UNOBSERVED", "direct_loaded": False}
                facts.append(fact)
                summaries.append({"pass_id": pass_id, "status": response.status_code,
                                  "header_counts": counts if counts_valid else None, "headers": headers,
                                  "body_sha256": body_hash, "durable_confirmed": response.durable_confirmed,
                                  "refusal_reason": response.refusal_reason})
                if valid:
                    documents[pass_id] = {"url": url, "content_type": "text/html; charset=utf-8",
                                          "body_base64": base64.b64encode(body).decode("ascii"), "sha256": body_hash}
                if (not response.durable_confirmed or response.outcome != "SUCCESS"
                        or response.refusal_reason or response.truncated):
                    break
            plan = chromium_plan(facts)
            if plan["run"]:
                if self._browser_launches_used >= self._BROWSER_LAUNCH_LIMIT:
                    browser_error = "BROWSER_LAUNCH_LIMIT_EXHAUSTED"
                else:
                    self._browser_launches_used += 1
                    try:
                        actual = _driver([{"pass_id": fact["pass_id"], "headers": fact["headers"],
                                           "document": documents[fact["pass_id"]]} for fact in facts])
                        if (not isinstance(actual, dict) or actual.get("browser_actual") is not True
                                or actual.get("tool") != "puppeteer/chromium"
                                or not isinstance(actual.get("passes"), list) or len(actual["passes"]) != 2):
                            raise ValueError("BROWSER_OUTPUT_INVALID")
                        for fact, row in zip(facts, actual["passes"]):
                            if (not isinstance(row, dict) or row.get("pass_id") != fact["pass_id"]
                                    or row.get("document_url") != url
                                    or row.get("document_sha256") != documents[fact["pass_id"]]["sha256"]
                                    or type(row.get("direct_loaded")) is not bool
                                    or row.get("cross_origin_frame") not in ("ALLOWED", "BLOCKED", "UNOBSERVED")):
                                raise ValueError("BROWSER_DOCUMENT_MISMATCH")
                        version = actual.get("version")
                        browser = {"tool": actual["tool"], "browser_actual": True,
                                   "version": version if isinstance(version, str) and len(version) <= 160
                                   and not any(ord(char) < 32 for char in version) else None}
                        for fact, row in zip(facts, actual["passes"]):
                            fact.update(view=row["cross_origin_frame"], direct_loaded=row["direct_loaded"])
                    except Exception:
                        browser_error = "BROWSER_OBSERVATION_UNAVAILABLE_OR_INVALID"
                if browser_error:
                    for fact in facts:
                        fact.update(view="UNOBSERVED", direct_loaded=False)
            if not plan["run"]:
                limitations.append("CHROMIUM_SKIPPED:" + plan["reason"])
        else:
            limitations.append("RESOURCE_NOT_OBSERVED_AS_COMPLETE_GET_HTML")
        if browser_error:
            limitations.append(browser_error)
        for summary, fact in zip(summaries, facts):
            summary.update(view=fact["view"], direct_loaded=fact["direct_loaded"],
                           capture_valid=fact["capture_valid"], limitations=fact["limitations"])
        guarded = guard_decisions(None, facts)
        capture_complete = len(facts) == 2 and all(fact["capture_valid"] for fact in facts)
        outcomes = {row["check_id"]: "KEEP" if row["effective_disposition"] == "OPEN"
                    and row["coverage"]["state"] == "RISK" else "INCONCLUSIVE"
                    for row in guarded["decisions"]}
        if not observed:
            outcome, classification = "FAILURE", "REFUSED"
            new_facts = [{"fact_id": "FACT-POSTURE-" + uuid.uuid4().hex, "fact_type": "ACTION_OUTCOME",
                          "subject": f"{self.action_id}:{resource}", "value": "REFUSED", "confidence": 0.8}]
        else:
            views_complete = browser["browser_actual"] and all(
                fact["direct_loaded"] and fact["view"] in ("ALLOWED", "BLOCKED") for fact in facts)
            outcome = "FAILURE" if not capture_complete or browser_error else "SUCCESS" if views_complete else "PARTIAL"
            classification = "SIGNAL" if capture_complete and not browser_error and "KEEP" in outcomes.values() else "INCONCLUSIVE"
            new_facts = [{"fact_id": "FACT-POSTURE-" + uuid.uuid4().hex, "fact_type": "ACTION_OUTCOME",
                          "subject": f"{self.action_id}:{resource}:{check}", "value": value, "confidence": 0.8}
                         for check, value in outcomes.items()]
        payload = {"run_id": run_id, "target_id": target_id, "url": url, "resource": resource,
                   "passes": summaries, "facts": facts, "browser": browser, "browser_plan": plan,
                   "browser_error": browser_error, "guard_decisions": guarded["decisions"],
                   "browser_launches_used": self._browser_launches_used, "browser_launch_limit": self._BROWSER_LAUNCH_LIMIT,
                   "check_outcomes": outcomes, "limitations": limitations, "outcome": outcome,
                   "classification": classification}
        prior_ids = {artifact["evidence_id"] for artifact in recorder.artifacts}
        artifact = recorder.persist_phase_artifact(
            "page_posture_result", payload, expected_state="OBSERVED",
            observed_state="SUCCESS" if outcome == "SUCCESS" else "PARTIAL",
            derived_from=[item["evidence_id"] for item in recorder.artifacts[first_artifact:]], source="EXECUTOR",
        )
        if (not isinstance(artifact, dict) or not artifact.get("evidence_id")
                or artifact["evidence_id"] in prior_ids or artifact not in recorder.artifacts):
            raise EvidenceFailure("page posture artifact durability not confirmed")
        if gate.halted_due_to_evidence:
            raise EvidenceFailure("page posture gate evidence failure")
        return CapabilityExecutionResult(
            action_id=self.action_id, target_id=target_id, outcome=outcome, classification=classification,
            new_facts=new_facts, network_dispatch_count=gate.network_dispatch_count - initial_dispatches,
            result_evidence_id=artifact["evidence_id"], details=payload, started_at_utc=started_at_utc,
            ended_at_utc=_utc_now_iso(), duration_ms=round((time.monotonic() - started) * 1000),
            evidence_ids=[item["evidence_id"] for item in recorder.artifacts[first_artifact:]],
        )


class _UnavailableEnterpriseExecutor(BaseCapabilityExecutor):
    """Gate-authorized offline refusal until a real bounded backend is bound."""

    action_id: str
    unavailable_reason: str

    def execute(
        self,
        proposal: dict[str, Any],
        gate: CentralizedSafetyGate,
        recorder: DurableEvidenceRecorder,
        run_id: str,
        target_id: str,
        inventory: InventoryStore,
        approval: ApprovalToken | None,
    ) -> CapabilityExecutionResult:
        arguments = _validated_probe_arguments(proposal, self.action_id)
        initial_artifact_count = len(recorder.artifacts)
        initial_dispatch_count = gate.network_dispatch_count
        response = gate.dispatch(DiscoveryRequest(
            run_id=run_id, target_id=target_id, action_id=self.action_id,
            url=f"{gate.base_origin}/", approval=approval,
        ))
        if gate.halted_due_to_evidence or (
            not response.durable_confirmed and response.outcome != "DENIED"
        ):
            raise EvidenceFailure(response.refusal_reason or "Gate evidence unavailable")

        intent_id = None
        result_id = None
        for artifact in recorder.artifacts[initial_artifact_count:]:
            evidence_id = artifact.get("evidence_id", "")
            if evidence_id.startswith("EV-INTENT-"):
                intent_id = evidence_id
            elif evidence_id.startswith("EV-RESULT-"):
                result_id = evidence_id
        refused = response.outcome == "DENIED"
        reason = (response.refusal_reason or "SAFETY_GATE_DENIED") if refused else self.unavailable_reason
        outcome = "DENIED" if refused else "FAILURE"
        classification = "REFUSED" if refused else "INCONCLUSIVE"
        facts = [] if refused else [{
            "fact_id": f"FACT-UNAVAILABLE-{uuid.uuid4().hex[:8]}",
            "fact_type": "ACTION_OUTCOME", "subject": self.action_id,
            "value": reason, "confidence": 1.0,
        }]
        dispatches_made = gate.network_dispatch_count - initial_dispatch_count
        try:
            # Early gate denials have no artifacts. Record their decision and
            # intent here; authorized calls reuse the gate's durable intent.
            if intent_id is None:
                intent = recorder.persist_intent({
                    "run_id": run_id, "target_id": target_id, "action_id": self.action_id,
                    "arguments": arguments, "decision": outcome, "reason": reason,
                    "timestamp_utc": _utc_now_iso(),
                }, source="VALIDATOR")
                intent_id = intent["evidence_id"]
            # A phase result keeps zero-dispatch refusals distinct from the
            # recorder's ordinary DISPATCH_CONFIRMED result metadata.
            result = recorder.persist_phase_artifact("enterprise_unavailable_result", {
                "run_id": run_id, "target_id": target_id, "action_id": self.action_id,
                "intent_evidence_id": intent_id, "gate_result_evidence_id": result_id,
                "outcome": outcome, "classification": classification, "reason": reason,
                "new_facts": facts, "network_dispatch_count": dispatches_made,
                "timestamp_utc": _utc_now_iso(),
            }, expected_state="NO_NETWORK_DISPATCH", observed_state=classification,
                derived_from=[intent_id] + ([result_id] if result_id else []), source="EXECUTOR")
        except EvidenceFailure:
            gate.halted_due_to_evidence = True
            raise

        return CapabilityExecutionResult(
            action_id=self.action_id,
            target_id=target_id,
            outcome=outcome,
            classification=classification,
            # Only an execution-outcome observation, never host/service/session
            # facts. The runner carries this bounded reason into observed state.
            new_facts=facts,
            network_dispatch_count=dispatches_made,
            intent_evidence_id=intent_id,
            result_evidence_id=result["evidence_id"],
            details={"reason": reason},
        )


class NetworkServiceDiscoveryExecutor(_UnavailableEnterpriseExecutor):
    """No bound reachable SUBNET: DISCOVERY_NO_LAB_SUBNET, never invented hosts."""

    action_id = "ACTION-DISCOVERY-001"
    unavailable_reason = "DISCOVERY_NO_LAB_SUBNET"


class HostConfigurationReconExecutor(_UnavailableEnterpriseExecutor):
    """No active USER host-session backend: HOSTRECON_SESSION_UNAVAILABLE."""

    action_id = "ACTION-HOSTRECON-001"
    unavailable_reason = "HOSTRECON_SESSION_UNAVAILABLE"


ExecutionKind = Literal["health", "crawl", "passive", "dispatch", "inert", "terminal"]


@dataclass(frozen=True)
class CapabilitySpec:
    """Static executor factory and runner route; never grants action authorization."""

    executor_class: type[BaseCapabilityExecutor] | None
    execution_kind: ExecutionKind


CAPABILITY_SPECS: dict[str, CapabilitySpec] = {
    "ACTION-RECON-001": CapabilitySpec(ReconProbeExecutor, "health"),
    "ACTION-RECON-002": CapabilitySpec(None, "crawl"),
    # "dispatch" is the runner's gate-routed executor path, not a claim of I/O.
    "ACTION-DISCOVERY-001": CapabilitySpec(NetworkServiceDiscoveryExecutor, "dispatch"),
    "ACTION-HOSTRECON-001": CapabilitySpec(HostConfigurationReconExecutor, "dispatch"),
    "ACTION-SCAN-001": CapabilitySpec(PassiveSurfaceAnalyzer, "passive"),
    # External scanners require per-run configuration and explicit registration.
    "ACTION-SCAN-002": CapabilitySpec(None, "dispatch"),
    "ACTION-SCAN-003": CapabilitySpec(IsolatedBrowserPagePostureExecutor, "dispatch"),
    "ACTION-WEB-001": CapabilitySpec(SafeInputVerificationExecutor, "dispatch"),
    "ACTION-WEB-002": CapabilitySpec(SafeReflectionVerificationExecutor, "dispatch"),
    "ACTION-WEB-003": CapabilitySpec(SafePathFixtureVerificationExecutor, "dispatch"),
    "ACTION-WEB-004": CapabilitySpec(SafeRedirectVerificationExecutor, "dispatch"),
    "ACTION-WEB-005": CapabilitySpec(SafeObjectAuthorizationExecutor, "dispatch"),
    "ACTION-LOGIC-001": CapabilitySpec(SafeBusinessLogicVerificationExecutor, "dispatch"),
    # ACTION-PROBE-001: bounded free-form payload; Task 5 implements the executor.
    "ACTION-PROBE-001": CapabilitySpec(FreeFormProbeExecutor, "dispatch"),
    "ACTION-PLAN-001": CapabilitySpec(None, "inert"),
    "ACTION-PLAN-002": CapabilitySpec(None, "inert"),
    "ACTION-PLAN-003": CapabilitySpec(None, "inert"),
    "ACTION-END-001": CapabilitySpec(None, "terminal"),
    "ACTION-END-002": CapabilitySpec(None, "terminal"),
    "ACTION-END-003": CapabilitySpec(None, "terminal"),
}


class CapabilityRegistry:
    """Central registry dispatching action IDs strictly to authorized bounded capability executors."""

    def __init__(self) -> None:
        self._executors: dict[str, BaseCapabilityExecutor] = {
            action_id: spec.executor_class()
            for action_id, spec in CAPABILITY_SPECS.items()
            if spec.executor_class is not None
        }

    def register(self, action_id: str, executor: BaseCapabilityExecutor) -> None:
        self._executors[action_id] = executor

    def get_executor(self, action_id: str) -> BaseCapabilityExecutor | None:
        return self._executors.get(action_id)

    def is_executable(self, action_id: str) -> bool:
        return action_id in self._executors
