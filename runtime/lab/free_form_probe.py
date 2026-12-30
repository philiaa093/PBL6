"""Executor for ``ACTION-PROBE-001`` (bounded free-form payload).

The planner writes one payload inside the envelope; the executor sends that
payload and one benign control through the centralized safety gate, hashes the
two responses, and persists only a redacted snippet. Raw response bodies never
leave this module.

The class is duck-typed on purpose: importing ``runtime.lab.capability_registry``
at module import time would create a cycle because the registry imports this
module to populate ``CAPABILITY_SPECS``. The two result types are therefore
imported lazily inside :meth:`FreeFormProbeExecutor.execute`, after both modules
are fully initialized.
"""
from __future__ import annotations

import base64
import hashlib
import json
import subprocess
import time
import urllib.parse
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any

from runtime.evidence.discovery_recorder import EvidenceFailure, redact_secrets
from runtime.lab.impact_detector import (
    PATH,
    PATH_SENTINEL,
    SQLI,
    SQLI_ERROR_PATTERNS,
    SQLI_SENTINEL,
    UNKNOWN,
    XSS,
    XSS_SENTINEL,
    detect_impact,
    select_family,
    sql_data_differential,
)
from runtime.safety.payload_envelope import validate_payload, validate_probe_arguments
from runtime.lab.endpoint_contract import (
    ContractError,
    EndpointContract,
    EndpointRegistry,
    find_contract,
)
from runtime.lab.http_executor import HttpExecutor
from runtime.lab.probe_outcome import (
    ProbeOutcome,
    allows_finding,
    classify_differential,
    classify_precondition,
)
from runtime.lab.session_context import SessionContext
from runtime.lab.state_oracle import (
    reset_cart,
    snapshot_cart,
    snapshot_fact,
    state_diff,
)

if TYPE_CHECKING:  # Typing only; never imported at runtime.
    from runtime.discovery.discovery_engine import InventoryStore
    from runtime.evidence.discovery_recorder import DurableEvidenceRecorder
    from runtime.lab.capability_registry import CapabilityExecutionResult
    from runtime.safety.discovery_gate import ApprovalToken, CentralizedSafetyGate

ACTION_ID = "ACTION-PROBE-001"
ROOT = Path(__file__).resolve().parents[2]
ARTIFACT_NAME = "action_probe_001_verification"
CONTROL_PREFIX = "PBL6_CONTROL_"
SNIPPET_MAX_CHARS = 512
EXPECTED_PROBE_COUNT = 2

_SENTINELS = {SQLI: SQLI_SENTINEL, PATH: PATH_SENTINEL, XSS: XSS_SENTINEL}
_FINDING_FAMILIES = {
    SQLI: "SQL_INJECTION",
    PATH: "PATH_TRAVERSAL",
    XSS: "SCRIPT_INJECTION",
}
_CONFIDENCE = {
    "IMPACT_PROVEN": 0.95,
    "VERIFIED_IN_LAB": 0.75,
    "NEGATIVE": 0.60,
    "INCONCLUSIVE": 0.40,
    "REFUSED": 0.0,
}
_LIMITATIONS = [
    "Bounded payload plus benign control; no arbitrary command execution or data dump",
    "Payload and control are compared by a family sentinel; reflection alone is not proof",
    "Raw response bodies are not persisted; only a redacted snippet and its hash remain",
]


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _sha256_text(value: str) -> str:
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError:
        encoded = value.encode("utf-8", errors="replace")
    return hashlib.sha256(encoded).hexdigest()


def _payload_sha256(payload: Any) -> str:
    if not isinstance(payload, str):
        return ""
    return _sha256_text(payload)


def _bounded_payload(payload: Any) -> str:
    """Keep the artifact payload bounded; an oversized refusal is only hashed."""
    if not isinstance(payload, str):
        return ""
    try:
        encoded = payload.encode("utf-8")
    except UnicodeEncodeError:
        return "[UNENCODABLE_PAYLOAD]"
    if len(encoded) > 512:
        return "[PAYLOAD_TOO_LONG_OMITTED]"
    return payload


def _bounded_snippet(body: Any) -> str:
    """Redacted, length-bounded feedback. The raw body is never returned."""
    if not isinstance(body, str) or not body:
        return ""
    redacted = redact_secrets(body)
    if not isinstance(redacted, str):
        redacted = str(redacted)
    return redacted[:SNIPPET_MAX_CHARS]


def _xss_browser_title(html: str) -> tuple[str | None, str | None]:
    """Render captured HTML in an isolated Chromium page and read the title."""
    if not isinstance(html, str) or not html:
        return None, "XSS_HTML_EMPTY"
    encoded = base64.b64encode(html.encode("utf-8")).decode("ascii")
    try:
        completed = subprocess.run(
            ["node", str(ROOT / "scripts/demo/xss_probe.mjs")],
            input=json.dumps({"html_base64": encoded}),
            capture_output=True, text=True, timeout=20,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, f"XSS_BROWSER_UNAVAILABLE:{type(exc).__name__}"
    try:
        data = json.loads(completed.stdout)
    except (TypeError, ValueError):
        return None, "XSS_BROWSER_OUTPUT_INVALID"
    if not isinstance(data, dict) or data.get("browser_actual") is not True:
        return None, str((data or {}).get("error") or "XSS_BROWSER_UNAVAILABLE")
    title = data.get("title")
    if not isinstance(title, str) or len(title) > 200:
        return None, "XSS_BROWSER_TITLE_INVALID"
    return title, None


def _resource_path(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    parsed = urllib.parse.urlsplit(text)
    if parsed.scheme or parsed.netloc:
        text = parsed.path or "/"
    text = text.split("#", 1)[0].split("?", 1)[0]
    return text.rstrip("/") or "/"


def _query_parameters(value: Any) -> set[str]:
    query = urllib.parse.urlsplit(str(value or "")).query
    if not query:
        return set()
    return {name for name, _ in urllib.parse.parse_qsl(query, keep_blank_values=True) if name}


def _iter_inventory_items(inventory: Any):
    items = getattr(inventory, "items", None)
    if isinstance(items, dict):
        return items.values()
    return ()


def _find_observed_form(
    inventory: Any,
    resource: str,
    parameter: str,
    method: str,
) -> tuple[Any, dict[str, Any]] | None:
    resource_path = _resource_path(resource)
    if not resource_path or not parameter:
        return None
    for item in _iter_inventory_items(inventory):
        base = str(getattr(item, "canonical_url", "") or "")
        for form in getattr(item, "forms", []) or []:
            if not isinstance(form, dict):
                continue
            if str(form.get("method", "GET")).upper().strip() != method:
                continue
            action = str(form.get("action") or "").strip()
            target = urllib.parse.urljoin(base, action or base)
            if _resource_path(target) != resource_path:
                continue
            names = {
                str(inp.get("name", ""))
                for inp in form.get("inputs", []) or []
                if isinstance(inp, dict) and inp.get("name")
            }
            if parameter in names:
                return item, form
    return None


def _observed_get_query(inventory: Any, resource: str, parameter: str) -> bool:
    resource_path = _resource_path(resource)
    if parameter in _query_parameters(resource):
        return True
    for item in _iter_inventory_items(inventory):
        if _resource_path(getattr(item, "canonical_url", "")) != resource_path:
            continue
        if parameter in _query_parameters(getattr(item, "path", "")):
            return True
    return False


def _resolve_method(arguments: dict[str, Any], inventory: Any, resource: str, parameter: str) -> str:
    """Pick the observation-proven method; explicit values were already checked."""
    requested = arguments.get("method")
    if isinstance(requested, str) and requested.strip():
        return requested.strip().upper()
    if _observed_get_query(inventory, resource, parameter):
        return "GET"
    if _find_observed_form(inventory, resource, parameter, "GET") is not None:
        return "GET"
    if _find_observed_form(inventory, resource, parameter, "POST") is not None:
        return "POST"
    return "GET"


def _observed_form_fields(form: dict[str, Any]) -> dict[str, str]:
    """Closed field set from the observed form; no field is invented."""
    fields: dict[str, str] = {}
    for inp in form.get("inputs", []) or []:
        if not isinstance(inp, dict):
            continue
        name = str(inp.get("name", "")).strip()
        if not name or name in fields:
            continue
        input_type = str(inp.get("type", "")).lower()
        stored = inp.get("value")
        if isinstance(stored, (str, int, float)) and str(stored).strip():
            fields[name] = str(stored).strip()[:512]
            continue
        options = inp.get("options") or []
        selected = [
            str(option.get("value", ""))
            for option in options
            if isinstance(option, dict) and option.get("selected") and str(option.get("value", ""))
        ]
        nonempty = [
            str(option.get("value", ""))
            for option in options
            if isinstance(option, dict) and str(option.get("value", ""))
        ]
        if selected:
            fields[name] = selected[0]
        elif nonempty:
            fields[name] = nonempty[0]
        elif input_type in {"number", "range", "hidden"} or name.lower().endswith("_id") or name.lower() == "quantity":
            fields[name] = "1"
        else:
            fields[name] = "test"
    return fields




def _get_url(gate: Any, resource: str, parameter: str, value: str) -> str:
    parsed = urllib.parse.urlsplit(str(resource or ""))
    path = parsed.path or "/"
    query = dict(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))
    query[parameter] = value
    encoded = urllib.parse.urlencode(query)
    base_origin = str(getattr(gate, "base_origin", "") or "").rstrip("/")
    suffix = f"{path}?{encoded}" if encoded else path
    return f"{base_origin}{suffix}" if base_origin else suffix


def _base_guard_inputs(payload_sha256: str) -> dict[str, Any]:
    return {
        "control_complete": False,
        "signal_observed": False,
        "impact_observed": False,
        "sentinel_match": False,
        "check_family": UNKNOWN,
        "probe_count": 0,
        "expected_probe_count": EXPECTED_PROBE_COUNT,
        "payload_sha256": payload_sha256,
    }


def _differential_signal(family: str, payload_body: str, control_body: str) -> bool:
    """A family signal present in the payload response but absent from control.

    SQL injection can produce a syntax error without a sentinel; that is a
    signal, not impact proof. PATH evidence is the path sentinel itself, and
    XSS needs a browser DOM check that HTTP-only probing cannot provide.
    """
    if family == SQLI:
        if SQLI_SENTINEL in payload_body and SQLI_SENTINEL not in control_body:
            return True
        payload_error = any(pattern.search(payload_body) for pattern in SQLI_ERROR_PATTERNS)
        control_error = any(pattern.search(control_body) for pattern in SQLI_ERROR_PATTERNS)
        return (payload_error and not control_error) or sql_data_differential(payload_body, control_body)
    if family == PATH:
        return PATH_SENTINEL in payload_body and PATH_SENTINEL not in control_body
    return False


def _response_is_complete(response: Any) -> bool:
    return bool(
        response is not None
        and getattr(response, "durable_confirmed", False) is True
        and getattr(response, "outcome", "") in {"SUCCESS", "FAILURE"}
        and isinstance(getattr(response, "status_code", None), int)
        and 100 <= response.status_code <= 599
        and not getattr(response, "error_message", None)
        and not getattr(response, "truncated", False)
    )


def _response_is_refused(response: Any) -> bool:
    return bool(
        response is not None
        and (
            getattr(response, "outcome", "") == "DENIED"
            or bool(getattr(response, "refusal_reason", None))
        )
    )


class FreeFormProbeExecutor:
    """Executor for ``ACTION-PROBE-001`` (bounded free-form payload probes)."""

    def execute(
        self,
        proposal: dict[str, Any],
        gate: "CentralizedSafetyGate",
        recorder: "DurableEvidenceRecorder",
        run_id: str,
        target_id: str,
        inventory: "InventoryStore",
        approval: "ApprovalToken | None",
    ) -> "CapabilityExecutionResult":
        """Send the payload and its control, then record bounded evidence."""
        # Imported lazily: the registry imports this module at import time.
        from runtime.lab.capability_registry import CapabilityExecutionResult, VerificationFinding

        started_at_utc = _utc_now_iso()
        t0 = time.monotonic()
        initial_dispatch_count = int(getattr(gate, "network_dispatch_count", 0) or 0)
        session: SessionContext | None = getattr(gate, "session_context", None)
        executor = HttpExecutor(gate, session)

        resource = str(proposal.get("resource_ref", "/") or "/")
        parameter = str(proposal.get("parameter_name", "q") or "q")
        arguments = proposal.get("arguments")
        if not isinstance(arguments, dict):
            arguments = {}
        evidence_refs = proposal.get("evidence_refs", [])
        if not isinstance(evidence_refs, list):
            evidence_refs = []
        payload = arguments.get("payload")
        payload_sha256 = _payload_sha256(payload)

        probes: list[dict[str, Any]] = []
        evidence_ids: list[str] = []
        result_ids: list[str] = []
        intent_id: str | None = None
        control = ""
        control_sha256 = ""
        response_hash = ""
        control_response_hash = ""
        response_snippet = ""
        guard_inputs = _base_guard_inputs(payload_sha256)
        method = "GET"
        classification = "INCONCLUSIVE"
        probe_outcome = ProbeOutcome.INCONCLUSIVE
        reason = "Probe did not complete a payload/control pair"
        last_finding: Any = None
        xss_browser: dict[str, Any] = {}
        state_before = None
        state_after_payload = None
        state_before_control = None
        state_after_control = None
        payload_state_diff = None
        control_state_diff = None
        state_enabled = False
        state_debug: dict[str, Any] = {}

        def make_finding(check_family: str, refs: list[str]) -> Any:
            return VerificationFinding(
                finding_id=f"FIND-PROBE-{uuid.uuid4().hex[:8]}",
                family=_FINDING_FAMILIES.get(check_family, "IMPACT_PROBE"),
                classification=classification,
                resource_ref=resource,
                input_ref=parameter,
                source_observation_refs=[
                    item for item in evidence_refs if isinstance(item, str)
                ],
                verification_action=ACTION_ID,
                result_evidence_refs=list(refs),
                confidence=_CONFIDENCE.get(classification, 0.40),
                limitations=list(_LIMITATIONS),
                reason=reason,
            )

        def make_facts() -> list[dict[str, Any]]:
            facts = [
                {
                    "fact_id": f"FACT-PROBE-FEEDBACK-{uuid.uuid4().hex[:8]}",
                    "fact_type": "PROBE_FEEDBACK",
                    "subject": ACTION_ID,
                    "value": response_snippet,
                    "confidence": 0.40,
                },
                {
                    "fact_id": f"FACT-PROBE-OUTCOME-{uuid.uuid4().hex[:8]}",
                    "fact_type": "ACTION_OUTCOME",
                    "subject": f"{ACTION_ID}:{resource}:{parameter}",
                    "value": probe_outcome.value,
                    "confidence": _CONFIDENCE.get(classification, 0.40),
                },
            ]
            for suffix, state in (
                ("BEFORE", state_before),
                ("AFTER_PAYLOAD", state_after_payload),
                ("BEFORE_CONTROL", state_before_control),
                ("AFTER_CONTROL", state_after_control),
            ):
                fact = snapshot_fact(state, f"STATE_SNAPSHOT:/cart:{suffix}")
                if fact is not None:
                    fact["fact_id"] = f"FACT-STATE-{suffix}-{uuid.uuid4().hex[:8]}"
                    facts.append(fact)
            if payload_state_diff is not None:
                facts.append({
                    "fact_id": f"FACT-STATE-DIFF-{uuid.uuid4().hex[:8]}",
                    "fact_type": "CONTROL",
                    "subject": "STATE_DIFF:/cart:payload",
                    "value": json.dumps(payload_state_diff, separators=(",", ":")),
                    "confidence": 0.9,
                })
            if control_state_diff is not None:
                facts.append({
                    "fact_id": f"FACT-STATE-CTRL-{uuid.uuid4().hex[:8]}",
                    "fact_type": "CONTROL",
                    "subject": "STATE_DIFF:/cart:control",
                    "value": json.dumps(control_state_diff, separators=(",", ":")),
                    "confidence": 0.9,
                })
            return facts

        def dispatch(request: Any, stage: str) -> tuple[Any, str | None, str | None]:
            nonlocal evidence_ids, result_ids, intent_id
            before = len(getattr(recorder, "artifacts", []) or [])
            response = executor.send(request)
            new_intent: str | None = None
            new_result: str | None = None
            artifacts = getattr(recorder, "artifacts", []) or []
            for artifact in artifacts[before:]:
                if not isinstance(artifact, dict):
                    continue
                evidence_id = artifact.get("evidence_id")
                if not isinstance(evidence_id, str) or not evidence_id:
                    continue
                if evidence_id not in evidence_ids:
                    evidence_ids.append(evidence_id)
                if evidence_id.startswith("EV-INTENT-"):
                    new_intent = evidence_id
                    intent_id = evidence_id
                elif evidence_id.startswith("EV-RESULT-"):
                    new_result = evidence_id
                    result_ids.append(evidence_id)
            parsed = urllib.parse.urlsplit(str(getattr(request, "url", "") or ""))
            probes.append({
                "stage": stage,
                "method": str(getattr(request, "method", "") or "").upper(),
                "path": parsed.path or "/",
                "http_status": getattr(response, "status_code", 0),
                "outcome": getattr(response, "outcome", "ERROR"),
                "truncated": bool(getattr(response, "truncated", False)),
                "intent_evidence_id": new_intent,
                "result_evidence_id": new_result,
            })
            guard_inputs["probe_count"] = len(probes)
            return response, new_intent, new_result

        def persist(check_family: str, refs: list[str]) -> Any:
            nonlocal last_finding
            finding_allowed = allows_finding(probe_outcome)
            finding = make_finding(check_family, refs) if finding_allowed else None
            last_finding = finding
            artifact_payload = {
                "run_id": run_id,
                "target_id": target_id,
                "action_id": ACTION_ID,
                "resource": resource,
                "parameter": parameter,
                "method": method,
                "classification": classification,
                "probe_outcome": probe_outcome.value,
                "reason": reason,
                "payload": _bounded_payload(payload),
                "payload_sha256": payload_sha256,
                "control_sha256": control_sha256,
                "response_hash": response_hash,
                "control_response_hash": control_response_hash,
                "response_snippet": response_snippet,
                "state_before": state_before.as_dict() if state_before is not None else None,
                "state_after_payload": (state_after_payload.as_dict()
                                        if state_after_payload is not None else None),
                "state_after_control": (state_after_control.as_dict()
                                        if state_after_control is not None else None),
                "state_diff": payload_state_diff,
                "control_state_diff": control_state_diff,
                "state_oracle_enabled": state_enabled,
                "state_debug": state_debug,
                "guard_inputs": dict(guard_inputs),
                "finding": None if finding is None else {
                    "finding_id": finding.finding_id,
                    "family": finding.family,
                    "classification": finding.classification,
                    "resource_ref": finding.resource_ref,
                    "input_ref": finding.input_ref,
                    "source_observation_refs": list(finding.source_observation_refs),
                    "verification_action": finding.verification_action,
                    "result_evidence_refs": list(finding.result_evidence_refs),
                    "confidence": finding.confidence,
                    "limitations": list(finding.limitations),
                    "reason": finding.reason,
                    "path_input_evidence": finding.path_input_evidence,
                },
                "dispatches_made": int(getattr(gate, "network_dispatch_count", 0) or 0)
                - initial_dispatch_count,
                "derived_from": list(dict.fromkeys(evidence_ids)),
            }
            return recorder.persist_phase_artifact(
                ARTIFACT_NAME,
                artifact_payload,
                derived_from=list(dict.fromkeys(evidence_ids)),
                source="EXECUTOR",
            )

        def finish(phase_artifact: Any) -> Any:
            nonlocal last_finding
            dispatches = int(getattr(gate, "network_dispatch_count", 0) or 0) - initial_dispatch_count
            phase_id = phase_artifact.get("evidence_id") if isinstance(phase_artifact, dict) else None
            all_ids = list(dict.fromkeys(
                [*evidence_ids, *result_ids] + ([phase_id] if isinstance(phase_id, str) and phase_id else [])
            ))
            ended_at_utc = _utc_now_iso()
            finding_allowed = allows_finding(probe_outcome)
            finding = ((last_finding or make_finding(guard_inputs["check_family"], result_ids))
                       if finding_allowed else None)
            details = {
                "reason": reason,
                "classification": classification,
                "probe_outcome": probe_outcome.value,
                "method": method,
                "check_family": guard_inputs["check_family"],
                "guard_inputs": dict(guard_inputs),
                "payload_sha256": payload_sha256,
                "control_sha256": control_sha256,
                "response_hash": response_hash,
                "response_snippet": response_snippet,
                "state_before": state_before.as_dict() if state_before is not None else None,
                "state_after_payload": (state_after_payload.as_dict()
                                        if state_after_payload is not None else None),
                "state_after_control": (state_after_control.as_dict()
                                        if state_after_control is not None else None),
                "state_diff": payload_state_diff,
                "control_state_diff": control_state_diff,
                "state_oracle_enabled": state_enabled,
                "state_debug": state_debug,
                "xss_browser": dict(xss_browser),
                "dispatches_made": dispatches,
            }
            return CapabilityExecutionResult(
                action_id=ACTION_ID,
                target_id=target_id,
                outcome="DENIED" if classification == "REFUSED" else (
                    "FAILURE" if classification == "INCONCLUSIVE" else "SUCCESS"
                ),
                classification=classification,
                findings=[] if finding is None else [finding],
                new_facts=make_facts(),
                network_dispatch_count=dispatches,
                intent_evidence_id=intent_id,
                result_evidence_id=phase_id,
                details=details,
                started_at_utc=started_at_utc,
                ended_at_utc=ended_at_utc,
                duration_ms=int(round((time.monotonic() - t0) * 1000)),
                evidence_ids=all_ids,
                probes=probes,
            )

        # Envelope and provenance are checked before the gate sees anything.
        refusal = validate_payload(payload)
        if refusal is None:
            refusal = validate_probe_arguments(arguments, inventory, resource, parameter)
        if refusal is not None:
            classification = "REFUSED"
            reason = f"Probe refused before dispatch: {refusal}"
            phase = persist(UNKNOWN, [])
            return finish(phase)

        method = _resolve_method(arguments, inventory, resource, parameter)
        if method not in {"GET", "POST"}:
            classification = "REFUSED"
            reason = f"Probe refused before dispatch: UNOBSERVED_PROBE_METHOD:{method}"
            phase = persist(UNKNOWN, [])
            return finish(phase)

        default_form_fields: dict[str, str] = {}
        contract: EndpointContract | None = None
        if method == "POST":
            registry = EndpointRegistry.from_inventory(inventory)
            active_session_id = session.session_id if session is not None else None
            contract = registry.select(
                path=_resource_path(resource),
                method="POST",
                parameter=parameter,
                session_id=active_session_id,
            )
            if contract is None:
                if registry.has_cross_session(
                        path=_resource_path(resource), method="POST",
                        parameter=parameter, session_id=active_session_id):
                    probe_outcome = ProbeOutcome.AUTH_REQUIRED
                    classification = "INCONCLUSIVE"
                    reason = (
                        "AUTH_REQUIRED: SESSION_MISMATCH; the only observed POST forms "
                        f"for {_resource_path(resource)} belong to another session, so "
                        "no request was sent"
                    )
                else:
                    classification = "REFUSED"
                    reason = "Probe refused before dispatch: UNOBSERVED_INPUT"
                phase = persist(UNKNOWN, [])
                return finish(phase)
            default_form_fields = contract.defaults()
            probe_values = dict(default_form_fields)
            probe_values[parameter] = "1"
            if session is not None and session.csrf_token and "csrf_token" in probe_values:
                probe_values["csrf_token"] = session.csrf_token
            contract_error = contract.validate_values(probe_values)
            if contract_error is not None:
                probe_outcome = ProbeOutcome.CONTRACT_REJECTED
                classification = "INCONCLUSIVE"
                reason = (
                    f"CONTRACT_REJECTED: {contract_error} for {parameter}; the value "
                    "violates the observed field contract, so no request was sent"
                )
                phase = persist(UNKNOWN, [])
                return finish(phase)
            try:
                contract.render(probe_values)
            except ContractError as exc:
                probe_outcome = ProbeOutcome.INPUT_REJECTED
                classification = "INCONCLUSIVE"
                reason = f"INPUT_REJECTED: CONTRACT_INVALID ({exc}); no request was sent"
                phase = persist(UNKNOWN, [])
                return finish(phase)
            payload_error = contract.validate_value(parameter, payload)
            if payload_error is not None:
                probe_outcome = ProbeOutcome.CONTRACT_REJECTED
                classification = "INCONCLUSIVE"
                reason = (
                    f"CONTRACT_REJECTED: {payload_error} for {parameter}; the value "
                    "violates the observed field contract, so no request was sent"
                )
                phase = persist(UNKNOWN, [])
                return finish(phase)

        control = CONTROL_PREFIX + uuid.uuid4().hex
        if contract is not None:
            spec = next((item for item in contract.fields if item.name == parameter), None)
            if spec is not None and spec.type in {"number", "range", "decimal", "integer"}:
                for candidate in ("1", "2", "3", "4"):
                    if str(payload) == candidate:
                        continue
                    if contract.validate_value(parameter, candidate) is None:
                        control = candidate
                        break
        control_sha256 = _sha256_text(control)

        def request_for(value: str) -> Any:
            from runtime.safety.discovery_gate import DiscoveryRequest

            session_headers = ({} if session is not None
                               else dict(getattr(gate, "session_headers", {}) or {}))
            if method == "POST":
                values = dict(default_form_fields)
                if session is not None and session.csrf_token and "csrf_token" in values:
                    values["csrf_token"] = session.csrf_token
                values[parameter] = value
                assert contract is not None
                content_type, body = contract.render(values)
                return DiscoveryRequest(
                    run_id=run_id,
                    target_id=target_id,
                    action_id=ACTION_ID,
                    url=f"{str(getattr(gate, 'base_origin', '') or '').rstrip('/')}{_resource_path(resource)}",
                    method="POST",
                    form=values,
                    headers=session_headers,
                    approval=approval,
                    payload=value,
                    body=body,
                    content_type=content_type,
                )
            return DiscoveryRequest(
                run_id=run_id,
                target_id=target_id,
                action_id=ACTION_ID,
                url=_get_url(gate, resource, parameter, value),
                method="GET",
                headers=session_headers,
                approval=approval,
                payload=value,
            )

        # State oracle (only for POST probes in a live session).
        state_enabled = (session is not None
                         and bool(getattr(session, "state_oracle", False))
                         and method == "POST")
        if state_enabled:
            reset_cart(gate, session, run_id=run_id, target_id=target_id, approval=approval)
            state_before = snapshot_cart(
                gate, session, run_id=run_id, target_id=target_id, approval=approval,
                debug=state_debug.setdefault("before", {}))

        # Payload first. A gate refusal or an unusable response stops here.
        payload_response, _, _ = dispatch(request_for(payload), "PROBE_PAYLOAD")
        if getattr(gate, "halted_due_to_evidence", False) or (
            not getattr(payload_response, "durable_confirmed", False)
            and (getattr(payload_response, "outcome", "") != "DENIED"
                 or "EVIDENCE" in (getattr(payload_response, "refusal_reason", "") or ""))
        ):
            raise EvidenceFailure(
                getattr(payload_response, "refusal_reason", None)
                or "Gate halted due to evidence failure"
            )

        if _response_is_refused(payload_response):
            classification = "REFUSED"
            reason = "Safety Gate refused probe payload: " + (
                getattr(payload_response, "refusal_reason", None)
                or getattr(payload_response, "outcome", "ERROR")
            )
            phase = persist(UNKNOWN, [])
            return finish(phase)

        pre_outcome, pre_detail = classify_precondition(payload_response)
        if pre_outcome is ProbeOutcome.AUTH_REQUIRED and executor.refresh_csrf(
                run_id=run_id, target_id=target_id, approval=approval):
            payload_response, _, _ = dispatch(request_for(payload), "PROBE_PAYLOAD_REFRESH")
            pre_outcome, pre_detail = classify_precondition(payload_response)
        if pre_outcome is not None:
            probe_outcome = pre_outcome
            classification = "INCONCLUSIVE"
            response_snippet = _bounded_snippet(payload_response.body)
            response_hash = _sha256_text(
                payload_response.body if isinstance(payload_response.body, str) else "")
            reason = (
                f"{pre_outcome.value}: {pre_detail} from {resource}; the application did "
                "not process the input, so no payload/control comparison was made"
            )
            phase = persist(UNKNOWN, [])
            return finish(phase)

        if not _response_is_complete(payload_response):
            classification = "INCONCLUSIVE"
            reason = "Incomplete payload response; control was not usable"
            phase = persist(UNKNOWN, [])
            return finish(phase)

        response_hash = _sha256_text(payload_response.body if isinstance(payload_response.body, str) else "")
        response_snippet = _bounded_snippet(payload_response.body)
        if state_enabled:
            state_after_payload = snapshot_cart(
                gate, session, run_id=run_id, target_id=target_id, approval=approval,
                debug=state_debug.setdefault("after_payload", {}))
            payload_state_diff = state_diff(state_before, state_after_payload)

        if state_enabled:
            reset_cart(gate, session, run_id=run_id, target_id=target_id, approval=approval)
            state_before_control = snapshot_cart(
                gate, session, run_id=run_id, target_id=target_id, approval=approval,
                debug=state_debug.setdefault("before_control", {}))

        # Control is the same request shape with an inert token in the input.
        control_response, _, _ = dispatch(request_for(control), "PROBE_CONTROL")
        if getattr(gate, "halted_due_to_evidence", False) or (
            not getattr(control_response, "durable_confirmed", False)
            and (getattr(control_response, "outcome", "") != "DENIED"
                 or "EVIDENCE" in (getattr(control_response, "refusal_reason", "") or ""))
        ):
            raise EvidenceFailure(
                getattr(control_response, "refusal_reason", None)
                or "Gate halted due to evidence failure"
            )

        if _response_is_refused(control_response):
            payload_body = payload_response.body if isinstance(payload_response.body, str) else ""
            check_family = select_family(arguments.get("intent_family"), payload_body)
            guard_inputs["check_family"] = check_family
            classification = "INCONCLUSIVE"
            reason = "Safety Gate refused probe control: " + (
                getattr(control_response, "refusal_reason", None)
                or getattr(control_response, "outcome", "ERROR")
            ) + "; control is incomplete"
            phase = persist(check_family, [])
            return finish(phase)

        control_complete = _response_is_complete(control_response)
        guard_inputs["control_complete"] = control_complete
        guard_inputs["probe_count"] = len(probes)
        if state_enabled:
            state_after_control = snapshot_cart(
                gate, session, run_id=run_id, target_id=target_id, approval=approval,
                debug=state_debug.setdefault("after_control", {}))
            control_state_diff = state_diff(state_before_control, state_after_control)

        payload_body = payload_response.body if isinstance(payload_response.body, str) else ""
        control_body = control_response.body if isinstance(control_response.body, str) else ""
        control_response_hash = _sha256_text(control_body)

        check_family = select_family(arguments.get("intent_family"), payload_body, control_body)
        guard_inputs["check_family"] = check_family

        if control_complete:
            control_outcome, control_detail = classify_precondition(control_response)
            if control_outcome is ProbeOutcome.AUTH_REQUIRED and \
                    getattr(payload_response, "status_code", 0) == 200:
                classification = "IMPACT_PROVEN"
                probe_outcome = ProbeOutcome.SIGNAL
                guard_inputs["impact_observed"] = True
                guard_inputs["signal_observed"] = True
                reason = (
                    "Differential auth bypass: payload returned HTTP 200 while the "
                    f"control returned HTTP {getattr(control_response, 'status_code', 0)} "
                    f"({control_outcome.value}); the authenticated response is absent "
                    "from the control"
                )
                phase = persist(check_family, result_ids)
                return finish(phase)
            if control_outcome is not None:
                probe_outcome = control_outcome
                classification = "INCONCLUSIVE"
                reason = (
                    f"{control_outcome.value}: {control_detail} from the control request "
                    f"to {resource}; the control was not processed, so no payload/control "
                    "comparison was made"
                )
                phase = persist(check_family, [])
                return finish(phase)

        if control_complete:
            if check_family == XSS:
                payload_title, payload_error = _xss_browser_title(payload_body)
                control_title, control_error = _xss_browser_title(control_body)
                impact_observed = payload_title == "PBL6_XSS_OK" and control_title != "PBL6_XSS_OK"
                sentinel_match = impact_observed
                signal_observed = "PBL6_XSS_OK" in payload_body or impact_observed
                xss_browser = {
                    "payload_title": payload_title,
                    "control_title": control_title,
                    "payload_error": payload_error,
                    "control_error": control_error,
                }
                guard_inputs["impact_observed"] = impact_observed
                guard_inputs["sentinel_match"] = sentinel_match
                guard_inputs["signal_observed"] = signal_observed
                if impact_observed:
                    classification = "IMPACT_PROVEN"
                    probe_outcome = ProbeOutcome.SIGNAL
                    reason = "XSS marker executed in the isolated browser and not in the control"
                else:
                    classification = "INCONCLUSIVE"
                    probe_outcome = ProbeOutcome.INCONCLUSIVE
                    reason = "XSS browser execution was not proven: " + (
                        payload_error or control_error or "marker not set"
                    )
            else:
                sentinel = _SENTINELS.get(check_family, "")
                impact_observed, sentinel_match = detect_impact(
                    check_family, payload_body, control_body, sentinel,
                    payload_literal=str(arguments.get("payload") or ""),
                )
                signal_observed = _differential_signal(check_family, payload_body, control_body)
                guard_inputs["impact_observed"] = impact_observed
                guard_inputs["sentinel_match"] = sentinel_match
                guard_inputs["signal_observed"] = signal_observed

                if impact_observed:
                    classification = "IMPACT_PROVEN"
                    probe_outcome = ProbeOutcome.SIGNAL
                    reason = "Differential impact observed in the payload response and absent from control"
                elif signal_observed:
                    classification = "VERIFIED_IN_LAB"
                    probe_outcome = ProbeOutcome.SIGNAL
                    reason = "Family signal observed in the payload response and absent from control"
                else:
                    classification = "NEGATIVE"
                    probe_outcome = ProbeOutcome.TESTED_NEGATIVE
                    reason = "No family signal observed for the payload against its control"
                    if payload_state_diff is not None and payload_state_diff.get("changed"):
                        reason += (
                            "; cart state changed on the payload: "
                            + json.dumps(payload_state_diff, separators=(",", ":")))
        else:
            classification = "INCONCLUSIVE"
            probe_outcome = ProbeOutcome.INCONCLUSIVE
            reason = "Control response was incomplete; impact cannot be compared"

        phase = persist(check_family, result_ids)
        return finish(phase)
