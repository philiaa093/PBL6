"""Task 5: ACTION-PROBE-001 executor sends payload plus control and records evidence."""
from __future__ import annotations

import copy
import hashlib
import json
import urllib.parse

import pytest

from runtime.discovery.discovery_engine import InventoryItem, InventoryStore
from runtime.evidence.discovery_recorder import redact_secrets
from runtime.lab.free_form_probe import ARTIFACT_NAME, FreeFormProbeExecutor
from runtime.safety.discovery_gate import ApprovalToken, DispatchResponse

ACTION_ID = "ACTION-PROBE-001"
RUN_ID = "RUN-PROBE-EXEC"
TARGET_ID = "lab-sqli-001"
BASE_ORIGIN = "http://127.0.0.1:18081"
PAYLOAD = "' OR 1=1--"
SQL_SENTINEL = "PBL6_SQLI_OK"
GUARD_KEYS = {
    "control_complete",
    "signal_observed",
    "impact_observed",
    "sentinel_match",
    "check_family",
    "probe_count",
    "expected_probe_count",
    "payload_sha256",
}


def approval() -> ApprovalToken:
    return ApprovalToken(
        approval_id="APP-PROBE-EXEC",
        run_id=RUN_ID,
        target_id=TARGET_ID,
        action_id=ACTION_ID,
        not_before=0,
        expires_at=9999999999,
    )


def response(
    body: str = "",
    *,
    status: int = 200,
    outcome: str = "SUCCESS",
    durable: bool = True,
    truncated: bool = False,
    refusal: str | None = None,
) -> DispatchResponse:
    return DispatchResponse(
        status_code=status,
        headers={},
        body=body,
        raw_bytes_len=len(body.encode("utf-8")),
        truncated=truncated,
        outcome=outcome,
        durable_confirmed=durable,
        canonical_url=f"{BASE_ORIGIN}/search",
        refusal_reason=refusal,
    )


class RecordingRecorder:
    """In-memory recorder that mimics the gate's intent/result evidence shape."""

    def __init__(self) -> None:
        self.artifacts: list[dict] = []
        self.phase_artifacts: list[tuple[str, dict, list[str]]] = []
        self.last_payload: dict | None = None
        self.last_phase_name: str | None = None
        self._counter = 0

    def _next_id(self, prefix: str) -> str:
        self._counter += 1
        return f"EV-{prefix}-{self._counter:04d}"

    def persist_intent(self, payload, derived_from=None, *, source=None):
        artifact = {
            "evidence_id": self._next_id("INTENT"),
            "derived_from": list(derived_from or []),
        }
        self.artifacts.append(artifact)
        return artifact

    def persist_result(self, payload, derived_from=None, *, source=None):
        artifact = {
            "evidence_id": self._next_id("RESULT"),
            "derived_from": list(derived_from or []),
        }
        self.artifacts.append(artifact)
        return artifact

    def persist_phase_artifact(
        self, name, payload_data, expected_state=None, observed_state=None,
        derived_from=None, *, source=None,
    ):
        self._counter += 1
        artifact = {
            "evidence_id": f"EV-PHASE-{self._counter:04d}",
            "derived_from": list(derived_from or []),
        }
        self.artifacts.append(artifact)
        self.last_phase_name = name
        self.last_payload = copy.deepcopy(redact_secrets(payload_data))
        self.phase_artifacts.append((name, self.last_payload, list(derived_from or [])))
        return artifact


class RecordingGate:
    """Fake gate: records probe transmissions and appends evidence like the real gate."""

    base_origin = BASE_ORIGIN

    def __init__(self, recorder: RecordingRecorder, responses: list[DispatchResponse]) -> None:
        self.recorder = recorder
        self.responses = list(responses)
        self.requests = []
        self.sent_payloads: list[str] = []
        self.sent_forms: list[dict[str, str]] = []
        self.network_dispatch_count = 0
        self.halted_due_to_evidence = False
        self._counter = 0

    def dispatch(self, request):
        self.requests.append(request)
        response = self.responses[len(self.requests) - 1]
        if response.outcome == "DENIED":
            return response

        self.network_dispatch_count += 1
        if request.payload is not None:
            self.sent_payloads.append(request.payload)
            if request.method == "POST":
                self.sent_forms.append(dict(request.form))
        self._counter += 1
        intent = self.recorder.persist_intent({"action_id": request.action_id})
        self.recorder.persist_result(
            {"action_id": request.action_id, "status_code": response.status_code},
            derived_from=[intent["evidence_id"]],
        )
        return response


def inventory_with_get_input() -> InventoryStore:
    inventory = InventoryStore()
    url = f"{BASE_ORIGIN}/search?q=test"
    inventory.record_item(InventoryItem(
        canonical_url=url,
        path="/search?q=test",
        method="GET",
        source_observation_id="OBS-GET",
        parent_url=None,
        depth=0,
        status_code=200,
        content_type="text/html",
        body_bytes=128,
        truncated=False,
        forms=[],
        links_found=[],
        redirect_to=None,
        discovered_at_utc="2026-12-12T00:00:00Z",
        redacted=True,
    ))
    return inventory


def inventory_with_post_form() -> InventoryStore:
    inventory = InventoryStore()
    url = f"{BASE_ORIGIN}/search"
    inventory.record_item(InventoryItem(
        canonical_url=url,
        path="/search",
        method="GET",
        source_observation_id="OBS-POST",
        parent_url=None,
        depth=0,
        status_code=200,
        content_type="text/html",
        body_bytes=256,
        truncated=False,
        forms=[{
            "action": "/search",
            "method": "POST",
            "inputs": [
                {"name": "q", "type": "text"},
                {"name": "csrf", "type": "hidden"},
            ],
        }],
        links_found=[],
        redirect_to=None,
        discovered_at_utc="2026-12-12T00:00:00Z",
        redacted=True,
    ))
    return inventory


def execute(inventory, responses, arguments, *, resource="/search", parameter="q",
            session_headers=None):
    recorder = RecordingRecorder()
    gate = RecordingGate(recorder, responses)
    if session_headers:
        gate.session_headers = dict(session_headers)
    result = FreeFormProbeExecutor().execute(
        proposal={
            "action_id": ACTION_ID,
            "resource_ref": resource,
            "parameter_name": parameter,
            "arguments": arguments,
        },
        gate=gate,
        recorder=recorder,
        run_id=RUN_ID,
        target_id=TARGET_ID,
        inventory=inventory,
        approval=approval(),
    )
    return result, gate, recorder


def feedback_fact(result):
    matches = [fact for fact in result.new_facts if fact.get("fact_type") == "PROBE_FEEDBACK"]
    assert len(matches) == 1
    return matches[0]


def test_executor_sends_payload_and_control_and_proves_impact():
    body = f"<html>{SQL_SENTINEL}</html>"
    control_body = "<html>clean</html>"
    result, gate, recorder = execute(
        inventory_with_get_input(),
        [response(body), response(control_body)],
        {"payload": PAYLOAD, "method": "GET", "intent_family": "SQLI"},
    )

    assert [request.method for request in gate.requests] == ["GET", "GET"]
    assert gate.sent_payloads[0] == PAYLOAD
    assert gate.sent_payloads[1].startswith("PBL6_CONTROL_")
    assert gate.network_dispatch_count == 2
    assert result.classification == "IMPACT_PROVEN"
    assert result.outcome == "SUCCESS"
    assert result.network_dispatch_count == 2

    guard = result.details["guard_inputs"]
    assert set(guard) == GUARD_KEYS
    assert guard["control_complete"] is True
    assert guard["signal_observed"] is True
    assert guard["impact_observed"] is True
    assert guard["sentinel_match"] is True
    assert guard["check_family"] == "SQLI"
    assert guard["probe_count"] == 2
    assert guard["expected_probe_count"] == 2
    assert guard["payload_sha256"] == hashlib.sha256(PAYLOAD.encode("utf-8")).hexdigest()

    artifact = recorder.last_payload
    assert artifact is not None
    assert recorder.last_phase_name == ARTIFACT_NAME
    for key in (
        "action_id", "resource", "parameter", "classification", "payload",
        "payload_sha256", "control_sha256", "response_hash", "response_snippet",
        "guard_inputs", "derived_from",
    ):
        assert key in artifact
    assert artifact["action_id"] == ACTION_ID
    assert artifact["resource"] == "/search"
    assert artifact["parameter"] == "q"
    assert artifact["classification"] == "IMPACT_PROVEN"
    assert artifact["payload"] == PAYLOAD
    assert artifact["payload_sha256"] == hashlib.sha256(PAYLOAD.encode("utf-8")).hexdigest()
    assert artifact["control_sha256"] == hashlib.sha256(
        gate.sent_payloads[1].encode("utf-8")
    ).hexdigest()
    assert artifact["response_hash"] == hashlib.sha256(body.encode("utf-8")).hexdigest()
    assert artifact["response_snippet"] == body
    assert len(artifact["response_snippet"]) <= 512
    assert artifact["guard_inputs"] == guard
    assert artifact["derived_from"]
    assert result.result_evidence_id == recorder.artifacts[-1]["evidence_id"]
    assert result.intent_evidence_id is not None
    assert result.intent_evidence_id.startswith("EV-INTENT-")

    fact = feedback_fact(result)
    assert fact["subject"] == ACTION_ID
    assert isinstance(fact["value"], str)
    assert fact["value"] == artifact["response_snippet"]
    assert isinstance(fact["confidence"], (int, float))


def test_sentinel_in_control_is_not_impact():
    result, gate, recorder = execute(
        inventory_with_get_input(),
        [response(f"{SQL_SENTINEL} payload"), response(f"{SQL_SENTINEL} control")],
        {"payload": PAYLOAD, "method": "GET", "intent_family": "SQLI"},
    )

    assert len(gate.sent_payloads) == 2
    assert result.classification == "NEGATIVE"
    guard = result.details["guard_inputs"]
    assert guard["control_complete"] is True
    assert guard["impact_observed"] is False
    assert guard["sentinel_match"] is False
    assert guard["signal_observed"] is False
    assert recorder.last_payload["classification"] == "NEGATIVE"


def test_post_uses_only_observed_form_fields():
    result, gate, recorder = execute(
        inventory_with_post_form(),
        [response(SQL_SENTINEL), response("clean")],
        {"payload": PAYLOAD, "method": "POST", "intent_family": "SQLI"},
    )

    assert [request.method for request in gate.requests] == ["POST", "POST"]
    assert len(gate.sent_forms) == 2
    assert set(gate.sent_forms[0]) == {"q", "csrf"}
    assert set(gate.sent_forms[1]) == {"q", "csrf"}
    assert gate.sent_forms[0]["q"] == PAYLOAD
    assert gate.sent_forms[1]["q"].startswith("PBL6_CONTROL_")
    assert gate.sent_forms[0]["csrf"] == gate.sent_forms[1]["csrf"] == "1"
    assert result.classification == "IMPACT_PROVEN"
    assert recorder.last_payload["method"] == "POST"
    assert recorder.last_payload["payload"] == PAYLOAD


def test_stored_form_values_are_preserved_for_verification():
    inventory = inventory_with_post_form()
    item = next(iter(inventory.items.values()))
    item.forms = [{
        "action": "/search",
        "method": "POST",
        "inputs": [
            {"name": "q", "type": "text"},
            {"name": "csrf", "type": "hidden", "value": "c" * 64},
        ],
    }]
    result, gate, _ = execute(
        inventory,
        [response(SQL_SENTINEL), response("clean")],
        {"payload": PAYLOAD, "method": "POST", "intent_family": "SQLI"},
    )

    assert result.classification == "IMPACT_PROVEN"
    assert gate.sent_forms[0]["csrf"] == "c" * 64
    assert gate.sent_forms[1]["csrf"] == "c" * 64


def test_invalid_envelope_is_refused_without_dispatch():
    refused_payload = "http://evil.invalid/collect"
    result, gate, recorder = execute(
        inventory_with_get_input(),
        [response("should not be used")],
        {"payload": refused_payload, "method": "GET"},
    )

    assert result.classification == "REFUSED"
    assert result.outcome == "DENIED"
    assert result.network_dispatch_count == 0
    assert gate.requests == []
    assert gate.sent_payloads == []
    assert result.details["guard_inputs"]["probe_count"] == 0
    assert result.details["guard_inputs"]["expected_probe_count"] == 2
    assert result.details["guard_inputs"]["control_complete"] is False
    artifact = recorder.last_payload
    assert artifact["classification"] == "REFUSED"
    assert artifact["payload"] == refused_payload
    assert artifact["derived_from"] == []
    assert feedback_fact(result)["subject"] == ACTION_ID


def test_unobserved_parameter_is_refused_without_dispatch():
    result, gate, _ = execute(
        inventory_with_get_input(),
        [response("should not be used")],
        {"payload": PAYLOAD, "method": "GET"},
        parameter="missing",
    )

    assert result.classification == "REFUSED"
    assert result.outcome == "DENIED"
    assert gate.requests == []


def test_auth_required_is_inconclusive_and_not_a_finding():
    result, gate, recorder = execute(
        inventory_with_get_input(),
        [response('{"error": "Request is not authorized"}', status=401)],
        {"payload": PAYLOAD, "method": "GET"},
    )

    assert result.classification == "INCONCLUSIVE"
    assert result.outcome == "FAILURE"
    assert result.details["reason"].startswith("AUTH_REQUIRED")
    assert result.details["probe_outcome"] == "AUTH_REQUIRED"
    assert result.findings == []
    assert len(gate.requests) == 1
    assert gate.sent_payloads == [PAYLOAD]
    artifact = recorder.last_payload
    assert artifact["classification"] == "INCONCLUSIVE"
    assert artifact["probe_outcome"] == "AUTH_REQUIRED"
    assert artifact["finding"] is None
    outcome = [fact for fact in result.new_facts if fact.get("fact_type") == "ACTION_OUTCOME"]
    assert outcome[0]["value"] == "AUTH_REQUIRED"


def test_session_headers_travel_with_probe_requests():
    result, gate, _ = execute(
        inventory_with_get_input(),
        [response("clean-a"), response("clean-b")],
        {"payload": PAYLOAD, "method": "GET"},
        session_headers={"Cookie": "session=abc123"},
    )

    assert result.classification == "NEGATIVE"
    assert [request.headers for request in gate.requests] == [
        {"Cookie": "session=abc123"},
        {"Cookie": "session=abc123"},
    ]


def test_response_snippet_is_redacted_and_bounded():
    marker = "RAW_BODY_TAIL_MARKER"
    body = "session=SUPERSECRET123 " + ("A" * 700) + marker
    result, gate, recorder = execute(
        inventory_with_get_input(),
        [response(body), response("clean")],
        {"payload": PAYLOAD, "method": "GET"},
    )

    assert len(gate.sent_payloads) == 2
    artifact = recorder.last_payload
    snippet = artifact["response_snippet"]
    assert len(snippet) <= 512
    assert "SUPERSECRET123" not in snippet
    assert "session=[REDACTED]" in snippet
    assert marker not in json.dumps(artifact)
    assert artifact["response_hash"] == hashlib.sha256(body.encode("utf-8")).hexdigest()
    assert feedback_fact(result)["value"] == snippet


def test_auth_bypass_differential_is_impact_and_token_is_redacted():
    jwt = ("eyJhbGciOiJSUzI1NiJ9."
           "eyJkYXRhIjp7ImVtYWlsIjoiYWRtaW5AanVpY2Utc2gub3AifQ."
           "c2lnbmF0dXJlLXZhbHVl")
    body = json.dumps({"authentication": {"token": jwt}})
    result, gate, recorder = execute(
        inventory_with_get_input(),
        [response(body, status=200), response("Invalid email or password", status=401)],
        {"payload": PAYLOAD, "method": "GET", "intent_family": "SQLI"},
    )

    assert result.classification == "IMPACT_PROVEN"
    assert result.details["probe_outcome"] == "SIGNAL"
    assert result.details["guard_inputs"]["impact_observed"] is True
    assert result.details["guard_inputs"]["signal_observed"] is True
    assert len(result.findings) == 1
    snippet = recorder.last_payload["response_snippet"]
    assert "eyJ" not in snippet
    assert jwt not in json.dumps(recorder.last_payload)
    assert "REDACTED" in snippet


def test_incomplete_control_is_inconclusive_and_fails_closed():
    result, gate, recorder = execute(
        inventory_with_get_input(),
        [response(SQL_SENTINEL), response("clean", truncated=True)],
        {"payload": PAYLOAD, "method": "GET", "intent_family": "SQLI"},
    )

    assert len(gate.sent_payloads) == 2
    assert result.classification == "INCONCLUSIVE"
    guard = result.details["guard_inputs"]
    assert guard["control_complete"] is False
    assert guard["impact_observed"] is False
    assert guard["sentinel_match"] is False
    assert guard["signal_observed"] is False
    assert guard["probe_count"] == 2
    assert recorder.last_payload["classification"] == "INCONCLUSIVE"


def test_gate_denied_payload_is_refused_without_control():
    result, gate, recorder = execute(
        inventory_with_get_input(),
        [response("", status=0, outcome="DENIED", durable=False, refusal="KILL_SWITCH_ACTIVE")],
        {"payload": PAYLOAD, "method": "GET"},
    )

    assert result.classification == "REFUSED"
    assert result.outcome == "DENIED"
    assert len(gate.requests) == 1
    assert gate.sent_payloads == []
    assert result.network_dispatch_count == 0
    assert result.details["guard_inputs"]["probe_count"] == 1
    assert recorder.last_payload["classification"] == "REFUSED"


def test_gate_denied_control_is_inconclusive():
    result, gate, recorder = execute(
        inventory_with_get_input(),
        [
            response(SQL_SENTINEL),
            response("", status=0, outcome="DENIED", durable=False, refusal="BUDGET_EXHAUSTED"),
        ],
        {"payload": PAYLOAD, "method": "GET", "intent_family": "SQLI"},
    )

    assert len(gate.requests) == 2
    assert len(gate.sent_payloads) == 1
    assert result.classification == "INCONCLUSIVE"
    assert result.outcome == "FAILURE"
    guard = result.details["guard_inputs"]
    assert guard["control_complete"] is False
    assert guard["check_family"] == "SQLI"
    assert guard["impact_observed"] is False
    assert guard["sentinel_match"] is False
    assert guard["signal_observed"] is False
    assert guard["probe_count"] == 2
    assert recorder.last_payload["classification"] == "INCONCLUSIVE"


def test_probe_feedback_fact_contract_does_not_embed_a_dict():
    result, _, recorder = execute(
        inventory_with_get_input(),
        [response("plain body"), response("clean")],
        {"payload": PAYLOAD, "method": "GET"},
    )

    fact = feedback_fact(result)
    assert fact["subject"] == "ACTION-PROBE-001"
    assert type(fact["value"]) is str
    assert fact["value"] == recorder.last_payload["response_snippet"]
    assert 0.0 <= float(fact["confidence"]) <= 1.0
    assert isinstance(fact["fact_id"], str) and fact["fact_id"]


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
