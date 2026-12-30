"""Gate-level envelope tests for ACTION-PROBE-001 (TRANCHE-IMPACT-01, Task 4).

The centralized gate is the single bottleneck for target network I/O. For the
bounded free-form probe it must refuse an out-of-envelope ``payload`` before any
target/action/approval/budget work or network dispatch, and it must still send a
valid bounded payload through the existing verification path unchanged.
"""
from __future__ import annotations

import time
import urllib.parse
from pathlib import Path
from unittest.mock import patch

import pytest

from runtime.evidence.discovery_recorder import DurableEvidenceRecorder
from runtime.safety.discovery_gate import (
    ApprovalToken,
    BudgetTracker,
    CentralizedSafetyGate,
    DiscoveryRequest,
    KillSwitch,
    TokenBucketRateLimiter,
)

RUN_ID = "RUN-PROBE-GATE"
TARGET_ID = "lab-sqli-001"
ACTION_ID = "ACTION-PROBE-001"
BASE_ORIGIN = "http://127.0.0.1:18081"


@pytest.fixture()
def recorder(tmp_path: Path) -> DurableEvidenceRecorder:
    return DurableEvidenceRecorder(run_id=RUN_ID, base_dir=tmp_path / "evidence")


@pytest.fixture()
def approval() -> ApprovalToken:
    now = time.time()
    return ApprovalToken(
        approval_id="APP-PROBE-GATE",
        run_id=RUN_ID,
        target_id=TARGET_ID,
        action_id=ACTION_ID,
        not_before=now - 10,
        expires_at=now + 300,
    )


@pytest.fixture()
def gate(recorder: DurableEvidenceRecorder) -> CentralizedSafetyGate:
    return build_gate(recorder, {ACTION_ID})


def build_gate(
    recorder: DurableEvidenceRecorder,
    action_allowlist: set[str],
) -> CentralizedSafetyGate:
    return CentralizedSafetyGate(
        base_origin=BASE_ORIGIN,
        target_registry={TARGET_ID: {"host": "127.0.0.1", "port": 18081}},
        target_allowlist={TARGET_ID},
        action_allowlist=action_allowlist,
        recorder=recorder,
        budget_tracker=BudgetTracker(),
        rate_limiter=TokenBucketRateLimiter(requests_per_second=100.0, burst=10),
        kill_switch=KillSwitch(),
        lab_mode=True,
    )


def probe_request(approval: ApprovalToken, payload: str | None) -> DiscoveryRequest:
    return DiscoveryRequest(
        run_id=RUN_ID,
        target_id=TARGET_ID,
        action_id=ACTION_ID,
        url=f"{BASE_ORIGIN}/search",
        method="GET",
        approval=approval,
        payload=payload,
    )


def assert_denied_before_dispatch(
    gate: CentralizedSafetyGate,
    recorder: DurableEvidenceRecorder,
    response,
    reason: str,
) -> None:
    assert response.outcome == "DENIED"
    assert response.refusal_reason == reason
    assert gate.network_dispatch_count == 0
    # Envelope refusal happens before intent persistence: no evidence written.
    assert recorder.artifacts == []


def test_payload_too_long_is_denied(gate, approval, recorder) -> None:
    response = gate.dispatch(probe_request(approval, "a" * 513))

    assert_denied_before_dispatch(gate, recorder, response, "PAYLOAD_TOO_LONG")


def test_external_url_payload_is_denied(gate, approval, recorder) -> None:
    response = gate.dispatch(probe_request(approval, "http://evil.invalid/collect"))

    assert_denied_before_dispatch(gate, recorder, response, "PAYLOAD_EXTERNAL_URL")


def test_encoded_crlf_payload_is_denied(gate, approval, recorder) -> None:
    response = gate.dispatch(probe_request(approval, "a%0d%0ab"))

    assert_denied_before_dispatch(gate, recorder, response, "PAYLOAD_CONTROL_CHARS")


def test_missing_payload_is_denied(gate, approval, recorder) -> None:
    response = gate.dispatch(probe_request(approval, None))

    assert_denied_before_dispatch(gate, recorder, response, "PAYLOAD_EMPTY")


def test_payload_on_non_probe_action_is_denied(recorder) -> None:
    now = time.time()
    web_action = "ACTION-WEB-001"
    web_approval = ApprovalToken(
        approval_id="APP-PROBE-GATE-WEB",
        run_id=RUN_ID,
        target_id=TARGET_ID,
        action_id=web_action,
        not_before=now - 10,
        expires_at=now + 300,
    )
    gate = build_gate(recorder, {ACTION_ID, web_action})
    request = DiscoveryRequest(
        run_id=RUN_ID,
        target_id=TARGET_ID,
        action_id=web_action,
        url=f"{BASE_ORIGIN}/search",
        method="GET",
        approval=web_approval,
        payload="' OR 1=1--",
    )

    with patch("runtime.safety.discovery_gate.http.client.HTTPConnection") as connection:
        response = gate.dispatch(request)
        connection.assert_not_called()

    assert_denied_before_dispatch(
        gate, recorder, response, "PAYLOAD_NOT_ALLOWED_FOR_ACTION"
    )


def test_probe_post_without_form_is_denied(gate, approval, recorder) -> None:
    request = probe_request(approval, "x" * 30)
    request.method = "POST"

    response = gate.dispatch(request)

    assert_denied_before_dispatch(
        gate, recorder, response, "MUTATION_METHOD_FORBIDDEN_IN_DISCOVERY"
    )


def test_probe_post_with_observed_form_dispatches(gate, approval) -> None:
    payload = "' OR 1=1--"
    request = probe_request(approval, payload)
    request.method = "POST"
    request.form = {"q": payload}

    with patch("runtime.safety.discovery_gate.http.client.HTTPConnection") as connection:
        raw_response = connection.return_value.getresponse.return_value
        raw_response.status = 200
        raw_response.getheaders.return_value = [("Content-Type", "text/plain")]
        raw_response.read.return_value = b"ok"
        response = gate.dispatch(request)

    assert response.refusal_reason is None
    assert response.outcome == "SUCCESS"
    assert response.durable_confirmed is True
    assert gate.network_dispatch_count == 1
    _, call_kwargs = connection.return_value.request.call_args
    assert call_kwargs["body"] == urllib.parse.urlencode({"q": payload}).encode("utf-8")


def test_valid_payload_dispatches_through_existing_checks(gate, approval) -> None:
    payload = "x" * 30
    assert len(payload.encode("utf-8")) == 30

    with patch("runtime.safety.discovery_gate.http.client.HTTPConnection") as connection:
        raw_response = connection.return_value.getresponse.return_value
        raw_response.status = 200
        raw_response.getheaders.return_value = [("Content-Type", "text/plain")]
        raw_response.read.return_value = b"ok"
        response = gate.dispatch(probe_request(approval, payload))

    assert response.refusal_reason is None
    assert response.outcome == "SUCCESS"
    assert response.durable_confirmed is True
    assert gate.network_dispatch_count == 1
