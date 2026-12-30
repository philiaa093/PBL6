"""Offline posture capability checks: fake gate, recorder and Chromium process."""
import copy
import hashlib
import json
import subprocess
from dataclasses import replace
from types import SimpleNamespace

import pytest

from runtime.discovery.discovery_engine import InventoryItem, InventoryStore
from runtime.evidence.discovery_recorder import EvidenceFailure, redact_secrets
from runtime.lab.capability_registry import (
    CAPABILITY_SPECS, CapabilityRegistry, IsolatedBrowserPagePostureExecutor,
)
from runtime.safety.discovery_gate import ApprovalToken, DispatchResponse, URLCanonicalizer

URL = "http://127.0.0.1:18088/products"
BODY = b"<!doctype html><main>private-captured-body-marker</main>"
HEADERS = {"Content-Type": "text/html; charset=utf-8", "Content-Security-Policy": "frame-ancestors *",
           "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff", "Set-Cookie": "session=private-cookie"}
FACT_KEYS = {"pass_id", "status", "headers", "limitations", "capture_valid", "capture_source", "view", "direct_loaded"}


def response(**changes):
    values = dict(status_code=200, headers=dict(HEADERS), body="unused", raw_bytes_len=len(BODY),
                  truncated=False, outcome="SUCCESS", durable_confirmed=True, canonical_url=URL,
                  body_bytes=BODY, posture_header_counts={name.lower(): 1 for name in HEADERS if name != "Set-Cookie"})
    values.update(changes)
    return DispatchResponse(**values)


class FakeGate:
    base_origin = "http://127.0.0.1:18088"
    halted_due_to_evidence = False

    def __init__(self, responses):
        self.canonicalizer = URLCanonicalizer(self.base_origin)
        self.responses = responses
        self.requests = []
        self.network_dispatch_count = 0

    def dispatch(self, request):
        self.requests.append(request)
        result = self.responses[len(self.requests) - 1]
        if result.outcome != "DENIED":
            self.network_dispatch_count += 1
        return result


class FakeRecorder:
    def __init__(self):
        self.artifacts = []
        self.payload = None

    def persist_phase_artifact(self, name, payload, **metadata):
        assert name == "page_posture_result"
        self.payload = copy.deepcopy(redact_secrets(payload))
        artifact = {"evidence_id": "EV-PAGE-POSTURE", **metadata}
        self.artifacts.append(artifact)
        return artifact


@pytest.fixture
def setup(monkeypatch):
    inventory = InventoryStore()
    # Deliberately use the old positional signature, including optional fields.
    inventory.record_item(InventoryItem(URL, "/products", "GET", "OBS-PAGE", None, 0, 200,
                                        "text/html", len(BODY), False, [], [], None, "2026-12-04T00:00:00Z",
                                        True, None, "bounded"))
    approval = ApprovalToken("APP-POSTURE", "RUN-POSTURE", "lab-ecommerce", "ACTION-SCAN-003", 0, 9999999999)
    launches = []

    def run_driver(command, **kwargs):
        launches.append((command, kwargs))
        payload = json.loads(kwargs["input"])
        assert kwargs["input"] == json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
        assert command[0] == "node" and command[1].replace("\\", "/").endswith("scripts/demo/analyst_browser.mjs")
        assert kwargs["timeout"] == 60 and kwargs["capture_output"] is True
        output = {"browser_actual": True, "tool": "puppeteer/chromium", "version": "Chrome/fixture",
                  "passes": [{"pass_id": sample["pass_id"], "document_url": sample["document"]["url"],
                              "document_sha256": sample["document"]["sha256"], "direct_loaded": True,
                              "cross_origin_frame": "ALLOWED", "network_requests_blocked": 0}
                             for sample in payload["passes"]]}
        return SimpleNamespace(returncode=0, stdout=json.dumps(output).encode())

    monkeypatch.setattr("runtime.analysis.analyst_browser.subprocess.run", run_driver)
    capability_registry = CapabilityRegistry()

    def execute(responses=None, resource="/products", registry=None, run_id="RUN-POSTURE"):
        gate, recorder = FakeGate(responses or [response(), response()]), FakeRecorder()
        executor = (registry or capability_registry).get_executor("ACTION-SCAN-003")
        active_approval = approval if run_id == approval.run_id else replace(approval, run_id=run_id)
        result = executor.execute(
            {"resource_ref": resource}, gate, recorder, run_id, "lab-ecommerce", inventory, active_approval)
        return result, gate, recorder

    return execute, inventory, approval, launches


def values(result):
    return {fact["subject"]: fact["value"] for fact in result.new_facts}


@pytest.mark.parametrize("resource", ["/missing", None, [], "http://outside.invalid:18088/products",
                                       "http://127.0.0.1:bad/products", "/products?token=private-token"])
def test_missing_or_invalid_observed_resource_is_refused(setup, resource):
    execute, _, _, launches = setup
    result, gate, recorder = execute(resource=resource)
    assert result.outcome == "FAILURE" and result.classification == "REFUSED"
    assert not gate.requests and result.network_dispatch_count == 0 and not launches
    assert len(result.new_facts) == 1 and result.new_facts[0]["value"] == "REFUSED"
    assert recorder.payload["passes"] == []


@pytest.mark.parametrize("field,value", [("method", "POST"), ("status_code", 302),
                                         ("content_type", "application/json"), ("truncated", True)])
def test_inventory_provenance_requires_complete_get_html(setup, field, value):
    execute, inventory, _, launches = setup
    setattr(inventory.items[URL], field, value)
    result, gate, _ = execute()
    assert result.classification == "REFUSED" and not gate.requests and not launches


def test_two_valid_passes_emit_only_guarded_check_outcomes_and_minimal_evidence(setup):
    execute, _, approval, launches = setup
    result, gate, recorder = execute(resource=URL)
    assert result.outcome == "SUCCESS" and result.classification == "SIGNAL"
    assert values(result) == {"ACTION-SCAN-003:/products:FRAME_EMBEDDING": "KEEP",
                              "ACTION-SCAN-003:/products:MIME_SNIFFING": "INCONCLUSIVE"}
    assert len(gate.requests) == result.network_dispatch_count == 2 and len(launches) == 1
    for request in gate.requests:
        assert request.url == URL and request.method == "GET" and request.approval is approval
        assert request.capture_posture is True and request.action_id == "ACTION-SCAN-003"
        assert request.redirect_hops == request.depth == 0
    assert all(set(fact) == FACT_KEYS for fact in result.details["facts"])
    assert all(fact["confidence"] == 0.8 and fact["fact_type"] == "ACTION_OUTCOME" for fact in result.new_facts)
    payload = recorder.payload
    assert payload["passes"][0]["body_sha256"] == hashlib.sha256(BODY).hexdigest()
    assert payload["browser"]["version"] == "Chrome/fixture"
    assert recorder.artifacts[0]["expected_state"] == "OBSERVED"
    assert recorder.artifacts[0]["observed_state"] == "SUCCESS"
    for forbidden in ("private-captured-body-marker", "private-cookie", "body_base64", "<!doctype", "Set-Cookie"):
        assert forbidden not in json.dumps(payload)
    assert CAPABILITY_SPECS["ACTION-SCAN-003"].execution_kind == "dispatch"
    assert isinstance(CapabilityRegistry().get_executor("ACTION-SCAN-003"), IsolatedBrowserPagePostureExecutor)


def test_repeated_selected_header_is_unusable(setup):
    execute, _, _, launches = setup
    responses = [response(), response()]
    for item in responses:
        item.posture_header_counts["content-security-policy"] = 2
    result, _, recorder = execute(responses)
    assert result.classification == "INCONCLUSIVE" and result.outcome == "FAILURE" and not launches
    assert set(values(result).values()) == {"INCONCLUSIVE"}
    assert all(not fact["capture_valid"] and "content-security-policy" not in fact["headers"]
               for fact in recorder.payload["facts"])


@pytest.mark.parametrize("failure", ["exit", "timeout", "oversized", "shape", "identity", "duplicate", "actual", "tool"])
def test_browser_failure_or_unbound_output_stays_unobserved(setup, monkeypatch, failure):
    execute, _, _, launches = setup
    good_driver = subprocess.run

    def fail(command, **kwargs):
        if failure == "timeout":
            raise subprocess.TimeoutExpired(command, 60)
        result = good_driver(command, **kwargs)
        data = json.loads(result.stdout)
        if failure == "exit":
            result.returncode = 1
        elif failure == "oversized":
            result.stdout = b" " * 32769
        elif failure == "shape":
            result.stdout = b"[]"
        else:
            if failure == "identity":
                data["passes"][1]["document_sha256"] = "0" * 64
            elif failure == "duplicate":
                data["passes"][1]["pass_id"] = "P1"
            elif failure == "actual":
                data["browser_actual"] = False
            elif failure == "tool":
                data["tool"] = "fixture"
            result.stdout = json.dumps(data).encode()
        return result

    monkeypatch.setattr("runtime.analysis.analyst_browser.subprocess.run", fail)
    result, _, recorder = execute()
    assert result.outcome == "FAILURE" and result.classification == "INCONCLUSIVE"
    assert all(fact["view"] == "UNOBSERVED" and not fact["direct_loaded"] for fact in result.details["facts"])
    assert "DISMISS" not in values(result).values()
    assert recorder.payload["browser_error"] == "BROWSER_OBSERVATION_UNAVAILABLE_OR_INVALID"
    assert recorder.artifacts[0]["observed_state"] == "PARTIAL"

def test_browser_launches_are_capped_across_repeated_executor_calls(setup):
    execute, _, _, launches = setup
    for used in range(1, 4):
        result, _, _ = execute()
        assert result.outcome == "SUCCESS"
        assert result.details["browser_launches_used"] == used
        assert len(launches) == used
    for run_id in ("RUN-POSTURE", "RUN-POSTURE-RETRY"):
        result, _, recorder = execute(run_id=run_id)
        assert result.outcome == "FAILURE" and result.classification == "INCONCLUSIVE"
        assert result.details["browser_error"] == "BROWSER_LAUNCH_LIMIT_EXHAUSTED"
        assert result.details["browser_launches_used"] == result.details["browser_launch_limit"] == 3
        assert len(launches) == 3
        assert all(fact["view"] == "UNOBSERVED" and not fact["direct_loaded"]
                   for fact in recorder.payload["facts"])

def test_skipped_browser_calls_do_not_consume_or_replenish_launch_quota(setup):
    execute, _, _, launches = setup
    headers = {"Content-Type": "text/html", "X-Content-Type-Options": "nosniff"}
    for used in range(4):
        skipped, _, _ = execute([response(headers=headers), response(headers=headers)])
        assert not skipped.details["browser_plan"]["run"]
        assert skipped.details["browser_launches_used"] == used
        assert len(launches) == used
        if used < 3:
            result, _, _ = execute()
            assert result.outcome == "SUCCESS" and len(launches) == used + 1
    result, _, _ = execute()
    assert result.details["browser_error"] == "BROWSER_LAUNCH_LIMIT_EXHAUSTED" and len(launches) == 3

@pytest.mark.parametrize("failure", ["exit", "timeout"])
def test_failed_browser_calls_consume_quota_without_retry_bypass(setup, monkeypatch, failure):
    execute, _, _, launches = setup
    good_driver = subprocess.run
    driver_calls = []

    def fail(command, **kwargs):
        driver_calls.append(command)
        if failure == "timeout":
            raise subprocess.TimeoutExpired(command, 60)
        result = good_driver(command, **kwargs)
        result.returncode = 1
        return result

    monkeypatch.setattr("runtime.analysis.analyst_browser.subprocess.run", fail)
    for used in range(1, 4):
        result, _, _ = execute()
        assert result.outcome == "FAILURE" and result.classification == "INCONCLUSIVE"
        assert result.details["browser_error"] == "BROWSER_OBSERVATION_UNAVAILABLE_OR_INVALID"
        assert result.details["browser_launches_used"] == len(driver_calls) == used
        assert len(launches) == (0 if failure == "timeout" else used)
    result, _, _ = execute()
    assert result.details["browser_error"] == "BROWSER_LAUNCH_LIMIT_EXHAUSTED" and len(driver_calls) == 3

def test_new_run_registry_has_its_own_launch_quota(setup):
    execute, _, _, launches = setup
    for _ in range(4):
        exhausted, _, _ = execute()
    assert exhausted.details["browser_error"] == "BROWSER_LAUNCH_LIMIT_EXHAUSTED" and len(launches) == 3
    result, gate, _ = execute(registry=CapabilityRegistry(), run_id="RUN-POSTURE-NEXT")
    assert result.outcome == "SUCCESS" and len(launches) == 4
    assert result.details["browser_launches_used"] == 1 and result.details["run_id"] == "RUN-POSTURE-NEXT"
    assert all(request.approval.run_id == "RUN-POSTURE-NEXT" for request in gate.requests)


def test_second_gate_refusal_stops_without_a_browser_or_fabricated_pass(setup):
    execute, _, _, launches = setup
    denied = response(status_code=0, outcome="DENIED", durable_confirmed=False, body_bytes=None,
                      posture_header_counts=None, headers={}, refusal_reason="MISSING_APPROVAL")
    result, gate, recorder = execute([response(), denied])
    assert len(gate.requests) == 2 and gate.network_dispatch_count == 1 and not launches
    assert result.outcome == "FAILURE" and result.classification == "INCONCLUSIVE"
    assert [fact["capture_valid"] for fact in recorder.payload["facts"]] == [True, False]
    assert "DISMISS" not in values(result).values()
    assert values(result)["ACTION-SCAN-003:/products:MIME_SNIFFING"] == "INCONCLUSIVE"


@pytest.mark.parametrize("changes", [dict(body_bytes=b"x" * 65537), dict(body_bytes=b"\xff"),
    dict(body_bytes=None), dict(headers={**HEADERS, "Content-Type": "text/plain"}),
    dict(posture_header_counts=None), dict(truncated=True), dict(status_code=302),
    dict(status_code=500, outcome="FAILURE"), dict(durable_confirmed=False)])
def test_incomplete_or_non_html_capture_is_inconclusive(setup, changes):
    execute, _, _, launches = setup
    result, _, recorder = execute([response(**changes), response(**changes)])
    assert result.classification == "INCONCLUSIVE" and result.outcome == "FAILURE" and not launches
    assert set(values(result).values()) == {"INCONCLUSIVE"}
    assert not any(fact["capture_valid"] for fact in recorder.payload["facts"])


def test_missing_frame_policy_can_keep_risk_without_starting_chromium(setup):
    execute, _, _, launches = setup
    headers = {"Content-Type": "text/html", "X-Content-Type-Options": "nosniff"}
    result, _, _ = execute([response(headers=headers), response(headers=headers)])
    assert result.outcome == "PARTIAL" and result.classification == "SIGNAL" and not launches
    assert values(result)["ACTION-SCAN-003:/products:FRAME_EMBEDDING"] == "KEEP"


def test_first_truncated_pass_stops_and_does_not_invent_p2(setup):
    execute, _, _, launches = setup
    result, gate, recorder = execute([response(truncated=True)])
    assert len(gate.requests) == len(recorder.payload["passes"]) == 1 and not launches
    assert result.classification == "INCONCLUSIVE"


def test_phase_evidence_failure_propagates(setup, monkeypatch):
    execute, _, _, _ = setup

    def fail(*args, **kwargs):
        raise EvidenceFailure("fixture phase write failure")

    monkeypatch.setattr(FakeRecorder, "persist_phase_artifact", fail)
    with pytest.raises(EvidenceFailure, match="fixture phase write failure"):
        execute()
