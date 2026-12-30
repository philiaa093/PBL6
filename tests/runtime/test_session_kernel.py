"""Session kernel: session binding, outcome taxonomy, and transport retry."""
from __future__ import annotations

import copy
import json
import unittest
from typing import Any

from runtime.discovery.discovery_engine import HTMLMetadataParser, InventoryItem, InventoryStore
from runtime.lab.free_form_probe import FreeFormProbeExecutor
from runtime.lab.endpoint_contract import (
    JSON,
    MULTIPART,
    URLENCODED,
    ContractError,
    EndpointContract,
    EndpointRegistry,
    find_contract,
)
from runtime.lab.probe_outcome import ProbeOutcome, classify_precondition
from runtime.lab.state_oracle import CartState, parse_cart_state, state_diff
from runtime.lab.coverage_ledger import CoverageLedger, payload_fingerprint
from runtime.lab.session_context import SessionContext
from runtime.safety.discovery_gate import ApprovalToken, DispatchResponse

RUN_ID = "RUN-KERNEL"
TARGET_ID = "lab-ecommerce"
BASE_ORIGIN = "http://127.0.0.1:18088"
ACTION_ID = "ACTION-PROBE-001"
PAYLOAD = "' OR 1=1--"
SENTINEL = "PBL6_SQLI_OK"
CSRF_OLD = "a" * 64
CSRF_NEW = "b" * 64


def response(body: str = "", *, status: int = 200, headers: dict[str, str] | None = None):
    return DispatchResponse(
        status_code=status,
        headers=dict(headers or {}),
        body=body,
        raw_bytes_len=len(body.encode("utf-8")),
        truncated=False,
        outcome="SUCCESS",
        durable_confirmed=True,
        canonical_url=f"{BASE_ORIGIN}/cart/add",
    )


class Recorder:
    def __init__(self) -> None:
        self.artifacts: list[dict[str, Any]] = []
        self.last_payload: dict[str, Any] | None = None
        self._counter = 0

    def _next(self, prefix: str) -> str:
        self._counter += 1
        return f"EV-{prefix}-{self._counter:04d}"

    def persist_intent(self, payload, derived_from=None, *, source=None):
        artifact = {"evidence_id": self._next("INTENT"), "derived_from": list(derived_from or [])}
        self.artifacts.append(artifact)
        return artifact

    def persist_result(self, payload, derived_from=None, *, source=None):
        artifact = {"evidence_id": self._next("RESULT"), "derived_from": list(derived_from or [])}
        self.artifacts.append(artifact)
        return artifact

    def persist_phase_artifact(self, name, payload_data, expected_state=None,
                               observed_state=None, derived_from=None, *, source=None):
        artifact = {"evidence_id": self._next("PHASE"), "derived_from": list(derived_from or [])}
        self.artifacts.append(artifact)
        self.last_payload = copy.deepcopy(payload_data)
        return artifact


class Gate:
    base_origin = BASE_ORIGIN

    def __init__(self, responses: list[DispatchResponse], session: SessionContext | None = None):
        self.responses = list(responses)
        self.requests: list[Any] = []
        self.sent_forms: list[dict[str, str]] = []
        self.network_dispatch_count = 0
        self.halted_due_to_evidence = False
        self.session_context = session
        self._recorder: Recorder | None = None

    def dispatch(self, request):
        self.requests.append(request)
        self.network_dispatch_count += 1
        if getattr(request, "payload", None) is not None:
            self.sent_forms.append(dict(request.form))
        if self._recorder is not None:
            self._recorder.persist_intent({"action_id": request.action_id})
            self._recorder.persist_result({"status": 0})
        return self.responses[len(self.requests) - 1]


def approval() -> ApprovalToken:
    return ApprovalToken(
        approval_id="APP-KERNEL",
        run_id=RUN_ID,
        target_id=TARGET_ID,
        action_id=ACTION_ID,
        not_before=0,
        expires_at=9999999999,
    )


def inventory(*, session_id: str | None, csrf: str = CSRF_OLD,
              enctype: str = URLENCODED) -> InventoryStore:
    store = InventoryStore()
    form = {
        "action": "/cart/add",
        "method": "POST",
        "enctype": enctype,
        "source_url": f"{BASE_ORIGIN}/products/1",
        "inputs": [
            {"name": "product_id", "type": "hidden", "value": "1"},
            {"name": "quantity", "type": "number", "value": "1"},
            {"name": "csrf_token", "type": "hidden", "value": csrf},
        ],
    }
    if session_id is not None:
        form["session_id"] = session_id
    store.record_item(InventoryItem(
        canonical_url=f"{BASE_ORIGIN}/cart/add",
        path="/cart/add",
        method="POST",
        source_observation_id="OBS-KERNEL",
        parent_url=None,
        depth=0,
        status_code=200,
        content_type="text/html",
        body_bytes=0,
        truncated=False,
        forms=[form],
        links_found=[],
        redirect_to=None,
        discovered_at_utc="2026-12-14T00:00:00Z",
        redacted=True,
    ))
    return store


def execute(responses, *, session=None, session_id=None, csrf=CSRF_OLD,
            enctype: str = URLENCODED, payload: str = PAYLOAD):
    recorder = Recorder()
    gate = Gate(responses, session)
    gate._recorder = recorder
    store = inventory(session_id=session_id, csrf=csrf, enctype=enctype)
    result = FreeFormProbeExecutor().execute(
        proposal={
            "action_id": ACTION_ID,
            "resource_ref": "/cart/add",
            "parameter_name": "quantity",
            "arguments": {"payload": payload, "method": "POST", "intent_family": "SQLI"},
        },
        gate=gate,
        recorder=recorder,
        run_id=RUN_ID,
        target_id=TARGET_ID,
        inventory=store,
        approval=approval(),
    )
    return result, gate, recorder


class SessionContextTests(unittest.TestCase):
    def test_absorbs_only_session_cookie_and_binds_form(self) -> None:
        session = SessionContext(session_id="SES-A")
        self.assertTrue(session.absorb({"Set-Cookie": "session=abc; Path=/"}))
        self.assertFalse(session.absorb({"Set-Cookie": "tracker=xyz; Path=/"}))
        self.assertEqual(session.cookie, "session=abc")
        self.assertTrue(session.bind_form({"session_id": "SES-A"}))
        self.assertFalse(session.bind_form({"session_id": "SES-B"}))
        self.assertTrue(session.bind_form({}))

    def test_redacted_projection_hides_secrets(self) -> None:
        session = SessionContext(session_id="SES-A", csrf_url=f"{BASE_ORIGIN}/products/1")
        session.absorb({"Set-Cookie": "session=secret; Path=/"})
        session.set_csrf(CSRF_OLD)
        projection = session.redacted()
        self.assertNotIn("secret", str(projection))
        self.assertNotIn(CSRF_OLD, str(projection))
        self.assertTrue(projection["has_cookie"])
        self.assertTrue(projection["has_csrf_token"])


class OutcomeTaxonomyTests(unittest.TestCase):
    def test_precondition_matrix(self) -> None:
        cases = [
            (response('{"error":"Request is not authorized"}', status=401),
             ProbeOutcome.AUTH_REQUIRED),
            (response("Forbidden", status=403), ProbeOutcome.AUTH_REQUIRED),
            (response('{"error":"Invalid request"}', status=400), ProbeOutcome.INPUT_REJECTED),
            (response("validation error", status=200), ProbeOutcome.INPUT_REJECTED),
            (response("missing", status=404), ProbeOutcome.NOT_FOUND),
            (response("slow down", status=429), ProbeOutcome.RATE_LIMITED),
            (response("ok", status=200), None),
        ]
        for item, expected in cases:
            self.assertEqual(classify_precondition(item)[0], expected)


class ContractTests(unittest.TestCase):
    def form(self, **overrides):
        form = {
            "action": "/cart/add",
            "method": "POST",
            "enctype": URLENCODED,
            "session_id": "SES-A",
            "source_url": f"{BASE_ORIGIN}/products/1",
            "inputs": [
                {"name": "product_id", "type": "hidden", "value": "1"},
                {"name": "quantity", "type": "number", "value": "1"},
                {"name": "csrf_token", "type": "hidden", "value": CSRF_OLD},
            ],
        }
        form.update(overrides)
        return form

    def test_renders_each_supported_encoding(self):
        contract = EndpointContract.from_form(self.form(), path="/cart/add")
        content_type, body = contract.render(contract.defaults())
        self.assertEqual(content_type, URLENCODED)
        self.assertEqual(
            body, b"product_id=1&quantity=1&csrf_token=" + CSRF_OLD.encode())

        multipart = EndpointContract.from_form(
            self.form(enctype=MULTIPART), path="/cart/add")
        content_type, body = multipart.render(multipart.defaults())
        self.assertTrue(content_type.startswith(MULTIPART + "; boundary="))
        self.assertIn(b'name="quantity"', body)
        self.assertIn(b"PBL6BOUNDARY", body)

        json_contract = EndpointContract.from_form(
            self.form(enctype=JSON), path="/cart/add")
        content_type, body = json_contract.render(json_contract.defaults())
        self.assertEqual(content_type, JSON)
        self.assertIn(b'"quantity":"1"', body)

    def test_missing_required_field_is_a_contract_error(self):
        form = self.form(inputs=[
            {"name": "product_id", "type": "hidden", "value": "1"},
            {"name": "quantity", "type": "number", "value": None, "required": True},
        ])
        form["inputs"][1]["value"] = ""
        contract = EndpointContract.from_form(form, path="/cart/add")
        self.assertEqual(contract.validate({}), "MISSING_REQUIRED_FIELD:quantity")
        with self.assertRaises(ContractError):
            contract.render({})

    def test_html_constraints_reach_contract(self):
        html = (
            '<form action="/cart/add" method="post" enctype="multipart/form-data">'
            '<input name="quantity" type="number" min="1" max="5" step="1" value="1">'
            '<input name="csrf_token" type="hidden" value="secret">'
            '</form>')
        parser = HTMLMetadataParser(current_url=f"{BASE_ORIGIN}/products/1")
        parser.feed(html)
        form = parser.forms[0]
        contract = EndpointContract.from_form({
            "action": form.action, "method": form.method, "enctype": form.enctype,
            "source_url": form.source_url, "inputs": form.inputs,
        }, path="/cart/add")
        self.assertEqual(contract.content_type, MULTIPART)
        self.assertEqual(contract.validate_value("quantity", "0"), "BELOW_MIN:quantity=1")
        self.assertEqual(contract.validate_value("quantity", "6"), "ABOVE_MAX:quantity=5")
        self.assertEqual(contract.validate_value("quantity", "1 OR 1=1"),
                         "INVALID_TYPE:quantity=number")
        self.assertIsNone(contract.validate_value("quantity", "3"))
        self.assertIsNone(contract.validate_value("csrf_token", "secret"))
        self.assertNotIn("csrf_token", json.dumps(
            contract.summary(), separators=(",", ":")))

    def test_registry_selects_by_session_and_hides_secrets(self):
        store = inventory(session_id="SES-A")
        registry = EndpointRegistry.from_inventory(store)
        contract = registry.select(
            path="/cart/add", method="POST", parameter="quantity", session_id="SES-A")
        self.assertIsNotNone(contract)
        summary = contract.summary()
        self.assertNotIn("csrf_token", json.dumps(summary, separators=(",", ":")))
        example = next(f for f in summary["fields"] if f["name"] == "quantity")
        self.assertEqual(example["type"], "number")
        self.assertEqual(example["example"], "1")

    def test_cross_session_forms_are_not_selected(self):
        store = inventory(session_id="SES-A")
        anchor = next(iter(store.items.values()))
        anchor.forms.append({
            "action": "/cart/add",
            "method": "POST",
            "enctype": URLENCODED,
            "session_id": None,
            "inputs": [{"name": "product_id", "type": "hidden", "value": "9"},
                       {"name": "quantity", "type": "number", "value": "1"}],
        })
        form, saw_other = find_contract(
            store, resource="/cart/add", parameter="quantity",
            method="POST", session_id="SES-A")
        self.assertFalse(saw_other)
        self.assertEqual(form["session_id"], "SES-A")
        self.assertEqual(form["inputs"][0]["value"], "1")

        missing, saw_other = find_contract(
            store, resource="/cart/add", parameter="quantity",
            method="POST", session_id="SES-B")
        self.assertIsNone(missing)
        self.assertTrue(saw_other)


class StateOracleTests(unittest.TestCase):
    def test_snapshot_request_carries_bounded_payload(self):
        from runtime.lab.state_oracle import snapshot_cart
        from runtime.safety.discovery_gate import DispatchResponse
        seen = {}

        class Gate:
            base_origin = "http://lab"

            def dispatch(self, request):
                seen["payload"] = request.payload
                return DispatchResponse(
                    200, {}, "<p class='cart-total'>Total <span class='price'>$1.00</span></p>",
                    10, False, "SUCCESS", True, request.url)

        state = snapshot_cart(Gate(), None, run_id="R", target_id="T", approval=None)
        self.assertEqual(seen["payload"], "cart-state")
        self.assertEqual(state.total_cents, 100)

    def test_parses_empty_cart_as_zero_state(self):
        state = parse_cart_state("<h1>Your Cart</h1><p>Your cart is empty.</p>")
        self.assertEqual(state, CartState(total_cents=0, quantities=()))

    def test_parses_total_and_line_quantity(self):
        html = (
            "<input aria-label='Quantity for Laptop Pro 15' type='number' "
            "name='quantity' value='2' min='1' max='5'>"
            "<p class='cart-total'>Total <span class='price'>$2599.98</span></p>")
        state = parse_cart_state(html)
        self.assertEqual(state, CartState(total_cents=259998, quantities=(2,)))

    def test_state_diff_reports_real_change(self):
        before = CartState(total_cents=0, quantities=())
        after = CartState(total_cents=259998, quantities=(2,))
        diff = state_diff(before, after)
        self.assertTrue(diff["changed"])
        self.assertEqual(diff["total_delta_cents"], 259998)
        self.assertEqual(diff["quantity_delta"], 2)

    def test_empty_or_unparseable_page_is_none(self):
        self.assertIsNone(parse_cart_state("<html>login</html>"))
        self.assertIsNone(parse_cart_state(""))


class CoverageLedgerTests(unittest.TestCase):
    def test_records_attempts_and_detects_tested_key(self):
        ledger = CoverageLedger()
        key = dict(endpoint="/cart/add", parameter="quantity", method="post",
                   identity="SES-A", family="SQLI")
        self.assertTrue(ledger.record(**key, outcome="INPUT_REJECTED"))
        self.assertFalse(ledger.record(**key, outcome="TESTED_NEGATIVE"))
        self.assertTrue(ledger.has_tested(**key))
        self.assertEqual(ledger.summary()[0]["attempts"], 2)

    def test_untested_key_is_not_tested(self):
        ledger = CoverageLedger()
        key = dict(endpoint="/cart/add", parameter="quantity", method="POST",
                   identity="anonymous", family="SQLI")
        ledger.record(**key, outcome="CONTRACT_REJECTED")
        self.assertFalse(ledger.has_tested(**key))

    def test_payload_fingerprint_separates_shapes(self):
        self.assertEqual(
            payload_fingerprint("' OR 1=1--"), payload_fingerprint("' OR 1=1--"))
        self.assertNotEqual(
            payload_fingerprint("' OR 1=1--"), payload_fingerprint("' OR '1'='1"))
        self.assertEqual(payload_fingerprint("   "), "")
        self.assertEqual(payload_fingerprint(None), "")

    def test_same_payload_fingerprint_is_a_duplicate(self):
        ledger = CoverageLedger()
        surface = dict(endpoint="/rest/products/search", parameter="q",
                       method="GET", identity="anonymous", family="SQLI")
        ledger.record(**surface, payload_fp="fp-a", outcome="TESTED_NEGATIVE")
        self.assertTrue(ledger.has_tested(**surface, payload_fp="fp-a"))
        self.assertFalse(ledger.has_tested(**surface, payload_fp="fp-b"))

    def test_distinct_payloads_share_a_bounded_family_budget(self):
        ledger = CoverageLedger()
        surface = dict(endpoint="/rest/products/search", parameter="q",
                       method="GET", identity="anonymous", family="SQLI")
        for index in range(10):
            fingerprint = f"fp-{index}"
            self.assertFalse(ledger.has_tested(**surface, payload_fp=fingerprint))
            ledger.record(**surface, payload_fp=fingerprint, outcome="TESTED_NEGATIVE")
        self.assertTrue(ledger.has_tested(**surface, payload_fp="fp-11"))

    def test_refused_probe_does_not_consume_family_budget(self):
        ledger = CoverageLedger()
        surface = dict(endpoint="/rest/user/login", parameter="password",
                       method="POST", identity="anonymous", family="SQLI")
        for index in range(6):
            ledger.record(**surface, payload_fp=f"fp-{index}",
                          outcome="AUTH_REQUIRED", executed=False)
        self.assertFalse(ledger.has_tested(**surface, payload_fp="fp-new"))
        self.assertEqual(ledger._family_attempts(
            "/rest/user/login", "password", "POST", "anonymous", "SQLI"), 0)

    def test_block_reason_separates_replay_from_exhausted_family(self):
        ledger = CoverageLedger(max_attempts_per_family=2)
        surface = dict(endpoint="/rest/products/search", parameter="q",
                       method="GET", identity="anonymous", family="SQLI")
        self.assertIsNone(ledger.block_reason(**surface, payload_fp="a"))
        ledger.record(**surface, payload_fp="a", outcome="TESTED_NEGATIVE")
        self.assertEqual(
            ledger.block_reason(**surface, payload_fp="a"), "COVERAGE_DUPLICATE")
        ledger.record(**surface, payload_fp="b", outcome="TESTED_NEGATIVE")
        self.assertEqual(
            ledger.block_reason(**surface, payload_fp="c"),
            "COVERAGE_FAMILY_EXHAUSTED")


class ProbeKernelTests(unittest.TestCase):
    def test_contract_rejected_before_dispatch(self) -> None:
        result, gate, recorder = execute(
            [],
            session=SessionContext(session_id="SES-A"), session_id="SES-A",
            payload="1 OR 1=1",
        )
        self.assertEqual(gate.requests, [])
        self.assertEqual(result.outcome, "FAILURE")
        self.assertEqual(result.details["probe_outcome"], "CONTRACT_REJECTED")
        self.assertIn("INVALID_TYPE:quantity=number", result.details["reason"])
        self.assertEqual(result.findings, [])
        fact = [f for f in result.new_facts if f.get("fact_type") == "ACTION_OUTCOME"][0]
        self.assertEqual(fact["value"], "CONTRACT_REJECTED")

    def test_mismatched_session_is_refused_before_dispatch(self) -> None:
        session = SessionContext(session_id="SES-A")
        result, gate, _ = execute([], session=session, session_id="SES-B")
        self.assertEqual(gate.requests, [])
        self.assertEqual(result.outcome, "FAILURE")
        self.assertEqual(result.details["probe_outcome"], "AUTH_REQUIRED")
        self.assertIn("SESSION_MISMATCH", result.details["reason"])
        self.assertEqual(result.findings, [])

    def test_input_rejection_is_not_a_finding_and_skips_control(self) -> None:
        result, gate, recorder = execute(
            [response('{"error":"Invalid request"}', status=400)],
            session=SessionContext(session_id="SES-A"), session_id="SES-A",
            payload="1")
        self.assertEqual(len(gate.requests), 1)
        self.assertEqual(result.classification, "INCONCLUSIVE")
        self.assertEqual(result.details["probe_outcome"], "INPUT_REJECTED")
        self.assertEqual(result.findings, [])
        self.assertIsNone(recorder.last_payload["finding"])
        fact = [f for f in result.new_facts if f.get("fact_type") == "ACTION_OUTCOME"][0]
        self.assertEqual(fact["value"], "INPUT_REJECTED")

    def test_rate_limit_is_not_a_finding(self) -> None:
        result, gate, _ = execute([response("429", status=429)], payload="1")
        self.assertEqual(len(gate.requests), 1)
        self.assertEqual(result.details["probe_outcome"], "RATE_LIMITED")
        self.assertEqual(result.findings, [])

    def test_auth_required_refreshes_csrf_and_retries_once(self) -> None:
        session = SessionContext(
            session_id="SES-A", csrf_url=f"{BASE_ORIGIN}/products/1")
        session.absorb({"Set-Cookie": "session=old; Path=/"})
        session.set_csrf(CSRF_OLD)
        product = f'<input name=\'csrf_token\' value=\'{CSRF_NEW}\'>'
        result, gate, recorder = execute(
            [
                response('{"error":"Request is not authorized"}', status=401),
                response(product, headers={"Set-Cookie": "session=rotated; Path=/"}),
                response(f"<html>{SENTINEL}</html>"),
                response("<html>clean</html>"),
            ],
            session=session, session_id="SES-A",
            payload="1",
        )

        self.assertEqual([r.method for r in gate.requests], ["POST", "GET", "POST", "POST"])
        self.assertEqual(gate.requests[2].headers["Cookie"], "session=rotated")
        self.assertEqual(gate.requests[2].form["csrf_token"], CSRF_NEW)
        self.assertEqual(result.classification, "IMPACT_PROVEN")
        self.assertEqual(result.details["probe_outcome"], "SIGNAL")
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(recorder.last_payload["probe_outcome"], "SIGNAL")

    def test_completed_differential_is_tested_negative(self) -> None:
        result, _, _ = execute([response("clean-a"), response("clean-b")], payload="1")
        self.assertEqual(result.classification, "NEGATIVE")
        self.assertEqual(result.details["probe_outcome"], "TESTED_NEGATIVE")
        self.assertEqual(len(result.findings), 1)


if __name__ == "__main__":
    unittest.main()
