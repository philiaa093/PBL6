"""Bounded interaction seed tests."""
from __future__ import annotations

import unittest
from types import SimpleNamespace

import json

from runtime.lab.interaction_lab import seed_interaction


class FakeRecorder:
    def __init__(self) -> None:
        self.artifacts: list[dict] = []

    def persist_phase_artifact(self, phase, payload):
        evidence_id = f"EV-{phase}-{len(self.artifacts)}"
        self.artifacts.append({"phase": phase, "payload": payload, "evidence_id": evidence_id})
        return {"evidence_id": evidence_id}


class FakeRunner:
    def __init__(self) -> None:
        self.observations: list[dict] = []
        self.evidence_refs: list[str] = []

    def _ingest_and_update_visibility(self, observation):
        self.observations.append(observation)
        return True


class FakeGate:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls: list[tuple[str, str]] = []

    def dispatch(self, request):
        self.calls.append((request.action_id, request.url, dict(request.form)))
        return self.responses.pop(0)


def response(status, body="", headers=None):
    return SimpleNamespace(status_code=status, body=body, headers=headers or {})


class InteractionSeedTests(unittest.TestCase):
    def test_seed_ingests_cart_and_checkout_observations(self) -> None:
        gate = FakeGate([
            response(200, '<form method="POST" action="/cart/add">'
                          '<input name="product_id" value="7">'
                          '<input name="quantity" value="1">'
                          f'<input name="csrf_token" value="{"a" * 64}"></form>'),
            response(302, headers={"Set-Cookie": "session=abc; Path=/"}),
            response(200, "<h1>Cart</h1>"),
            response(200, "<h1>Checkout</h1>"),
        ])
        recorder, runner = FakeRecorder(), FakeRunner()
        result = seed_interaction(runner, gate, object(), "http://127.0.0.1:18088",
                                  recorder, "RUN-TEST", "lab-ecommerce")
        self.assertEqual(result["status"], "SEEDED")
        self.assertEqual([call[0] for call in gate.calls],
                         ["ACTION-RECON-002", "ACTION-WEB-001",
                          "ACTION-RECON-002", "ACTION-RECON-002"])
        self.assertEqual(gate.calls[1][2]["product_id"], "7")
        self.assertEqual(gate.calls[1][2]["quantity"], "1")
        self.assertEqual(len(gate.calls[1][2]["csrf_token"]), 64)
        context = getattr(gate, "session_context", None)
        self.assertIsNotNone(context)
        self.assertEqual(context.cookie, "session=abc")
        self.assertEqual(context.csrf_token, "a" * 64)
        self.assertTrue(getattr(gate, "state_oracle_enabled", False))
        facts = runner.observations[0]["new_facts"]
        values = {fact["value"] for fact in facts if fact["fact_type"] == "ENDPOINT"}
        self.assertEqual(values, {"/cart/add", "/cart", "/checkout"})
        params = {fact["value"] for fact in facts if fact["fact_type"] == "PARAMETER"}
        self.assertEqual(params, {"product_id", "quantity"})
        contracts = [fact for fact in facts if fact["fact_type"] == "CONTROL"
                     and fact["subject"].startswith("ENDPOINT_CONTRACT:")]
        self.assertEqual(len(contracts), 1)
        parsed = json.loads(contracts[0]["value"])
        quantity = next(field for field in parsed["fields"] if field["name"] == "quantity")
        self.assertEqual(quantity["type"], "number")
        self.assertNotIn("csrf_token", contracts[0]["value"])
        self.assertTrue(runner.evidence_refs)

    def test_missing_cart_form_is_reported_without_ingestion(self) -> None:
        gate = FakeGate([response(200, "<h1>No form</h1>")])
        recorder, runner = FakeRecorder(), FakeRunner()
        result = seed_interaction(runner, gate, object(), "http://127.0.0.1:18088",
                                  recorder, "RUN-TEST", "lab-ecommerce")
        self.assertEqual(result["status"], "NO_CART_FORM")
        self.assertEqual(runner.observations, [])

    def test_failed_cart_add_is_reported(self) -> None:
        gate = FakeGate([
            response(200, '<input name="product_id" value="1"><input name="quantity">'
                          f'<input name="csrf_token" value="{"a" * 64}">'),
            response(500),
        ])
        recorder, runner = FakeRecorder(), FakeRunner()
        result = seed_interaction(runner, gate, object(), "http://127.0.0.1:18088",
                                  recorder, "RUN-TEST", "lab-ecommerce")
        self.assertEqual(result["status"], "CART_ADD_FAILED")
        self.assertEqual(runner.observations, [])


if __name__ == "__main__":
    unittest.main()
