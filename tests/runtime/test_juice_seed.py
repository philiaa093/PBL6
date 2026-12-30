"""Juice Shop target seed tests (no network)."""
from __future__ import annotations

import json
import os
import unittest
from types import SimpleNamespace

from runtime.discovery.discovery_engine import InventoryStore
from runtime.lab.juice_seed import (
    harvest_bundle_routes,
    login_juice_session,
    seed_juice_surface,
)
from runtime.orchestration.autonomous_runner import AutonomousRunner


class FakeRecorder:
    def __init__(self):
        self.artifacts = []

    def persist_phase_artifact(self, phase, payload):
        evidence_id = f"EV-{phase}-{len(self.artifacts)}"
        self.artifacts.append({"evidence_id": evidence_id, "payload": payload})
        return {"evidence_id": evidence_id}


class FakeRunner:
    def __init__(self):
        self.inventory = InventoryStore()
        self.observations = []
        self.evidence_refs = []

    def _ingest_and_update_visibility(self, observation):
        self.observations.append(observation)
        return True


class FakeResponse:
    def __init__(self, *, status=200, body="", truncated=False, headers=None):
        self.status_code = status
        self.body = body
        self.truncated = truncated
        self.headers = dict(headers or {})
        self.refusal_reason = None
        self.outcome = "OK"
        self.durable_confirmed = True


class FakeGate:
    base_origin = "http://127.0.0.1:18089"

    def __init__(self, body: str, *, status: int = 200, truncated: bool = False,
                 headers: dict | None = None, bodies: dict | None = None):
        self.body = body
        self.status = status
        self.truncated = truncated
        self.headers = dict(headers or {})
        self.bodies = dict(bodies or {})
        self.requests = []
        self.session_context = None

    def dispatch(self, request):
        self.requests.append(request)
        body = self.body
        for suffix, value in self.bodies.items():
            if request.url.endswith(suffix):
                body = value
                break
        return FakeResponse(status=self.status, body=body,
                            truncated=self.truncated, headers=self.headers)


BUNDLE = """
class i{host=this.hostServer+`/rest/web3`;mint(){return this.http.post(`${this.host}/nftMint`,{})}
users(){return this.http.get(this.hostServer+`/api/Users`)}
login(){return this.http.post(this.hostServer+`/rest/user/login`,body)}
"""


class JuiceSeedTests(unittest.TestCase):
    def test_seed_registers_public_surface_and_login_contract(self):
        runner, recorder = FakeRunner(), FakeRecorder()
        result = seed_juice_surface(
            runner, object(), object(), "http://127.0.0.1:18089",
            recorder, "RUN-JUICE", "lab-juice-shop")

        self.assertEqual(result["status"], "SEEDED")
        facts = runner.observations[0]["new_facts"]
        endpoints = {fact["value"] for fact in facts if fact["fact_type"] == "ENDPOINT"}
        for path in ("/rest/products/search", "/rest/user/login", "/api/Products",
                     "/api/Challenges", "/api/Feedbacks", "/api/Users",
                     "/api/BasketItems", "/rest/products/1/reviews"):
            self.assertIn(path, endpoints)
        params = {fact["value"] for fact in facts if fact["fact_type"] == "PARAMETER"}
        self.assertTrue({"q", "email", "password", "comment", "rating"} <= params)
        self.assertNotIn("password", json.dumps(recorder.artifacts))

        login = runner.inventory.items["http://127.0.0.1:18089/rest/user/login"]
        self.assertEqual(login.forms[0]["enctype"], "application/json")
        self.assertEqual({i["name"] for i in login.forms[0]["inputs"]},
                         {"email", "password"})

    def test_seed_requires_origin(self):
        runner = FakeRunner()
        self.assertIsNone(seed_juice_surface(
            runner, object(), object(), "", FakeRecorder(),
            "RUN-JUICE", "lab-juice-shop"))

    def test_bundle_harvest_merges_literal_routes(self):
        runner, recorder = FakeRunner(), FakeRecorder()
        gate = FakeGate(BUNDLE, truncated=True)
        result = seed_juice_surface(
            runner, gate, object(), "http://127.0.0.1:18089",
            recorder, "RUN-JUICE", "lab-juice-shop")

        self.assertEqual(result["status"], "SEEDED")
        self.assertEqual(result["bundle_routes"], 3)
        artifact = recorder.artifacts[0]["payload"]
        self.assertTrue(artifact["bundle_read"]["truncated"])
        self.assertEqual(artifact["bundle_read"]["routes"], 3)
        endpoints = set(artifact["endpoints"])
        self.assertIn("/rest/web3", endpoints)
        self.assertIn("/api/Users", endpoints)
        observed = {row["path"]: row for row in artifact["observed"]}
        self.assertEqual(observed["/rest/web3"]["status"], 200)
        self.assertTrue(observed["/api/Users"]["contract_only"])
        # Bundle read first, then one read-only GET per documented GET surface;
        # POST contracts are never dispatched during an unauthenticated seed.
        self.assertEqual(gate.requests[0].method, "GET")
        self.assertEqual(gate.requests[0].action_id, "ACTION-RECON-002")
        self.assertEqual(len(gate.requests), 1 + sum(
            1 for row in artifact["observed"] if not row["contract_only"]))
        self.assertTrue(all(req.method == "GET" for req in gate.requests))

    def test_harvest_without_dispatchable_gate_is_none(self):
        self.assertIsNone(harvest_bundle_routes(object(), "http://x", None, "R", "T"))

    def test_answered_get_publishes_a_grounded_service_fact(self):
        runner, recorder = FakeRunner(), FakeRecorder()
        gate = FakeGate("{}")
        seed_juice_surface(
            runner, gate, object(), "http://127.0.0.1:18089",
            recorder, "RUN-JUICE", "lab-juice-shop")

        facts = runner.observations[0]["new_facts"]
        services = [fact for fact in facts if fact["fact_type"] == "SERVICE"]
        self.assertEqual(len(services), 1)
        self.assertEqual(services[0]["subject"], "lab-juice-shop")
        self.assertEqual(services[0]["value"], "HTTP")
        artifact = recorder.artifacts[0]["payload"]
        self.assertEqual(artifact["service_fact"]["http_status"], 200)
        self.assertTrue(artifact["service_fact"]["grounded_by"].startswith("/"))

    def test_seed_without_a_dispatchable_gate_does_not_assert_a_service(self):
        runner, recorder = FakeRunner(), FakeRecorder()
        seed_juice_surface(
            runner, object(), object(), "http://127.0.0.1:18089",
            recorder, "RUN-JUICE", "lab-juice-shop")

        facts = runner.observations[0]["new_facts"]
        self.assertEqual([f for f in facts if f["fact_type"] == "SERVICE"], [])
        self.assertIsNone(recorder.artifacts[0]["payload"]["service_fact"])

    def test_login_is_skipped_without_authenticated_approval(self):
        runner, recorder = FakeRunner(), FakeRecorder()
        gate = FakeGate("{}", headers={"Set-Cookie": "token=abc; Path=/"})
        outcome = login_juice_session(
            runner, gate, object(), "http://127.0.0.1:18089",
            recorder, "RUN-JUICE", "lab-juice-shop", allow_login=False)
        self.assertEqual(outcome["status"], "SKIPPED")
        self.assertEqual(outcome["reason"], "AUTHENTICATED_SCOPE_NOT_APPROVED")
        self.assertEqual(gate.requests, [])
        self.assertIsNone(gate.session_context)


class JuiceLoginIdentityTests(unittest.TestCase):
    """The identity dimension is real only when a login actually happens."""

    def setUp(self):
        self._env = {
            name: os.environ.pop(name, None)
            for name in ("JUICE_SEED_EMAIL", "JUICE_SEED_PASSWORD")
        }

    def tearDown(self):
        for name, value in self._env.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value

    def test_login_adopts_token_cookie_and_publishes_identity(self):
        os.environ["JUICE_SEED_EMAIL"] = "seed@example.invalid"
        os.environ["JUICE_SEED_PASSWORD"] = "lab-only-secret"
        runner, recorder = FakeRunner(), FakeRecorder()
        gate = FakeGate("{}", headers={
            "Set-Cookie": "token=eyJhbGciOi.seed; Path=/; HttpOnly"})

        outcome = login_juice_session(
            runner, gate, object(), "http://127.0.0.1:18089",
            recorder, "RUN-JUICE", "lab-juice-shop", allow_login=True)

        self.assertEqual(outcome["status"], "AUTHENTICATED")
        session = gate.session_context
        self.assertIsNotNone(session)
        self.assertEqual(session.identity, "seed:user")
        self.assertEqual(session.cookie, "token=eyJhbGciOi.seed")
        self.assertEqual(gate.requests[-1].method, "POST")
        self.assertEqual(gate.requests[-1].url,
                         "http://127.0.0.1:18089/rest/user/login")
        self.assertNotIn("lab-only-secret", json.dumps(recorder.artifacts))

        scope = AutonomousRunner._coverage_scope(
            SimpleNamespace(gate=gate),
            {"action_id": "ACTION-PROBE-001",
             "arguments": {"method": "POST", "intent_family": "SQLI",
                           "payload": "' OR 1=1--"}},
            "ACTION-PROBE-001", "/rest/user/login", "email")
        self.assertEqual(scope["identity"], "seed:user")

    def test_anonymous_run_still_uses_the_session_placeholder(self):
        scope = AutonomousRunner._coverage_scope(
            SimpleNamespace(gate=SimpleNamespace(session_context=None)),
            {"action_id": "ACTION-PROBE-001",
             "arguments": {"method": "GET", "intent_family": "SQLI",
                           "payload": "x"}},
            "ACTION-PROBE-001", "/rest/products/search", "q")
        self.assertEqual(scope["identity"], "anonymous")

    def test_login_adopts_the_body_token_when_headers_are_dropped(self):
        os.environ["JUICE_SEED_EMAIL"] = "seed@example.invalid"
        os.environ["JUICE_SEED_PASSWORD"] = "lab-only-secret"
        runner, recorder = FakeRunner(), FakeRecorder()
        gate = FakeGate(json.dumps({
            "authentication": {"token": "eyJ0eXAiOiJKV1Qi.body", "umail": "seed@example.invalid"}
        }))

        outcome = login_juice_session(
            runner, gate, object(), "http://127.0.0.1:18089",
            recorder, "RUN-JUICE", "lab-juice-shop", allow_login=True)

        self.assertEqual(outcome["status"], "AUTHENTICATED")
        self.assertEqual(gate.session_context.cookie, "token=eyJ0eXAiOiJKV1Qi.body")
        self.assertNotIn("eyJ0eXAiOiJKV1Qi.body", json.dumps(recorder.artifacts))

    def test_authenticated_surface_is_seeded_after_login(self):
        os.environ["JUICE_SEED_EMAIL"] = "seed@example.invalid"
        os.environ["JUICE_SEED_PASSWORD"] = "lab-only-secret"
        runner, recorder = FakeRunner(), FakeRecorder()
        gate = FakeGate(
            json.dumps({"authentication": {"token": "jwt-value", "bid": 1}}),
            bodies={
                "/rest/user/whoami": json.dumps({"user": {"id": 1, "email": "seed@example.invalid"}}),
                "/api/BasketItems?basketId=1": json.dumps({"status": "success", "data": []}),
            })

        result = seed_juice_surface(
            runner, gate, object(), "http://127.0.0.1:18089",
            recorder, "RUN-JUICE", "lab-juice-shop", allow_login=True)

        surface = result["authenticated_surface"]
        self.assertEqual(surface["status"], "SEEDED")
        self.assertEqual(surface["user_id"], 1)
        self.assertEqual(surface["observed_ok"], 6)

        facts = runner.observations[1]["new_facts"]
        endpoints = {fact["value"] for fact in facts if fact["fact_type"] == "ENDPOINT"}
        self.assertTrue({
            "/rest/user/whoami",
            "/rest/basket/1",
            "/api/BasketItems",
            "/api/Users",
            "/rest/order-history",
            "/rest/user/authentication-details/1",
        } <= endpoints)
        params = {fact["value"] for fact in facts if fact["fact_type"] == "PARAMETER"}
        self.assertIn("basketId", params)

        artifact = next(a["payload"] for a in recorder.artifacts
                        if "basket_id" in a["payload"])
        self.assertEqual(artifact["user_id"], 1)
        self.assertNotIn("jwt-value", json.dumps(recorder.artifacts))
        self.assertNotIn("lab-only-secret", json.dumps(recorder.artifacts))

    def test_session_headers_carry_both_cookie_and_bearer(self):
        from runtime.lab.session_context import SessionContext
        session = SessionContext(session_id="SES-A")
        session.set_cookie("token=abc")
        session.set_bearer("jwt-token")
        headers = session.headers()
        self.assertEqual(headers["Cookie"], "token=abc")
        self.assertEqual(headers["Authorization"], "Bearer jwt-token")


if __name__ == "__main__":
    unittest.main()
