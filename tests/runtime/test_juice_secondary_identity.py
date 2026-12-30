"""Secondary-identity seed tests for the live Juice Shop scope (no network)."""
from __future__ import annotations

import json
import os
import unittest
from unittest.mock import patch

from runtime.discovery.discovery_engine import InventoryStore
from runtime.lab.juice_seed import seed_juice_surface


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
    def __init__(self, *, status=200, body="", headers=None):
        self.status_code = status
        self.body = body
        self.truncated = False
        self.headers = dict(headers or {})
        self.refusal_reason = None
        self.outcome = "SUCCESS"
        self.durable_confirmed = True


class IdentityGate:
    """Routes login/register and the read-only seed GETs by URL."""

    base_origin = "http://26.96.48.95:18189"

    def __init__(self, *, register_status=201, admin_email="admin@juice-sh.op"):
        self.requests = []
        self.session_context = None
        self.register_status = register_status
        self.admin_email = admin_email
        self.secondary_email = None

    def dispatch(self, request):
        self.requests.append(request)
        path = request.url.split("18189", 1)[-1]
        if request.method == "POST" and path == "/api/Users":
            self.secondary_email = request.form.get("email")
            return FakeResponse(status=self.register_status, body=json.dumps({
                "status": "success" if self.register_status in (200, 201) else "error",
                "data": {"id": 26, "email": self.secondary_email},
            }))
        if request.method == "POST" and path == "/rest/user/login":
            if request.form.get("email") == self.admin_email:
                return FakeResponse(body=json.dumps({
                    "authentication": {"token": "jwt-admin-token-123456", "bid": 1}}))
            return FakeResponse(body=json.dumps({
                "authentication": {"token": "jwt-secondary-token-123456", "bid": 5}}))
        if path.startswith("/rest/user/whoami"):
            return FakeResponse(body=json.dumps({"user": {"id": 1, "email": "admin@juice-sh.op"}}))
        if path.startswith("/rest/basket/1"):
            return FakeResponse(body=json.dumps({"status": "success", "data": {"id": 1, "UserId": 1}}))
        return FakeResponse(body="{}")


class JuiceSecondarySeedTests(unittest.TestCase):
    def setUp(self):
        self.env = patch.dict(os.environ, {
            "JUICE_SEED_EMAIL": "admin@juice-sh.op",
            "JUICE_SEED_PASSWORD": "admin-secret-value",
        })
        self.env.start()

    def tearDown(self):
        self.env.stop()

    def _seed(self, gate, **kwargs):
        runner, recorder = FakeRunner(), FakeRecorder()
        result = seed_juice_surface(
            runner, gate, object(), gate.base_origin, recorder,
            "RUN-LIVE-TEST", "lab-live-test", **kwargs)
        return result, runner, recorder

    def test_secondary_identity_registered_and_logged_in_without_secret_evidence(self):
        gate = IdentityGate()
        result, runner, recorder = self._seed(
            gate, allow_login=True, allow_secondary_identity=True,
            auth_action_id="ACTION-AUTH-002")

        self.assertEqual(result["session"]["status"], "AUTHENTICATED")
        self.assertEqual(result["session"]["identity"], "seed:user")
        self.assertEqual(result["session"]["basket_id"], 1)
        self.assertEqual(result["secondary"]["status"], "AUTHENTICATED")
        self.assertEqual(result["secondary"]["identity"], "seed:secondary")
        self.assertEqual(result["secondary"]["basket_id"], 5)
        self.assertEqual(gate.session_context.identity, "seed:user")
        self.assertEqual(gate.secondary_session_context.identity, "seed:secondary")
        self.assertNotEqual(gate.session_context.session_id,
                            gate.secondary_session_context.session_id)
        self.assertTrue(gate.session_context.cookie.startswith("token=jwt-admin"))
        self.assertTrue(gate.secondary_session_context.cookie.startswith("token=jwt-secondary"))

        seed_requests = [r for r in gate.requests if r.method == "GET"]
        self.assertTrue(any(r.url.endswith("/redirect?to=profile") for r in seed_requests))

        auth_requests = [r for r in gate.requests
                         if r.method == "POST"
                         and (r.url.endswith("/api/Users") or r.url.endswith("/rest/user/login"))]
        self.assertEqual(len(auth_requests), 3)
        self.assertTrue(all(r.action_id == "ACTION-AUTH-002" for r in auth_requests))
        self.assertTrue(all(r.payload is None for r in auth_requests))
        register = next(r for r in auth_requests if r.url.endswith("/api/Users"))
        self.assertEqual(set(register.form), {"email", "password", "passwordRepeat"})

        facts = runner.observations[0]["new_facts"]
        endpoints = {f["value"] for f in facts if f["fact_type"] == "ENDPOINT"}
        params = {f["value"] for f in facts if f["fact_type"] == "PARAMETER"}
        self.assertIn("/redirect", endpoints)
        self.assertIn("to", params)

        surface_facts = runner.observations[1]["new_facts"]
        surface_params = [(f["subject"], f["value"]) for f in surface_facts
                          if f["fact_type"] == "PARAMETER"]
        self.assertIn(("/rest/basket/1", "bid"), surface_params)

        dumped = json.dumps(recorder.artifacts)
        self.assertNotIn("admin-secret-value", dumped)
        self.assertNotIn("jwt-admin-token-123456", dumped)
        self.assertNotIn("jwt-secondary-token-123456", dumped)
        self.assertNotIn(gate.secondary_email, dumped)
        registration = [a["payload"] for a in recorder.artifacts
                        if a["evidence_id"].startswith("EV-juice_secondary_registration")]
        self.assertEqual(registration[0]["identity"], "seed:secondary")
        self.assertNotIn("email", registration[0])
        secondary_session = [a["payload"] for a in recorder.artifacts
                             if a["evidence_id"].startswith("EV-juice_secondary_session")]
        self.assertEqual(secondary_session[0]["identity"], "seed:secondary")

    def test_secondary_disabled_keeps_old_seed_contract(self):
        gate = IdentityGate()
        result, runner, recorder = self._seed(gate, allow_login=True)
        self.assertEqual(result["session"]["status"], "AUTHENTICATED")
        self.assertIsNone(result["secondary"])
        self.assertIsNone(getattr(gate, "secondary_session_context", None))
        self.assertFalse(any(a["evidence_id"].startswith("EV-juice_secondary")
                             for a in recorder.artifacts))
        surface_facts = runner.observations[1]["new_facts"]
        surface_params = [(f["subject"], f["value"]) for f in surface_facts
                          if f["fact_type"] == "PARAMETER"]
        self.assertNotIn(("/rest/basket/1", "bid"), surface_params)
        login = next(r for r in gate.requests if r.url.endswith("/rest/user/login"))
        self.assertEqual(login.action_id, "ACTION-PROBE-001")
        self.assertEqual(login.payload, "login")

    def test_registration_failure_leaves_secondary_absent(self):
        gate = IdentityGate(register_status=400)
        result, runner, recorder = self._seed(
            gate, allow_login=True, allow_secondary_identity=True,
            auth_action_id="ACTION-AUTH-002")
        self.assertEqual(result["secondary"]["status"], "REGISTRATION_FAILED")
        self.assertEqual(result["secondary"]["http_status"], 400)
        self.assertIsNone(getattr(gate, "secondary_session_context", None))
        logins = [r for r in gate.requests if r.url.endswith("/rest/user/login")]
        self.assertEqual(len(logins), 1)
        surface_facts = runner.observations[1]["new_facts"]
        surface_params = [(f["subject"], f["value"]) for f in surface_facts
                          if f["fact_type"] == "PARAMETER"]
        self.assertNotIn(("/rest/basket/1", "bid"), surface_params)


if __name__ == "__main__":
    unittest.main()
