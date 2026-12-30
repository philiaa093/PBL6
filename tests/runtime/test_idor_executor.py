"""Unit tests for SafeObjectAuthorizationExecutor (ACTION-WEB-005)."""
from __future__ import annotations

import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from runtime.analysis.review_families import review
from runtime.discovery.discovery_engine import InventoryStore
from runtime.evidence.discovery_recorder import DurableEvidenceRecorder
from runtime.lab.capability_registry import (
    ACTION_EXECUTION_DETAILS,
    CAPABILITY_SPECS,
    SafeObjectAuthorizationExecutor,
)
from runtime.lab.session_context import SessionContext
from runtime.safety.discovery_gate import (
    ApprovalToken,
    BudgetTracker,
    CentralizedSafetyGate,
    TokenBucketRateLimiter,
)

OWNER_BODY = json.dumps({"status": "success", "data": {"id": 1, "UserId": 1, "Products": []}})
OTHER_BODY = json.dumps({"status": "success", "data": {"id": 1, "UserId": 99, "Products": []}})
UNAUTHORIZED = "<html><title>UnauthorizedError: No Authorization header was found</title></html>"


class _BasketHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        mode = getattr(self.server, "mode", "proof")
        auth = self.headers.get("Authorization", "")
        if self.path != "/rest/basket/1":
            self.send_response(404)
            self.end_headers()
            return

        def reply(status: int, body: str) -> None:
            data = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        if mode == "proof":
            if auth in ("Bearer owner-token", "Bearer actor-token"):
                reply(200, OWNER_BODY)
            else:
                reply(401, UNAUTHORIZED)
            return
        if mode == "actor_denied":
            reply(200, OWNER_BODY) if auth == "Bearer owner-token" else reply(401, UNAUTHORIZED)
            return
        if mode == "different_body":
            if auth == "Bearer owner-token":
                reply(200, OWNER_BODY)
            elif auth == "Bearer actor-token":
                reply(200, OTHER_BODY)
            else:
                reply(401, UNAUTHORIZED)
            return
        if mode == "public":
            reply(200, OWNER_BODY)
            return
        if mode == "owner_denied":
            reply(401, UNAUTHORIZED)
            return

    def log_message(self, *args) -> None:
        return


class ObjectAuthorizationExecutorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.recorder = DurableEvidenceRecorder(run_id="RUN-TEST-IDOR", base_dir=Path(self.tmp_dir.name))
        self.approval = ApprovalToken(
            approval_id="APP-TEST-IDOR", run_id="RUN-TEST-IDOR",
            target_id="lab-juice-shop", action_id="*",
            not_before=0.0, expires_at=9999999999.0,
        )
        self.server = None
        self.gate = None
        self.executor = SafeObjectAuthorizationExecutor()

    def tearDown(self) -> None:
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
        self.tmp_dir.cleanup()

    def _serve(self, mode: str) -> None:
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _BasketHandler)
        self.server.mode = mode
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        port = self.server.server_address[1]
        actions = {"ACTION-WEB-005"}
        self.gate = CentralizedSafetyGate(
            base_origin=f"http://127.0.0.1:{port}",
            target_registry={"lab-juice-shop": {"target_id": "lab-juice-shop"}},
            target_allowlist={"lab-juice-shop"},
            action_allowlist=set(actions),
            canonical_target_allowlist={"lab-juice-shop"},
            canonical_action_allowlist=set(actions),
            recorder=self.recorder,
            rate_limiter=TokenBucketRateLimiter(requests_per_second=100.0, burst=20),
            budget_tracker=BudgetTracker(max_requests=20),
            lab_mode=True,
        )
        owner = SessionContext(session_id="SES-OWNER", identity="seed:user", cookie_names=("token", "session"))
        owner.set_bearer("owner-token")
        actor = SessionContext(session_id="SES-ACTOR", identity="seed:secondary", cookie_names=("token", "session"))
        actor.set_bearer("actor-token")
        self.gate.session_context = owner
        self.gate.secondary_session_context = actor

    def _proposal(self, resource: str = "/rest/basket/1", param: str = "bid") -> dict:
        return {
            "action_id": "ACTION-WEB-005", "target_id": "lab-juice-shop",
            "resource_ref": resource, "parameter_name": param,
        }

    def _artifact(self, evidence_id: str) -> dict:
        record = next(a for a in self.recorder.artifacts if a.get("evidence_id") == evidence_id)
        return json.loads(Path(record["payload_path"]).read_text(encoding="utf-8"))

    def _execute(self):
        return self.executor.execute(
            self._proposal(), self.gate, self.recorder, "RUN-TEST-IDOR", "lab-juice-shop",
            InventoryStore(), self.approval,
        )

    def test_registry_entries(self) -> None:
        self.assertIsInstance(CAPABILITY_SPECS["ACTION-WEB-005"].executor_class(), SafeObjectAuthorizationExecutor)
        self.assertEqual(ACTION_EXECUTION_DETAILS["ACTION-WEB-005"]["family"], "BROKEN_ACCESS_CONTROL")

    def test_cross_identity_read_is_impact_proven(self) -> None:
        self._serve("proof")
        result = self._execute()
        self.assertEqual(result.classification, "IMPACT_PROVEN")
        self.assertEqual(result.outcome, "SUCCESS")
        finding = result.findings[0]
        self.assertEqual(finding.family, "BROKEN_ACCESS_CONTROL")
        self.assertTrue(finding.finding_id.startswith("FIND-IDOR-"))
        self.assertEqual(len(finding.result_evidence_refs), 3)
        self.assertEqual(len(result.probes), 3)
        artifact = self._artifact(result.result_evidence_id)
        self.assertEqual(artifact["owner_status"], 200)
        self.assertEqual(artifact["actor_status"], 200)
        self.assertEqual(artifact["anonymous_status"], 401)
        self.assertEqual(artifact["owner_identity"], "seed:user")
        self.assertEqual(artifact["actor_identity"], "seed:secondary")
        self.assertEqual(len(artifact["owner_body_sha256"]), 64)
        self.assertEqual(artifact["owner_body_sha256"], artifact["actor_body_sha256"])
        self.assertNotIn("Products", json.dumps(artifact))
        gi = artifact["guard_inputs"]
        self.assertTrue(gi["control_complete"] and gi["signal_observed"]
                        and gi["impact_observed"] and gi["sentinel_match"])
        self.assertEqual(review("ACTION-WEB-005", "IMPACT_PROVEN", artifact)["effective"], "IMPACT_PROVEN")

    def test_missing_secondary_session_is_not_applicable(self) -> None:
        self._serve("proof")
        del self.gate.secondary_session_context
        result = self._execute()
        self.assertEqual(result.outcome, "NOT_APPLICABLE")
        self.assertEqual(result.network_dispatch_count, 0)
        self.assertEqual(result.probes, [])

    def test_actor_denied_is_negative(self) -> None:
        self._serve("actor_denied")
        result = self._execute()
        self.assertEqual(result.classification, "NEGATIVE")
        self.assertEqual(result.network_dispatch_count, 3)
        artifact = self._artifact(result.result_evidence_id)
        self.assertFalse(artifact["guard_inputs"]["impact_observed"])
        self.assertEqual(review("ACTION-WEB-005", "NEGATIVE", artifact)["effective"], "NEGATIVE")

    def test_different_body_is_negative(self) -> None:
        self._serve("different_body")
        result = self._execute()
        self.assertEqual(result.classification, "NEGATIVE")
        artifact = self._artifact(result.result_evidence_id)
        self.assertFalse(artifact["guard_inputs"]["impact_observed"])
        self.assertNotEqual(artifact["owner_body_sha256"], artifact["actor_body_sha256"])

    def test_public_resource_is_not_impact_proven(self) -> None:
        self._serve("public")
        result = self._execute()
        self.assertNotEqual(result.classification, "IMPACT_PROVEN")
        self.assertEqual(result.classification, "INCONCLUSIVE")
        artifact = self._artifact(result.result_evidence_id)
        self.assertFalse(artifact["guard_inputs"]["impact_observed"])
        self.assertEqual(review("ACTION-WEB-005", "INCONCLUSIVE", artifact)["effective"], "INCONCLUSIVE")

    def test_non_basket_path_is_not_dispatched(self) -> None:
        self._serve("proof")
        result = self.executor.execute(
            {**self._proposal(), "resource_ref": "/rest/products/search", "parameter_name": "q"},
            self.gate, self.recorder, "RUN-TEST-IDOR", "lab-juice-shop", InventoryStore(), self.approval,
        )
        self.assertEqual(result.outcome, "NOT_APPLICABLE")
        self.assertEqual(result.network_dispatch_count, 0)

    def test_owner_denied_is_inconclusive(self) -> None:
        self._serve("owner_denied")
        result = self._execute()
        self.assertEqual(result.classification, "INCONCLUSIVE")
        artifact = self._artifact(result.result_evidence_id)
        self.assertFalse(artifact["guard_inputs"]["control_complete"])


if __name__ == "__main__":
    unittest.main()
