"""Unit tests for SafeRedirectVerificationExecutor (ACTION-WEB-004)."""
from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from runtime.analysis.review_families import review
from runtime.discovery.discovery_engine import InventoryStore
from runtime.evidence.discovery_recorder import DurableEvidenceRecorder
from runtime.lab.capability_registry import (
    ACTION_EXECUTION_DETAILS,
    CAPABILITY_SPECS,
    SafeRedirectVerificationExecutor,
)
from runtime.safety.discovery_gate import (
    ApprovalToken,
    BudgetTracker,
    CentralizedSafetyGate,
    TokenBucketRateLimiter,
)


class _RedirectHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        mode = getattr(self.server, "mode", "proof")
        if parsed.path != "/redirect":
            self.send_response(404)
            self.end_headers()
            return
        to = dict(urllib.parse.parse_qsl(parsed.query)).get("to", "")
        if mode == "proof":
            if to == SafeRedirectVerificationExecutor.PROBE_VALUE:
                self.send_response(302)
                self.send_header("Location", to)
                self.end_headers()
            else:
                self.send_response(406)
                self.end_headers()
            return
        if mode == "both_redirect":
            self.send_response(302)
            self.send_header("Location", "https://evil.example/landing")
            self.end_headers()
            return
        if mode == "same_origin":
            self.send_response(302)
            self.send_header("Location", "/redirect?to=home")
            self.end_headers()
            return

    def log_message(self, *args) -> None:
        return


class RedirectExecutorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.recorder = DurableEvidenceRecorder(run_id="RUN-TEST-REDIR", base_dir=Path(self.tmp_dir.name))
        self.approval = ApprovalToken(
            approval_id="APP-TEST-REDIR", run_id="RUN-TEST-REDIR",
            target_id="lab-juice-shop", action_id="*",
            not_before=0.0, expires_at=9999999999.0,
        )
        self.server = None
        self.gate = None
        self.executor = SafeRedirectVerificationExecutor()

    def tearDown(self) -> None:
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
        self.tmp_dir.cleanup()

    def _serve(self, mode: str) -> None:
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _RedirectHandler)
        self.server.mode = mode
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        port = self.server.server_address[1]
        self.base_origin = f"http://127.0.0.1:{port}"
        actions = {"ACTION-WEB-004"}
        self.gate = CentralizedSafetyGate(
            base_origin=self.base_origin,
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

    def _proposal(self, resource: str = "/redirect?to=profile", param: str = "to") -> dict:
        return {
            "action_id": "ACTION-WEB-004", "target_id": "lab-juice-shop",
            "resource_ref": resource, "parameter_name": param,
        }

    def _artifact(self, evidence_id: str) -> dict:
        record = next(a for a in self.recorder.artifacts if a.get("evidence_id") == evidence_id)
        return json.loads(Path(record["payload_path"]).read_text(encoding="utf-8"))

    def test_registry_entries(self) -> None:
        self.assertIsInstance(CAPABILITY_SPECS["ACTION-WEB-004"].executor_class(), SafeRedirectVerificationExecutor)
        self.assertEqual(ACTION_EXECUTION_DETAILS["ACTION-WEB-004"]["family"], "OPEN_REDIRECT")

    def test_off_origin_redirect_with_control_differential_is_impact_proven(self) -> None:
        self._serve("proof")
        result = self.executor.execute(
            self._proposal(), self.gate, self.recorder, "RUN-TEST-REDIR", "lab-juice-shop",
            InventoryStore(), self.approval,
        )
        self.assertEqual(result.classification, "IMPACT_PROVEN")
        self.assertEqual(result.outcome, "SUCCESS")
        finding = result.findings[0]
        self.assertEqual(finding.family, "OPEN_REDIRECT")
        self.assertTrue(finding.finding_id.startswith("FIND-REDIRECT-"))
        self.assertEqual(len(finding.result_evidence_refs), 2)
        self.assertEqual(len(result.probes), 2)
        artifact = self._artifact(result.result_evidence_id)
        self.assertEqual(artifact["payload_status"], 302)
        self.assertEqual(artifact["control_status"], 406)
        self.assertEqual(len(artifact["payload_location_sha256"]), 64)
        gi = artifact["guard_inputs"]
        self.assertTrue(gi["control_complete"] and gi["signal_observed"]
                        and gi["impact_observed"] and gi["sentinel_match"])
        self.assertEqual(gi["probe_count"], 2)
        self.assertEqual(review("ACTION-WEB-004", "IMPACT_PROVEN", artifact)["effective"], "IMPACT_PROVEN")

    def test_control_also_redirecting_is_not_proof(self) -> None:
        self._serve("both_redirect")
        result = self.executor.execute(
            self._proposal(), self.gate, self.recorder, "RUN-TEST-REDIR", "lab-juice-shop",
            InventoryStore(), self.approval,
        )
        self.assertEqual(result.classification, "NEGATIVE")
        artifact = self._artifact(result.result_evidence_id)
        self.assertFalse(artifact["guard_inputs"]["impact_observed"])
        self.assertEqual(review("ACTION-WEB-004", result.classification, artifact)["effective"], "NEGATIVE")

    def test_same_origin_location_is_negative(self) -> None:
        self._serve("same_origin")
        result = self.executor.execute(
            self._proposal(), self.gate, self.recorder, "RUN-TEST-REDIR", "lab-juice-shop",
            InventoryStore(), self.approval,
        )
        self.assertEqual(result.classification, "NEGATIVE")
        self.assertFalse(self._artifact(result.result_evidence_id)["guard_inputs"]["impact_observed"])

    def test_non_redirect_input_is_not_dispatched(self) -> None:
        self._serve("proof")
        result = self.executor.execute(
            self._proposal("/rest/products/search?q=test", "q"), self.gate, self.recorder,
            "RUN-TEST-REDIR", "lab-juice-shop", InventoryStore(), self.approval,
        )
        self.assertEqual(result.outcome, "NOT_APPLICABLE")
        self.assertEqual(result.classification, "INCONCLUSIVE")
        self.assertEqual(result.network_dispatch_count, 0)
        self.assertEqual(result.probes, [])

    def test_action_not_allowlisted_is_refused_with_zero_or_partial_dispatch(self) -> None:
        self._serve("proof")
        self.gate.canonical_action_allowlist = {"ACTION-RECON-002"}
        self.gate.action_allowlist = {"ACTION-RECON-002"}
        result = self.executor.execute(
            self._proposal(), self.gate, self.recorder, "RUN-TEST-REDIR", "lab-juice-shop",
            InventoryStore(), self.approval,
        )
        self.assertEqual(result.classification, "REFUSED")
        self.assertEqual(result.outcome, "DENIED")
        self.assertEqual(result.network_dispatch_count, 0)


if __name__ == "__main__":
    unittest.main()
