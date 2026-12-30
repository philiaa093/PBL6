"""Seeded-identity scope: one bounded login, read-only, cold start only."""
from __future__ import annotations

import unittest

from pydantic import ValidationError

from dashboards.app.backend.models import StartRunRequest

JUICE = "lab-juice-shop"
ORIGIN = "http://127.0.0.1:18089"


def request(**overrides):
    values = {
        "mode": "autonomous",
        "planner": "llm",
        "target": JUICE,
        "target_origin": ORIGIN,
        "execution_scope": "cold_start",
        "approve_read_only": True,
        "approve_active_verification": True,
        "approve_seeded_identity": True,
    }
    values.update(overrides)
    return StartRunRequest(**values)


class SeededIdentityScopeTests(unittest.TestCase):
    def test_cold_start_juice_read_only_is_accepted(self):
        req = request()
        self.assertTrue(req.approve_seeded_identity)

    def test_other_scopes_are_rejected(self):
        for scope in ("combined", "scan", "posture_verify", "impact_probe"):
            with self.subTest(scope=scope):
                with self.assertRaises(ValidationError):
                    request(execution_scope=scope)

    def test_other_targets_are_rejected(self):
        with self.assertRaises(ValidationError):
            request(target="lab-ecommerce", target_origin="http://127.0.0.1:18088")

    def test_preview_and_scanners_are_rejected(self):
        with self.assertRaises(ValidationError):
            request(preview_one_page=True)
        with self.assertRaises(ValidationError):
            request(external_scanners=["nuclei"])

    def test_authenticated_workflow_approval_cannot_be_combined(self):
        with self.assertRaises(ValidationError):
            request(approve_authenticated_workflow=True, max_requests=240)

    def test_read_only_approval_is_required(self):
        with self.assertRaises(ValidationError):
            request(approve_read_only=False)


if __name__ == "__main__":
    unittest.main()
