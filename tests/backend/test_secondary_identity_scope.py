"""Secondary-identity live scope: explicit flag, live-only, bounded action set."""
from __future__ import annotations

import unittest

from pydantic import ValidationError

from dashboards.app.backend.models import StartRunRequest
from dashboards.app.backend.run_manager import _ReadOnlyScanGate, _run_gate
from runtime.safety.discovery_gate import CentralizedSafetyGate

ORIGIN = "http://26.96.48.95:18189"


def request(**overrides):
    values = {
        "mode": "autonomous",
        "planner": "rule",
        "target": "lab-ecommerce",
        "target_origin": ORIGIN,
        "execution_scope": "live",
        "approve_read_only": True,
        "approve_active_verification": True,
        "approve_live_target": True,
        "live_seed": "juice",
        "approve_secondary_identity": True,
    }
    values.update(overrides)
    return StartRunRequest(**values)


class SecondaryIdentityScopeTests(unittest.TestCase):
    def test_live_juice_with_explicit_flag_is_accepted(self):
        req = request()
        self.assertTrue(req.approve_secondary_identity)
        self.assertTrue(req.target.startswith("lab-live-"))

    def test_flag_defaults_false(self):
        req = request(approve_secondary_identity=False)
        self.assertFalse(req.approve_secondary_identity)

    def test_non_live_scopes_are_rejected(self):
        base = {
            "target": "lab-juice-shop", "target_origin": "http://127.0.0.1:18089",
            "approve_live_target": False,
        }
        for scope, extra in (
            ("cold_start", {"approve_read_only": True}),
            ("scan", {}),
            ("combined", {}),
            ("impact_probe", {"target": "lab-sqli-001", "target_origin": "http://127.0.0.1:18081"}),
            ("posture_verify", {}),
        ):
            with self.subTest(scope=scope):
                values = {**base, **extra}
                with self.assertRaises(ValidationError):
                    request(execution_scope=scope, **values)

    def test_live_requires_active_verification_and_juice_seed(self):
        for extra in (
            {"approve_active_verification": False},
            {"live_seed": "generic"},
            {"approve_read_only": False},
            {"approve_authenticated_workflow": True},
            {"external_scanners": ["nuclei"]},
            {"preview_one_page": True},
        ):
            with self.subTest(extra=extra):
                with self.assertRaises(ValidationError):
                    request(**extra)

    def test_live_flag_cannot_combine_with_other_identity_approvals(self):
        with self.assertRaises(ValidationError):
            request(approve_seeded_identity=True)

    def test_live_flag_on_adds_bounded_actions_and_centralized_gate(self):
        gate = _run_gate(request())
        self.assertIs(type(gate), CentralizedSafetyGate)
        for action in ("ACTION-WEB-004", "ACTION-WEB-005", "ACTION-AUTH-002"):
            self.assertIn(action, gate.effective_actions)
        self.assertNotIn("ACTION-PROBE-001", gate.effective_actions)

    def test_live_flag_off_keeps_read_only_gate_and_no_identity_actions(self):
        gate = _run_gate(request(approve_secondary_identity=False))
        self.assertIs(type(gate), _ReadOnlyScanGate)
        self.assertIn("ACTION-WEB-004", gate.effective_actions)
        for action in ("ACTION-WEB-005", "ACTION-AUTH-002"):
            self.assertNotIn(action, gate.effective_actions)

    def test_cold_start_gate_has_none_of_the_live_only_actions(self):
        gate = _run_gate(StartRunRequest(
            execution_scope="cold_start", target="lab-juice-shop",
            target_origin="http://127.0.0.1:18089",
            approve_read_only=True, approve_active_verification=True,
            approve_seeded_identity=True, planner="rule",
        ))
        for action in ("ACTION-WEB-004", "ACTION-WEB-005", "ACTION-AUTH-002"):
            self.assertNotIn(action, gate.effective_actions)


if __name__ == "__main__":
    unittest.main()
