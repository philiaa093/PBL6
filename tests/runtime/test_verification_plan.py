"""VERIFICATION_PLAN_V1 checks. Inert plan data only."""
import unittest

from runtime.verification.plan import PlanError, validate_plan

SESSION = "VERIFY-ABC123"
FINDING = "FIND-PROBE-4db45402"
EVIDENCE = "EV-ACTION_PROBE_001_VERIFICATION-13da04ac1803"


def plan(**overrides):
    value = {
        "schema_version": "VERIFICATION_PLAN_V1",
        "session_id": SESSION,
        "finding_id": FINDING,
        "command": "curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18089/rest/user/login",
        "why": "Re-test the recorded auth differential under the same session.",
        "expected_effect": "HTTP 200 with an issued token instead of HTTP 401.",
        "control": {"command": "curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18089/",
                    "expected": "HTTP 200 without authentication"},
        "evidence_refs": [EVIDENCE],
    }
    value.update(overrides)
    return value


class VerificationPlanTests(unittest.TestCase):
    def test_complete_plan_is_accepted(self):
        result = validate_plan(plan(), session_id=SESSION, finding_id=FINDING,
                               known_evidence={EVIDENCE})
        self.assertEqual(result["schema_version"], "VERIFICATION_PLAN_V1")
        self.assertEqual(result["control"]["expected"], "HTTP 200 without authentication")

    def test_missing_control_is_rejected(self):
        value = plan()
        del value["control"]
        with self.assertRaises(PlanError):
            validate_plan(value, session_id=SESSION, finding_id=FINDING)

    def test_empty_control_command_is_rejected(self):
        value = plan(control={"command": "  ", "expected": "baseline"})
        with self.assertRaises(PlanError):
            validate_plan(value, session_id=SESSION, finding_id=FINDING)

    def test_control_must_differ_from_action(self):
        value = plan()
        value["control"]["command"] = value["command"]
        with self.assertRaises(PlanError):
            validate_plan(value, session_id=SESSION, finding_id=FINDING)

    def test_multiline_command_is_rejected(self):
        with self.assertRaises(PlanError):
            validate_plan(plan(command="curl a\ncurl b"), session_id=SESSION, finding_id=FINDING)

    def test_missing_narrative_fields_are_rejected(self):
        for field in ("why", "expected_effect"):
            with self.subTest(field=field):
                with self.assertRaises(PlanError):
                    validate_plan(plan(**{field: ""}), session_id=SESSION, finding_id=FINDING)

    def test_unknown_schema_is_rejected(self):
        with self.assertRaises(PlanError):
            validate_plan(plan(schema_version="PLAN_V0"), session_id=SESSION, finding_id=FINDING)

    def test_identity_mismatch_is_rejected(self):
        with self.assertRaises(PlanError):
            validate_plan(plan(), session_id="VERIFY-OTHER", finding_id=FINDING)
        with self.assertRaises(PlanError):
            validate_plan(plan(), session_id=SESSION, finding_id="FIND-PROBE-00000000")

    def test_unknown_evidence_is_rejected(self):
        with self.assertRaises(PlanError):
            validate_plan(plan(), session_id=SESSION, finding_id=FINDING,
                          known_evidence={"EV-RESULT-6fe24090e7cc"})

    def test_extra_fields_are_rejected(self):
        with self.assertRaises(PlanError):
            validate_plan(plan(extra="x"), session_id=SESSION, finding_id=FINDING)


if __name__ == "__main__":
    unittest.main()
