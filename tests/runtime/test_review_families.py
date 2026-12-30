"""Invariant tests for the decision-layer review lattice (I1-I3, I10)."""
from __future__ import annotations

import unittest

from runtime.analysis.review_families import CLAIMS, RESOLVED, check_for, decide, derive, review


def _artifact(claimed, control, signal, probes=3, expected=3):
    return {
        "action_id": "ACTION-WEB-001",
        "resource": "/search",
        "parameter": "q",
        "classification": claimed,
        "guard_inputs": {
            "control_complete": control,
            "signal_observed": signal,
            "probe_count": probes,
            "expected_probe_count": expected,
        },
    }


class DecisionLatticeTests(unittest.TestCase):
    def test_supported_families_are_exactly_the_three_web_actions(self) -> None:
        self.assertEqual(check_for("ACTION-WEB-001"), "SQLI_DIFFERENTIAL")
        self.assertEqual(check_for("ACTION-WEB-002"), "REFLECTION_ENCODING")
        self.assertEqual(check_for("ACTION-WEB-003"), "PATH_FIXTURE")
        for action in ("ACTION-LOGIC-001", "ACTION-SCAN-003", "ACTION-RECON-001", ""):
            self.assertIsNone(check_for(action))

    def test_i1_review_never_upgrades_claim(self) -> None:
        """I1: VERIFIED_IN_LAB requires control and a signal, never a weak claim."""
        for claimed in CLAIMS:
            for control in (True, False):
                for signal in (True, False):
                    for impact in (True, False):
                        for sentinel in (True, False):
                            effective = decide(claimed, control, signal, impact, sentinel)
                            if effective == "VERIFIED_IN_LAB":
                                self.assertIn(claimed, {"VERIFIED_IN_LAB", "IMPACT_PROVEN"})
                                self.assertTrue(control)
                                self.assertTrue(signal)
                            if effective == "IMPACT_PROVEN":
                                self.assertEqual(claimed, "IMPACT_PROVEN")
                                self.assertTrue(control)
                                self.assertTrue(signal)
                                self.assertTrue(impact)

    def test_p5_impact_proven_only_from_the_matching_claim(self) -> None:
        """P5: no weaker claim and no extra boolean can promote to impact."""
        for claimed in CLAIMS - {"IMPACT_PROVEN"}:
            self.assertNotEqual(decide(claimed, True, True, True, True), "IMPACT_PROVEN")

    def test_i1_signal_without_matching_claim_is_not_promoted(self) -> None:
        """A signal cannot promote a weaker claim; contradiction fails closed."""
        self.assertEqual(decide("NEGATIVE", True, True), "INCONCLUSIVE")
        self.assertEqual(decide("SIGNAL", True, True), "SIGNAL")
        self.assertEqual(decide("INCONCLUSIVE", True, True), "INCONCLUSIVE")

    def test_p4_no_claim_is_ever_promoted(self) -> None:
        """P4: output strength never exceeds claim strength."""
        rank = {"REFUSED": 0, "INCONCLUSIVE": 0, "NEGATIVE": 1, "SIGNAL": 2,
                "VERIFIED_IN_LAB": 3, "IMPACT_PROVEN": 4}
        for claimed in CLAIMS:
            for control in (True, False):
                for signal in (True, False):
                    for impact in (True, False):
                        for sentinel in (True, False):
                            self.assertLessEqual(
                                rank[decide(claimed, control, signal, impact, sentinel)],
                                rank[claimed])

    def test_i2_review_never_resolves_unresolved_claim(self) -> None:
        """I2: an unresolved claim can never come out resolved."""
        for claimed in ("SIGNAL", "INCONCLUSIVE"):
            for control in (True, False):
                for signal in (True, False):
                    for impact in (True, False):
                        for sentinel in (True, False):
                            self.assertNotIn(decide(claimed, control, signal,
                                                    impact, sentinel), RESOLVED)

    def test_i3_incomplete_control_always_inconclusive(self) -> None:
        """I3: no usable control means no conclusion, whatever the claim."""
        for claimed in CLAIMS - {"REFUSED"}:
            for signal in (True, False):
                for impact in (True, False):
                    for sentinel in (True, False):
                        self.assertEqual(decide(claimed, False, signal,
                                                impact, sentinel), "INCONCLUSIVE")

    def test_refusal_is_preserved_but_never_strengthened(self) -> None:
        for control in (True, False):
            for signal in (True, False):
                self.assertEqual(decide("REFUSED", control, signal), "REFUSED")

    def test_unknown_claim_fails_closed(self) -> None:
        for claimed in ("", "KEEP", "OPEN", None):
            self.assertEqual(decide(claimed, True, True), "INCONCLUSIVE")

    def test_monotone_across_control(self) -> None:
        """A verdict without control is never stronger than the same verdict with it."""
        rank = {"INCONCLUSIVE": 0, "REFUSED": 0, "NEGATIVE": 1, "SIGNAL": 2,
                "VERIFIED_IN_LAB": 3, "IMPACT_PROVEN": 4}
        for claimed in CLAIMS:
            for signal in (True, False):
                for impact in (True, False):
                    for sentinel in (True, False):
                        weak = rank[decide(claimed, False, signal, impact, sentinel)]
                        strong = rank[decide(claimed, True, signal, impact, sentinel)]
                        self.assertLessEqual(weak, strong)

    def test_i10_derive_rejects_non_boolean_and_missing_inputs(self) -> None:
        """I10: absent or malformed structural evidence fails closed."""
        cases = (
            None,
            {},
            {"guard_inputs": None},
            {"guard_inputs": {"control_complete": 1, "signal_observed": True}},
            {"guard_inputs": {"control_complete": True, "signal_observed": "yes"}},
            {"guard_inputs": {"control_complete": True}},
        )
        for case in cases:
            self.assertEqual(derive(case)[:2], (False, False))

    def test_derive_reads_booleans_verbatim(self) -> None:
        self.assertEqual(derive(_artifact("NEGATIVE", True, False))[:2], (True, False))
        self.assertEqual(derive(_artifact("NEGATIVE", False, True))[:2], (False, True))

    def test_review_carries_only_structural_counts(self) -> None:
        """I10: no body, header, or parameter value is ever reported."""
        result = review("ACTION-WEB-001", "VERIFIED_IN_LAB", _artifact("VERIFIED_IN_LAB", True, True))
        self.assertIsNotNone(result)
        self.assertEqual(set(result), {
            "check_id", "check_family", "claimed", "effective", "control_complete",
            "signal_observed", "impact_observed", "sentinel_match", "payload_sha256",
            "probe_count", "expected_probe_count",
        })
        self.assertEqual(result["effective"], "VERIFIED_IN_LAB")
        self.assertIsNone(result["check_family"])
        self.assertIs(result["impact_observed"], False)
        self.assertIs(result["sentinel_match"], False)
        self.assertIsNone(result["payload_sha256"])

    def test_review_rejects_malformed_counts(self) -> None:
        artifact = _artifact("NEGATIVE", True, False, probes=-1, expected="3")
        result = review("ACTION-WEB-001", "NEGATIVE", artifact)
        self.assertIsNone(result["probe_count"])
        self.assertIsNone(result["expected_probe_count"])

    def test_review_returns_none_for_unsupported_action(self) -> None:
        self.assertIsNone(review("ACTION-LOGIC-001", "NEGATIVE", _artifact("NEGATIVE", True, False)))

    def test_strong_claim_without_signal_is_downgraded(self) -> None:
        """The whole point: a confident label the body does not support is weakened."""
        self.assertEqual(
            decide("VERIFIED_IN_LAB", True, False), "INCONCLUSIVE")
        self.assertEqual(
            review("ACTION-WEB-001", "VERIFIED_IN_LAB",
                   _artifact("VERIFIED_IN_LAB", True, False))["effective"],
            "INCONCLUSIVE")


if __name__ == "__main__":
    unittest.main()
