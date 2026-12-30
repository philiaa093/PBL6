"""AC-02 traceability checks for planner-authored plans."""
from __future__ import annotations

import unittest

from runtime.analysis.plan_integrity import check_subgoal_traceability, classify_kept_plan


class PlanIntegrityTests(unittest.TestCase):
    def test_linked_subgoal_passes(self) -> None:
        result = check_subgoal_traceability(
            [{"subgoal_id": "SG-1", "statement": "map surface"}],
            [{"step": 1, "action_id": "ACTION-RECON-001", "linked_subgoal_id": "SG-1"}],
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["orphans"], [])
        self.assertEqual(result["linked"], {"SG-1": [1]})

    def test_orphan_subgoal_fails(self) -> None:
        result = check_subgoal_traceability(
            [{"subgoal_id": "SG-1", "statement": "map surface"},
             {"subgoal_id": "SG-2", "statement": "prove injection"}],
            [{"step": 1, "action_id": "ACTION-RECON-001", "linked_subgoal_id": "SG-1"}],
        )
        self.assertFalse(result["ok"])
        self.assertEqual(result["orphans"], ["SG-2"])

    def test_abandoned_subgoal_with_reason_passes(self) -> None:
        result = check_subgoal_traceability(
            [{"subgoal_id": "SG-2", "statement": "prove injection",
              "status": "ABANDONED", "abandon_reason": "NO_ELIGIBLE_CANDIDATE"}],
            [],
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["abandoned"], ["SG-2"])

    def test_abandoned_without_reason_is_orphan(self) -> None:
        result = check_subgoal_traceability(
            [{"subgoal_id": "SG-2", "statement": "prove injection", "status": "ABANDONED"}],
            [],
        )
        self.assertFalse(result["ok"])
        self.assertEqual(result["orphans"], ["SG-2"])

    def test_duplicate_and_malformed_entries_are_ignored(self) -> None:
        result = check_subgoal_traceability(
            [{"subgoal_id": "SG-1", "statement": "a"},
             {"subgoal_id": "SG-1", "statement": "duplicate"},
             {"statement": "missing id"},
             "not-a-dict"],
            [{"step": 1, "linked_subgoal_id": "SG-1"}, {"step": 2}, "bad"],
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["orphans"], [])


class KeptPlanTests(unittest.TestCase):
    def test_no_active_subgoal_is_unknown(self) -> None:
        result = classify_kept_plan([{"subgoal_id": "SG-1", "status": "SATISFIED"}], [])
        self.assertEqual(result["classification"], "KEPT_UNKNOWN")

    def test_predicate_without_fact_type_is_unknown(self) -> None:
        result = classify_kept_plan(
            [{"subgoal_id": "SG-1", "status": "ACTIVE",
              "success_predicate": "the page looks right"}], [])
        self.assertEqual(result["classification"], "KEPT_UNKNOWN")

    def test_contradicting_fact_makes_the_plan_stale(self) -> None:
        result = classify_kept_plan(
            [{"subgoal_id": "SG-1", "status": "ACTIVE",
              "success_predicate": "fact:PARAMETER observed"}],
            [{"fact_id": "F1", "fact_type": "PARAMETER", "value": "NEGATIVE"}],
        )
        self.assertEqual(result["classification"], "KEPT_STALE")
        self.assertEqual(result["contradicted_fact_ids"], ["F1"])

    def test_benign_fact_keeps_the_plan_valid(self) -> None:
        result = classify_kept_plan(
            [{"subgoal_id": "SG-1", "status": "ACTIVE",
              "success_predicate": "fact:PARAMETER observed"}],
            [{"fact_id": "F1", "fact_type": "PARAMETER", "value": "q"},
             {"fact_id": "F2", "fact_type": "ENDPOINT", "value": "/search"}],
        )
        self.assertEqual(result["classification"], "KEPT_VALID")


if __name__ == "__main__":
    unittest.main()
