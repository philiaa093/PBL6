"""Deterministic scheduling: cost, exploration and pruning decide the order.

The live planner used to show the model a flat unordered menu, so the action with the
freest arguments won every cycle. These tests pin the three signals that order it now.
"""
from __future__ import annotations

import unittest

from actions.catalog.action_registry import get_action_registry
from agent.memory.state.belief_state import BeliefState
from runtime.planners.action_scheduler import rank_actions

TARGET = "lab-juice-shop"


def _belief(with_service: bool = True) -> BeliefState:
    facts = [{"fact_id": "FACT-TGT-1", "fact_type": "TARGET", "subject": TARGET,
              "value": TARGET, "confidence": 1.0}]
    if with_service:
        facts.append({"fact_id": f"FACT-SVC-{TARGET}", "fact_type": "SERVICE",
                      "subject": TARGET, "value": "HTTP", "confidence": 1.0})
    return BeliefState.from_facts(facts)


def _actions(*ids: str):
    registry = get_action_registry()
    return [registry.get_action(action_id) for action_id in ids]


def _rank(*ids, state=None, facts=None, with_service=True):
    return rank_actions(
        actions=_actions(*ids),
        state=state or {"phase": "RECON", "remaining_budget": {"actions": 10},
                        "previous_actions": []},
        belief=_belief(with_service),
        target_id=TARGET,
        visible_target_ids={TARGET},
        facts=facts or [],
    )


class SchedulingTests(unittest.TestCase):
    def test_quiet_action_outranks_noisy_one(self) -> None:
        ranked = _rank("ACTION-PROBE-001", "ACTION-SCAN-001")
        self.assertEqual(ranked[0].action_id, "ACTION-SCAN-001")
        self.assertGreater(ranked[0].score, ranked[1].score)

    def test_repeated_action_loses_to_an_untried_peer(self) -> None:
        fresh = _rank("ACTION-RECON-001", "ACTION-SCAN-001")
        repeated = _rank(
            "ACTION-RECON-001", "ACTION-SCAN-001",
            state={"phase": "RECON", "remaining_budget": {"actions": 10},
                   "previous_actions": ["ACTION-RECON-001"] * 3},
        )
        self.assertEqual(fresh[0].action_id, "ACTION-RECON-001")
        self.assertEqual(repeated[0].action_id, "ACTION-SCAN-001")

    def test_repeated_failures_prune_the_action(self) -> None:
        failures = [{"fact_id": f"F{i}", "fact_type": "ACTION_OUTCOME",
                     "subject": "ACTION-PROBE-001", "value": "REFUSED", "confidence": 1.0}
                    for i in range(3)]
        ranked = _rank("ACTION-PROBE-001", "ACTION-SCAN-001", facts=failures)
        probe = next(item for item in ranked if item.action_id == "ACTION-PROBE-001")
        self.assertTrue(probe.pruned)
        self.assertEqual(probe.reason, "pruned_after_repeated_failure")
        self.assertEqual(ranked[-1].action_id, "ACTION-PROBE-001")

    def test_success_prevents_pruning(self) -> None:
        mixed = [{"fact_id": "F1", "fact_type": "ACTION_OUTCOME",
                  "subject": "ACTION-PROBE-001", "value": "REFUSED", "confidence": 1.0},
                 {"fact_id": "F2", "fact_type": "ACTION_OUTCOME",
                  "subject": "ACTION-PROBE-001", "value": "REFUSED", "confidence": 1.0},
                 {"fact_id": "F3", "fact_type": "ACTION_OUTCOME",
                  "subject": "ACTION-PROBE-001", "value": "NEGATIVE", "confidence": 1.0}]
        ranked = _rank("ACTION-PROBE-001", "ACTION-SCAN-001", facts=mixed)
        probe = next(item for item in ranked if item.action_id == "ACTION-PROBE-001")
        self.assertFalse(probe.pruned)

    def test_exploration_term_shrinks_with_attempts(self) -> None:
        once = _rank("ACTION-SCAN-001",
                     state={"phase": "RECON", "remaining_budget": {"actions": 10},
                            "previous_actions": ["ACTION-SCAN-001"]})
        never = _rank("ACTION-SCAN-001")
        self.assertGreater(never[0].ucb, once[0].ucb)

    def test_ordering_is_deterministic(self) -> None:
        ids = ("ACTION-RECON-001", "ACTION-SCAN-001", "ACTION-WEB-001",
               "ACTION-WEB-002", "ACTION-PROBE-001")
        first = [item.action_id for item in _rank(*ids)]
        second = [item.action_id for item in _rank(*ids)]
        self.assertEqual(first, second)

    def test_without_observed_service_only_recon_scores(self) -> None:
        ranked = _rank("ACTION-RECON-001", "ACTION-PROBE-001", with_service=False)
        self.assertEqual([item.action_id for item in ranked], ["ACTION-RECON-001", "ACTION-PROBE-001"])
        # The caller filters by preconditions; ranking must not invent eligibility.
        self.assertIn("action_id", ranked[0].to_dict())


if __name__ == "__main__":
    unittest.main()
