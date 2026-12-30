"""Rule-planner and planning-context wiring for the live redirect/IDOR actions."""
from __future__ import annotations

import unittest

from runtime.planners.observed_planner import ObservedStatePlanner
from runtime.planners.web_planning_context import build_web_planning_context

TARGET = "lab-live-test"
EFFECTIVE = {
    "ACTION-RECON-001", "ACTION-SCAN-001",
    "ACTION-WEB-001", "ACTION-WEB-002", "ACTION-WEB-003",
    "ACTION-WEB-004", "ACTION-WEB-005", "ACTION-LOGIC-001",
    "ACTION-END-001", "ACTION-END-002", "ACTION-END-003",
}
FACTS = [
    {"fact_id": "F1", "fact_type": "TARGET", "subject": TARGET, "value": TARGET, "confidence": 1.0},
    {"fact_id": "F2", "fact_type": "ENDPOINT", "subject": TARGET, "value": "/redirect", "confidence": 0.9},
    {"fact_id": "F3", "fact_type": "PARAMETER", "subject": "/redirect", "value": "to", "confidence": 0.9},
    {"fact_id": "F4", "fact_type": "ENDPOINT", "subject": TARGET, "value": "/rest/basket/1", "confidence": 0.9},
    {"fact_id": "F5", "fact_type": "PARAMETER", "subject": "/rest/basket/1", "value": "bid", "confidence": 0.9},
]


class LivePlannerWiringTests(unittest.TestCase):
    def test_rule_planner_proposes_idor_then_redirect(self) -> None:
        planner = ObservedStatePlanner(TARGET, "OBJ-1", requested_mode="RULE",
                                       effective_actions=EFFECTIVE)
        state = {"objective_id": "OBJ-1", "candidate_attempts": [], "refused_actions": []}
        previous = ["ACTION-RECON-001", "ACTION-RECON-002", "ACTION-SCAN-001"]

        first = planner._derive_rule_proposal(state, previous, FACTS, ["/redirect", "/rest/basket/1"])
        self.assertEqual(first["action_id"], "ACTION-WEB-005")
        self.assertEqual(first["resource_ref"], "/rest/basket/1")
        self.assertEqual(first["parameter_name"], "bid")

        facts_after = FACTS + [{
            "fact_id": "F6", "fact_type": "ACTION_OUTCOME",
            "subject": "ACTION-WEB-005:/rest/basket/1:bid", "value": "IMPACT_PROVEN", "confidence": 0.95,
        }]
        second = planner._derive_rule_proposal(state, previous, facts_after, ["/redirect", "/rest/basket/1"])
        self.assertEqual(second["action_id"], "ACTION-WEB-004")
        self.assertEqual(second["resource_ref"], "/redirect")
        self.assertEqual(second["parameter_name"], "to")

    def test_rule_planner_without_live_actions_never_invents_them(self) -> None:
        effective = EFFECTIVE - {"ACTION-WEB-004", "ACTION-WEB-005"}
        planner = ObservedStatePlanner(TARGET, "OBJ-1", requested_mode="RULE",
                                       effective_actions=effective)
        state = {"objective_id": "OBJ-1", "candidate_attempts": [], "refused_actions": []}
        previous = ["ACTION-RECON-001", "ACTION-RECON-002", "ACTION-SCAN-001"]
        proposal = planner._derive_rule_proposal(state, previous, FACTS, ["/redirect", "/rest/basket/1"])
        self.assertIn(proposal["action_id"], effective)

    def test_planning_context_routes_inputs_only_to_their_bounded_action(self) -> None:
        context = build_web_planning_context({}, [], FACTS, [], EFFECTIVE)
        unresolved = {(row["resource_ref"], row["parameter_name"]): row
                      for row in context["unresolved_checks"]}
        self.assertIn(("/rest/basket/1", "bid"), unresolved)
        self.assertEqual([p["action"] for p in unresolved[("/rest/basket/1", "bid")]["pending_checks"]],
                         ["ACTION-WEB-005"])
        self.assertIn(("/redirect", "to"), unresolved)
        self.assertEqual([p["action"] for p in unresolved[("/redirect", "to")]["pending_checks"]],
                         ["ACTION-WEB-004"])
        approved = {row["action_id"]: row for row in context["approved_actions"]}
        self.assertEqual(approved["ACTION-WEB-004"]["accepted_methods"], ["GET"])
        self.assertEqual(approved["ACTION-WEB-005"]["accepted_methods"], ["GET"])
        self.assertIn("open-redirect", approved["ACTION-WEB-004"]["semantics"].lower())
        self.assertIn("cross-identity", approved["ACTION-WEB-005"]["semantics"].lower())

    def test_resolved_impact_is_not_reported_unresolved(self) -> None:
        facts = FACTS + [
            {"fact_id": "R1", "fact_type": "ACTION_OUTCOME",
             "subject": "ACTION-WEB-004:/redirect:to", "value": "IMPACT_PROVEN", "confidence": 0.95},
            {"fact_id": "R2", "fact_type": "ACTION_OUTCOME",
             "subject": "ACTION-WEB-005:/rest/basket/1:bid", "value": "IMPACT_PROVEN", "confidence": 0.95},
        ]
        context = build_web_planning_context({}, [], facts, [], EFFECTIVE)
        self.assertEqual(context["unresolved_checks"], [])

    def test_new_actions_are_planable_catalog_members(self) -> None:
        planner = ObservedStatePlanner(TARGET, "OBJ-1", requested_mode="RULE",
                                       effective_actions=EFFECTIVE)
        self.assertIn("ACTION-WEB-004", planner.effective_actions)
        self.assertIn("ACTION-WEB-005", planner.effective_actions)
        self.assertNotIn("ACTION-AUTH-002", planner.effective_actions)


if __name__ == "__main__":
    unittest.main()
