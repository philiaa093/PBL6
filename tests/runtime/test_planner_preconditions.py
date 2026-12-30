"""Catalog preconditions must be computed, not taken from the model's own assessment.

The live run path accepted ACTION-PROBE-001 fourteen times while the catalog declared
service_observed on every tool action. These tests pin the fix: the planner evaluates
the catalog against observed facts and offers only eligible actions.
"""
from __future__ import annotations

import json
import unittest

from runtime.planners.observed_planner import ObservedStatePlanner, PROBE_ACTION_ID

TARGET = "lab-ecommerce"
EFFECTIVE = {
    "ACTION-RECON-001", "ACTION-RECON-002", "ACTION-PROBE-001", "ACTION-WEB-001",
    "ACTION-END-001", "ACTION-END-002", "ACTION-END-003",
}


def _state(with_service: bool) -> dict:
    facts = [{"fact_id": "FACT-TGT-1", "fact_type": "TARGET", "subject": TARGET,
              "value": TARGET, "confidence": 1.0}]
    if with_service:
        facts.append({"fact_id": f"FACT-SVC-{TARGET}", "fact_type": "SERVICE",
                      "subject": TARGET, "value": "HTTP", "confidence": 1.0})
    return {
        "phase": "RECON",
        "remaining_budget": {"actions": 10},
        "previous_actions": [],
        "observed_facts": facts,
        "discovered_endpoints": ["/rest/products/search"],
    }


def _planner(captured: list[str] | None = None) -> ObservedStatePlanner:
    def provider(system_prompt: str, user_prompt: str):
        if captured is not None:
            captured.append(user_prompt)
        return json.dumps({
            "schema_version": "1.0",
            "plan_id": "PLAN-TEST",
            "objective_id": "OBJ-001",
            "action_id": "ACTION-RECON-001",
            "target_id": TARGET,
            "reason_code": "service_not_observed",
            "confidence": 0.8,
        })

    return ObservedStatePlanner(
        target_id=TARGET,
        requested_mode="LLM",
        fallback_allowed=True,
        effective_targets={TARGET},
        provider_callable=provider,
        effective_actions=EFFECTIVE,
    )


class PreconditionAssessmentTests(unittest.TestCase):
    def test_no_service_fact_blocks_every_tool_action(self) -> None:
        planner = _planner()
        assessment = planner._precondition_assessment(_state(with_service=False))

        self.assertTrue(assessment["ACTION-RECON-001"]["eligible"])
        for blocked in ("ACTION-RECON-002", "ACTION-PROBE-001", "ACTION-WEB-001"):
            self.assertFalse(assessment[blocked]["eligible"], blocked)
            self.assertIn("service_observed", assessment[blocked]["failed_conditions"], blocked)

    def test_observed_service_fact_unblocks_tool_actions(self) -> None:
        planner = _planner()
        assessment = planner._precondition_assessment(_state(with_service=True))

        for unlocked in ("ACTION-RECON-002", "ACTION-PROBE-001", "ACTION-WEB-001"):
            self.assertTrue(assessment[unlocked]["eligible"], unlocked)

    def test_plannable_actions_excludes_blocked_and_keeps_terminal(self) -> None:
        planner = _planner()
        planner._cycle_assessment = planner._precondition_assessment(_state(with_service=False))
        planner._cycle_eligible = {action_id for action_id, verdict in
                                   planner._cycle_assessment.items() if verdict["eligible"]}

        plannable = planner._plannable_actions()
        self.assertIn("ACTION-RECON-001", plannable)
        self.assertNotIn(PROBE_ACTION_ID, plannable)
        self.assertNotIn("ACTION-WEB-001", plannable)
        self.assertTrue({"ACTION-END-001", "ACTION-END-002", "ACTION-END-003"} <= plannable)

    def test_prompt_marks_blocked_actions_and_states_the_rule(self) -> None:
        captured: list[str] = []
        planner = _planner(captured)
        result = planner.propose(_state(with_service=False))
        self.assertTrue(result.is_valid, result.validation_errors)
        self.assertTrue(captured, "provider was never called")

        prompt = captured[-1]
        self.assertIn("ACTION-PROBE-001 (service_observed)", prompt)
        self.assertIn("ACTION-WEB-001 (service_observed)", prompt)
        self.assertIn("Only propose an action whose applicable field is true", prompt)

    def test_blocked_proposal_is_rejected_even_when_the_model_returns_it(self) -> None:
        def provider(system_prompt: str, user_prompt: str):
            return json.dumps({
                "schema_version": "1.0",
                "plan_id": "PLAN-PROBE",
                "objective_id": "OBJ-001",
                "action_id": PROBE_ACTION_ID,
                "target_id": TARGET,
                "reason_code": "probe_anyway",
                "confidence": 0.9,
                "arguments": {"method": "GET", "resource_ref": "/rest/products/search",
                              "parameter_name": "q", "payload": "q=test"},
            })

        planner = ObservedStatePlanner(
            target_id=TARGET, requested_mode="LLM", fallback_allowed=True,
            effective_targets={TARGET}, provider_callable=provider, effective_actions=EFFECTIVE,
        )
        result = planner.propose(_state(with_service=False))

        self.assertFalse(result.is_valid)
        self.assertTrue(any("PRECONDITION_UNMET" in error for error in result.validation_errors),
                        result.validation_errors)


    def test_hybrid_mode_reports_hybrid_and_uses_the_ranked_shortlist(self) -> None:
        captured: list[str] = []
        planner = _planner(captured)
        planner.requested_mode = "HYBRID"
        result = planner.propose(_state(with_service=True))
        self.assertTrue(result.is_valid, result.validation_errors)
        self.assertEqual(result.mode_provenance["actual_mode"], "HYBRID")
        prompt = captured[-1]
        self.assertIn("Rank score", prompt)
        self.assertIn("exploration", prompt)


    def test_harness_prompt_lists_only_allowed_tools(self) -> None:
        from runtime.planners.harness_adapter import build_harness_prompt

        prompt = build_harness_prompt(
            facts=[], effective_actions={"ACTION-SCAN-001", "ACTION-END-001"},
            objective_id="OBJ-001", target_id=TARGET)
        self.assertIn("ACTION-SCAN-001", prompt)
        self.assertNotIn("ACTION-PROBE-001", prompt)

    def test_action_outside_the_shortlist_is_rejected(self) -> None:
        captured: list[str] = []
        planner = _planner(captured)
        result = planner.propose(_state(with_service=True))
        self.assertTrue(result.is_valid, result.validation_errors)  # RECON-001 is shortlisted
        blocked = next(item for item in planner._cycle_ranking
                       if item.action_id == PROBE_ACTION_ID)
        self.assertNotIn(PROBE_ACTION_ID, planner._plannable_actions())
        self.assertGreater(blocked.score, float("-inf"))


    def test_llm_sees_every_eligible_action_while_hybrid_sees_the_shortlist(self) -> None:
        llm_planner = _planner([])
        llm_planner.propose(_state(with_service=True))
        self.assertIn(PROBE_ACTION_ID, llm_planner._menu_actions())
        self.assertNotIn(PROBE_ACTION_ID, llm_planner._plannable_actions())

        hybrid_planner = _planner([])
        hybrid_planner.requested_mode = "HYBRID"
        hybrid_planner.propose(_state(with_service=True))
        self.assertNotIn(PROBE_ACTION_ID, hybrid_planner._menu_actions())


if __name__ == "__main__":
    unittest.main()
