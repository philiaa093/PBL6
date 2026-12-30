"""Harness adapter tests using Pydantic AI's TestModel (no provider)."""
from __future__ import annotations

import json
import unittest

from pydantic_ai.models.test import TestModel

from runtime.planners.harness_adapter import (
    HarnessPlan,
    HarnessPlannerAdapter,
    build_harness_prompt,
)

FACTS = [
    {"fact_id": "F1", "fact_type": "ENDPOINT", "subject": "lab-ecommerce",
     "value": "/cart", "confidence": 1.0},
    {"fact_id": "F2", "fact_type": "ENDPOINT", "subject": "lab-ecommerce",
     "value": "/checkout", "confidence": 1.0},
    {"fact_id": "F3", "fact_type": "PARAMETER", "subject": "/cart/add",
     "value": "quantity", "confidence": 0.9},
]


class HarnessAdapterTests(unittest.TestCase):
    def test_prompt_is_compact_and_keeps_omitted_tools_visible(self) -> None:
        prompt = build_harness_prompt(
            facts=FACTS, effective_actions={"ACTION-PROBE-001"},
            objective_id="OBJ-TEST", target_id="lab-ecommerce")
        self.assertIn("tool_inventory total=", prompt)
        self.assertIn("omitted_tool_ids=", prompt)
        self.assertIn("hypotheses=", prompt)
        self.assertLess(len(prompt), 12000)

    def test_typed_plan_round_trips_through_the_agent(self) -> None:
        adapter = HarnessPlannerAdapter(TestModel())
        result = adapter.propose(
            facts=FACTS, effective_actions={"ACTION-PROBE-001"},
            objective_id="OBJ-TEST", target_id="lab-ecommerce")
        self.assertEqual(result["schema_version"], "1.0")
        self.assertIn("action_id", result)
        self.assertIn("tool_assessment", result)
        self.assertIsInstance(result["tool_assessment"], list)

    def test_prompt_reports_prior_attempts_and_feedback(self) -> None:
        facts = list(FACTS) + [
            {"fact_id": "F4", "fact_type": "PROBE_FEEDBACK", "subject": "ACTION-PROBE-001",
             "value": '{"error": "Request is not authorized"}', "confidence": 0.4},
            {"fact_id": "F5", "fact_type": "ACTION_OUTCOME",
             "subject": "ACTION-PROBE-001:/cart/add:quantity", "value": "INCONCLUSIVE",
             "confidence": 0.4},
        ]
        prompt = build_harness_prompt(
            facts=facts, effective_actions={"ACTION-PROBE-001"},
            objective_id="OBJ-TEST", target_id="lab-ecommerce")
        self.assertIn("previous_attempts=", prompt)
        self.assertIn("INCONCLUSIVE", prompt)
        self.assertIn("not authorized", prompt)

    def test_prompt_exposes_endpoint_contract_not_raw_http(self) -> None:
        contract = {
            "method": "POST", "path": "/cart/add",
            "content_type": "application/x-www-form-urlencoded",
            "fields": [{"name": "quantity", "type": "number", "required": False,
                        "example": "1", "min": 1, "max": 5, "step": 1}],
        }
        facts = list(FACTS) + [
            {"fact_id": "F6", "fact_type": "CONTROL",
             "subject": "ENDPOINT_CONTRACT:POST /cart/add", "value": json.dumps(contract),
             "confidence": 1.0},
        ]
        prompt = build_harness_prompt(
            facts=facts, effective_actions={"ACTION-PROBE-001"},
            objective_id="OBJ-TEST", target_id="lab-ecommerce")
        self.assertIn("endpoint_contracts=", prompt)
        self.assertIn('"type":"number"', prompt)
        self.assertIn('"example":"1"', prompt)
        self.assertNotIn("csrf", prompt.lower())

    def test_harness_plan_rejects_extra_fields(self) -> None:
        payload = {
            "plan_id": "PLAN-1", "objective_id": "OBJ-1", "action_id": "ACTION-PROBE-001",
            "target_id": "lab-ecommerce", "reason_code": "test", "confidence": 0.5,
            "tool_assessment": [], "unexpected": True,
        }
        with self.assertRaises(Exception):
            HarnessPlan.model_validate(payload)


if __name__ == "__main__":
    unittest.main()
