"""Hypothesis-driven tool selection tests (tranche APP-MODEL A4)."""
from __future__ import annotations

import unittest

from runtime.analysis.hypothesis_tools import select_tools

HYPOTHESES = [
    {
        "hypothesis_id": "HYP-COUPON-REUSE",
        "action": {"action_id": "ACTION-PROBE-001", "resource_ref": "/cart",
                   "parameter_name": "coupon_code", "method": "GET"},
        "expected_observation": {"fact_type": "ORDER_TOTAL", "operator": "CHANGES"},
        "falsifier": {"fact_type": "ORDER_TOTAL", "operator": "EQUALS"},
        "evidence_refs": ["F-PARAM-1"],
        "confidence": 0.35,
    },
    {
        "hypothesis_id": "HYP-CART-QUANTITY",
        "action": {"action_id": "ACTION-PROBE-001", "resource_ref": "/cart",
                   "parameter_name": "quantity", "method": "GET"},
        "expected_observation": {"fact_type": "ACTION_OUTCOME", "operator": "CHANGES"},
        "falsifier": {"fact_type": "ACTION_OUTCOME", "operator": "EQUALS"},
        "evidence_refs": ["F-PARAM-2"],
        "confidence": 0.3,
    },
]


class HypothesisToolsTests(unittest.TestCase):
    def test_recommendations_follow_hypothesis_confidence(self) -> None:
        recommendations = select_tools(HYPOTHESES, {"ACTION-PROBE-001"})
        self.assertEqual([item["hypothesis_id"] for item in recommendations],
                         ["HYP-COUPON-REUSE", "HYP-CART-QUANTITY"])
        self.assertEqual(recommendations[0]["parameter_name"], "coupon_code")
        self.assertTrue(recommendations[0]["evidence_refs"])

    def test_unavailable_action_is_not_recommended(self) -> None:
        recommendations = select_tools(HYPOTHESES, {"ACTION-END-001"})
        self.assertEqual(recommendations, [])

    def test_empty_inputs_are_safe(self) -> None:
        self.assertEqual(select_tools([], {"ACTION-PROBE-001"}), [])
        self.assertEqual(select_tools(None, None), [])


if __name__ == "__main__":
    unittest.main()
