"""Deterministic hypothesis generation tests (tranche APP-MODEL A3)."""
from __future__ import annotations

import json
import unittest

from runtime.analysis.app_model import build_app_model
from runtime.analysis.hypotheses import build_hypotheses, validate_hypothesis

FACTS = [
    {"fact_id": "F-EP-1", "fact_type": "ENDPOINT", "subject": "lab-ecommerce",
     "value": "/cart", "confidence": 1.0},
    {"fact_id": "F-EP-2", "fact_type": "ENDPOINT", "subject": "lab-ecommerce",
     "value": "/checkout", "confidence": 1.0},
    {"fact_id": "F-EP-3", "fact_type": "ENDPOINT", "subject": "lab-ecommerce",
     "value": "/coupon", "confidence": 1.0},
    {"fact_id": "F-PARAM-1", "fact_type": "PARAMETER", "subject": "/cart",
     "value": "coupon_code", "confidence": 0.9},
    {"fact_id": "F-PARAM-2", "fact_type": "PARAMETER", "subject": "/cart",
     "value": "quantity", "confidence": 0.8},
]


class HypothesisTests(unittest.TestCase):
    def setUp(self) -> None:
        self.model = build_app_model(FACTS)

    def test_hypotheses_are_schema_valid(self) -> None:
        hypotheses = build_hypotheses(self.model, FACTS)
        self.assertGreaterEqual(len(hypotheses), 2)
        for hypothesis in hypotheses:
            self.assertEqual(validate_hypothesis(hypothesis), [])

    def test_coupon_hypothesis_is_falsifiable(self) -> None:
        hypothesis = next(
            item for item in build_hypotheses(self.model, FACTS)
            if item["hypothesis_id"] == "HYP-COUPON-REUSE"
        )
        self.assertEqual(hypothesis["expected_observation"]["operator"], "CHANGES")
        self.assertEqual(hypothesis["falsifier"]["operator"], "EQUALS")
        self.assertTrue(hypothesis["evidence_refs"])

    def test_quantity_hypothesis_uses_the_observed_parameter(self) -> None:
        hypothesis = next(
            item for item in build_hypotheses(self.model, FACTS)
            if item["hypothesis_id"] == "HYP-CART-QUANTITY"
        )
        self.assertEqual(hypothesis["action"]["parameter_name"], "quantity")
        self.assertEqual(hypothesis["action"]["resource_ref"], "/cart")
        self.assertEqual(hypothesis["falsifier"]["value"], "REJECTED")

    def test_empty_model_produces_no_hypotheses(self) -> None:
        self.assertEqual(build_hypotheses({}, []), [])

    def test_generation_is_order_independent(self) -> None:
        first = json.dumps(build_hypotheses(self.model, FACTS), sort_keys=True)
        second = json.dumps(build_hypotheses(self.model, list(reversed(FACTS))), sort_keys=True)
        self.assertEqual(first, second)


if __name__ == "__main__":
    unittest.main()
