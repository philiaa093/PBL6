"""Deterministic app-model extraction tests (tranche APP-MODEL A1/A2)."""
from __future__ import annotations

import json
import unittest

from runtime.analysis.app_model import build_app_model, validate_app_model

FACTS = [
    {"fact_id": "F-EP-1", "fact_type": "ENDPOINT", "subject": "lab-ecommerce",
     "value": "/cart", "confidence": 1.0},
    {"fact_id": "F-EP-2", "fact_type": "ENDPOINT", "subject": "lab-ecommerce",
     "value": "/checkout", "confidence": 1.0},
    {"fact_id": "F-EP-3", "fact_type": "ENDPOINT", "subject": "lab-ecommerce",
     "value": "/coupon", "confidence": 1.0},
    {"fact_id": "F-EP-4", "fact_type": "ENDPOINT", "subject": "lab-ecommerce",
     "value": "/login", "confidence": 1.0},
    {"fact_id": "F-EP-5", "fact_type": "ENDPOINT", "subject": "lab-ecommerce",
     "value": "/ftp", "confidence": 1.0},
    {"fact_id": "F-PARAM-1", "fact_type": "PARAMETER", "subject": "/cart",
     "value": "coupon_code", "confidence": 0.9},
    {"fact_id": "F-CAND-1", "fact_type": "CANDIDATE_FINDING", "subject": "/cart",
     "value": "post_form_input_coupon", "confidence": 0.6},
]


class AppModelTests(unittest.TestCase):
    def test_model_is_schema_valid(self) -> None:
        model = build_app_model(FACTS)
        self.assertEqual(validate_app_model(model), [])

    def test_entities_are_derived_from_observed_endpoints(self) -> None:
        model = build_app_model(FACTS)
        kinds = {entity["kind"] for entity in model["entities"]}
        self.assertEqual(kinds, {"CART", "ORDER", "COUPON", "ACCOUNT"})
        for entity in model["entities"]:
            self.assertTrue(entity["evidence_refs"])

    def test_flows_follow_observed_surface(self) -> None:
        model = build_app_model(FACTS)
        flow_ids = {flow["flow_id"] for flow in model["flows"]}
        self.assertEqual(flow_ids, {"FLOW-PURCHASE", "FLOW-COUPON", "FLOW-AUTH"})
        for flow in model["flows"]:
            self.assertGreaterEqual(len(flow["steps"]), 1)
            self.assertTrue(flow["evidence_refs"])

    def test_coupon_parameter_creates_a_checkable_invariant(self) -> None:
        model = build_app_model(FACTS)
        invariant = next(
            item for item in model["invariants"]
            if item["invariant_id"] == "INV-COUPON-AFFECTS-TOTAL"
        )
        self.assertEqual(invariant["check"]["kind"], "CORRELATION")
        self.assertEqual(invariant["check"]["operator"], "AFFECTS")
        self.assertTrue(invariant["evidence_refs"])
        self.assertIn("discount rule", invariant["unknowns"])

    def test_unknown_surface_is_reported_not_invented(self) -> None:
        model = build_app_model(FACTS)
        self.assertFalse(any(entity["name"] == "/ftp" for entity in model["entities"]))
        self.assertTrue(any("unclassified surface" in item for item in model["unknowns"]))

    def test_empty_facts_produce_an_honest_empty_model(self) -> None:
        model = build_app_model([])
        self.assertEqual(model["entities"], [])
        self.assertEqual(model["flows"], [])
        self.assertEqual(model["invariants"], [])
        self.assertIn("insufficient observations", model["unknowns"])
        self.assertEqual(validate_app_model(model), [])

    def test_extraction_is_order_independent(self) -> None:
        first = json.dumps(build_app_model(FACTS), sort_keys=True)
        second = json.dumps(build_app_model(list(reversed(FACTS))), sort_keys=True)
        self.assertEqual(first, second)


if __name__ == "__main__":
    unittest.main()
