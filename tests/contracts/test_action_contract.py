"""Contract tests for RT-03A — Generic TTP Action Contract.

Validates:
  A. Generic Enterprise action fixtures validate schema.
  B. Legacy action fixtures continue to validate or are clearly classified for compatibility.
  D. Preconditions are structured data, not arbitrary code/eval.
  E. Costs are non-negative.
  F. Operational noise cost has bounded numeric semantics.
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from actions.catalog.action_registry import (
    ActionDefinition,
    get_action_registry,
)
from scripts.validation.validate_scaffold import ROOT, validate_shape

ACTION_SCHEMA_PATH = ROOT / "agent/planner/contracts/action.schema.json"
CATALOG_PATH = ROOT / "actions/catalog/action-catalog.json"


class ActionContractTests(unittest.TestCase):
    def setUp(self):
        self.schema = json.loads(ACTION_SCHEMA_PATH.read_text(encoding="utf-8"))
        self.registry = get_action_registry(CATALOG_PATH)

    def test_action_schema_is_closed_draft_2020_12_object(self):
        """Schema itself must be closed Draft 2020-12 root object."""
        self.assertEqual(self.schema.get("$schema"), "https://json-schema.org/draft/2020-12/schema")
        self.assertEqual(self.schema.get("type"), "object")
        self.assertIs(self.schema.get("additionalProperties"), False)
        # All $defs must also be closed
        for def_name, def_schema in self.schema.get("$defs", {}).items():
            with self.subTest(def_name=def_name):
                self.assertEqual(def_schema.get("type"), "object")
                self.assertIs(def_schema.get("additionalProperties"), False)

    def test_requirement_a_generic_enterprise_actions_validate_schema(self):
        """Requirement A: All generic Enterprise action definitions validate schema cleanly."""
        enterprise_actions = self.registry.get_enterprise_actions()
        self.assertGreaterEqual(len(enterprise_actions), 8, "Must have at least 8 MVP capabilities")

        for action in enterprise_actions:
            with self.subTest(action_id=action.action_id):
                payload = action.to_dict()
                errors = validate_shape(payload, self.schema)
                self.assertEqual(errors, [], f"Schema validation failed for {action.action_id}: {errors}")
                self.assertIn(action.classification, ("ENTERPRISE_TTP", "PLANNER_INTERNAL"))

    def test_requirement_b_legacy_actions_compatibility_and_classification(self):
        """Requirement B: Legacy actions validate schema and are classified as LEGACY_WEB_COMPAT."""
        legacy_actions = self.registry.get_legacy_actions()
        self.assertGreater(len(legacy_actions), 0)

        for action in legacy_actions:
            with self.subTest(action_id=action.action_id):
                payload = action.to_dict()
                errors = validate_shape(payload, self.schema)
                self.assertEqual(errors, [], f"Schema validation failed for legacy {action.action_id}: {errors}")
                self.assertEqual(action.classification, "LEGACY_WEB_COMPAT")

    def test_requirement_d_preconditions_are_structured_data(self):
        """Requirement D: Preconditions must be structured data, forbidding arbitrary code/eval."""
        for action in self.registry.get_all_actions():
            with self.subTest(action_id=action.action_id):
                pre = action.preconditions
                # Preconditions must be PreconditionContract dataclass instance, not a code string
                self.assertFalse(isinstance(pre, str), "Preconditions must not be string")
                self.assertIsInstance(pre.target_visible, bool)
                self.assertIsInstance(pre.host_observed, bool)
                self.assertIsInstance(pre.service_observed, bool)
                self.assertIsInstance(pre.finding_confirmed, bool)
                self.assertIn(pre.min_access_level, ("NONE", "FOOTHOLD", "USER", "PRIVILEGED", "SYSTEM"))
                self.assertIsInstance(pre.require_active_session, bool)
                self.assertIsInstance(pre.require_valid_credential, bool)
                self.assertIsInstance(pre.require_reachability, bool)
                self.assertIsInstance(pre.objective_not_achieved, bool)
                self.assertIsInstance(pre.allowed_phases, tuple)

        # Ensure schema rejects arbitrary strings or eval fields in preconditions
        bad_precondition_payload = {
            "action_id": "ACTION-TEST-001",
            "action_class": "RECON",
            "preconditions": {
                "eval_expression": "lambda s: True",  # FORBIDDEN
            },
        }
        errors = validate_shape(bad_precondition_payload, self.schema)
        self.assertTrue(any("unknown property eval_expression" in e for e in errors))

    def test_requirement_e_costs_are_non_negative(self):
        """Requirement E: step_cost must be non-negative integer."""
        for action in self.registry.get_all_actions():
            with self.subTest(action_id=action.action_id):
                self.assertIsInstance(action.step_cost, int)
                self.assertGreaterEqual(action.step_cost, 0, f"Negative step_cost in {action.action_id}")

        # Negative cost rejected by schema
        bad_cost = {
            "action_id": "ACTION-TEST-001",
            "action_class": "RECON",
            "step_cost": -1,
        }
        errors = validate_shape(bad_cost, self.schema)
        self.assertTrue(any("below minimum" in e for e in errors))

    def test_requirement_f_noise_cost_bounded_numeric_semantics(self):
        """Requirement F: Operational noise_cost has bounded non-negative numeric semantics."""
        for action in self.registry.get_all_actions():
            with self.subTest(action_id=action.action_id):
                self.assertIsInstance(action.noise_cost, (int, float))
                self.assertGreaterEqual(action.noise_cost, 0.0, f"Negative noise_cost in {action.action_id}")

        # Negative noise cost rejected by schema
        bad_noise = {
            "action_id": "ACTION-TEST-001",
            "action_class": "RECON",
            "noise_cost": -0.5,
        }
        errors = validate_shape(bad_noise, self.schema)
        self.assertTrue(any("below minimum" in e for e in errors))

    def test_schema_rejects_unknown_root_property(self):
        """Action contract root object is closed: unknown properties fail validation."""
        valid_action = self.registry.get_enterprise_actions()[0].to_dict()
        valid_action["arbitrary_unknown_key"] = "forbidden"
        errors = validate_shape(valid_action, self.schema)
        self.assertTrue(any("unknown property arbitrary_unknown_key" in e for e in errors))

    def test_catalog_argument_schemas_are_closed_and_validate_action_contract(self):
        catalog = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
        expected = {
            "ACTION-SCAN-003": [],
            "ACTION-WEB-001": ["baseline", "quote", "balance"],
            "ACTION-WEB-002": ["inert_tag_marker", "escaped_tag_marker"],
            "ACTION-WEB-003": ["traversal_probe"],
            "ACTION-WEB-004": ["allowlist_bypass"],
            "ACTION-WEB-005": ["cross_identity_read"],
            "ACTION-LOGIC-001": [
                "negative_boundary", "zero_boundary", "idempotency_first",
                "idempotency_duplicate", "tamper_boundary", "tamper_null",
            ],
        }
        schemas = {row["action_id"]: row["argument_schema"]
                   for row in catalog["actions"] if "argument_schema" in row}
        self.assertEqual(set(schemas), set(expected) | {"ACTION-PROBE-001"})
        for row in catalog["actions"] + catalog["enterprise_actions"]:
            with self.subTest(action_id=row["action_id"]):
                self.assertEqual(validate_shape(row, self.schema), [])
                if row["action_id"] not in schemas:
                    continue
                schema = schemas[row["action_id"]]
                self.assertEqual(schema["type"], "object")
                self.assertIs(schema["additionalProperties"], False)
                if row["action_id"] == "ACTION-SCAN-003":
                    self.assertEqual(schema["properties"], {
                        "view": {"type": "string", "enum": ["PAGE_POSTURE"]},
                        "method": {"type": "string", "enum": ["GET"]},
                    })
                    self.assertEqual(validate_shape({}, schema), [])
                    self.assertEqual(validate_shape({"view": "PAGE_POSTURE", "method": "GET"}, schema), [])
                    for arguments in ({"view": "unknown_view"}, {"view": 1}, {"method": "POST"}):
                        self.assertTrue(validate_shape(arguments, schema))
                elif row["action_id"] == "ACTION-PROBE-001":
                    self.assertEqual(set(schema["properties"]), {"payload", "variants", "method", "intent_family"})
                    self.assertEqual(schema["required"], ["payload"])
                    self.assertEqual(schema["properties"]["payload"]["minLength"], 1)
                    self.assertEqual(schema["properties"]["payload"]["maxLength"], 512)
                    self.assertEqual(schema["properties"]["intent_family"]["enum"], ["SQLI", "XSS", "PATH"])
                    self.assertEqual(validate_shape({"payload": "' OR 1=1--"}, schema), [])
                    self.assertEqual(validate_shape(
                        {"payload": "x" * 512, "method": "POST", "intent_family": "PATH"}, schema), [])
                    for arguments in ({"method": "GET"}, {"payload": ""}, {"payload": "x" * 513},
                                      {"payload": "x", "method": "DELETE"},
                                      {"payload": "x", "intent_family": "RCE"},
                                      {"payload": "x", "url": "forbidden"}):
                        self.assertTrue(validate_shape(arguments, schema))
                else:
                    self.assertEqual(set(schema["properties"]), {"probe_family", "method"})
                    self.assertEqual(schema["properties"]["probe_family"]["enum"], expected[row["action_id"]])
                    self.assertEqual(validate_shape({}, schema), [])
                    for family in expected[row["action_id"]]:
                        self.assertEqual(validate_shape({"probe_family": family}, schema), [])
                    self.assertTrue(validate_shape({"probe_family": "unknown_family"}, schema))
                    self.assertTrue(validate_shape({"payload": "forbidden"}, schema))
                methods = (["GET"] if row["action_id"] in {
                    "ACTION-SCAN-003", "ACTION-WEB-003", "ACTION-WEB-004", "ACTION-WEB-005",
                } else ["GET", "POST"])
                self.assertEqual(schema["properties"]["method"]["enum"], methods)

    def test_plan_arguments_are_optional_closed_enums(self):
        schema = json.loads((ROOT / "agent/planner/contracts/plan.schema.json").read_text(encoding="utf-8"))
        plan = {"objective_id": "OBJ-001", "action_id": "ACTION-WEB-001",
                "target_id": "lab-ecommerce", "reason_code": "bounded_check", "confidence": 0.8}
        self.assertEqual(validate_shape(plan, schema), [])
        self.assertEqual(validate_shape({**plan, "arguments": {}}, schema), [])
        self.assertEqual(validate_shape({**plan, "arguments": {"probe_family": "quote", "method": "GET"}}, schema), [])
        scan_plan = {**plan, "action_id": "ACTION-SCAN-003"}
        self.assertEqual(validate_shape({**scan_plan, "arguments": {"view": "PAGE_POSTURE"}}, schema), [])
        for arguments in ({"probe_family": "unknown_family"}, {"method": "DELETE"},
                          {"url": "forbidden"}, {"probe_family": ["quote"]},
                          {"view": "anything_else"}, {"view": ["PAGE_POSTURE"]},
                          {"payload": "untrusted"}, None):
            with self.subTest(arguments=arguments):
                candidate = scan_plan if isinstance(arguments, dict) and "view" in arguments else plan
                self.assertTrue(validate_shape({**candidate, "arguments": arguments}, schema))
        self.assertTrue(validate_shape({**plan, "payload": "forbidden"}, schema))

    def test_plan_schema_rejects_probe_payload_arguments(self):
        """ADR-020 scopes payload to ACTION-PROBE-001.argument_schema; plan schema stays strict."""
        schema = json.loads((ROOT / "agent/planner/contracts/plan.schema.json").read_text(encoding="utf-8"))
        plan = {"objective_id": "OBJ-PROBE", "action_id": "ACTION-PROBE-001",
                "target_id": "lab-sqli-001", "reason_code": "bounded_probe",
                "confidence": 0.8}
        for arguments in ({"payload": "' OR 1=1--"}, {"intent_family": "SQLI"},
                          {"payload": "x", "intent_family": "SQLI"}):
            with self.subTest(arguments=arguments):
                errors = validate_shape({**plan, "arguments": arguments}, schema)
                unknown = [error for error in errors if "unknown property" in error]
                self.assertEqual(len(unknown), len(arguments))
        arguments_schema = schema["properties"]["arguments"]
        self.assertEqual(set(arguments_schema["properties"]), {"view", "probe_family", "method"})
        self.assertIs(arguments_schema["additionalProperties"], False)
        # Top-level payload stays outside the plan contract.
        self.assertTrue(validate_shape({**plan, "payload": "top_level_forbidden"}, schema))

        # The scoped exception lives in the action catalog schema instead.
        catalog = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
        probe = next(row for row in catalog["actions"] if row["action_id"] == "ACTION-PROBE-001")
        action_schema = probe["argument_schema"]
        self.assertEqual(validate_shape(
            {"payload": "' OR 1=1--", "intent_family": "SQLI"}, action_schema), [])
        self.assertIs(action_schema["additionalProperties"], False)
        self.assertEqual(action_schema["required"], ["payload"])

    def test_mitre_attack_metadata_is_validated_when_present(self):
        """MITRE ATT&CK reference metadata must conform to closed schema."""
        bad_mitre = {
            "action_id": "ACTION-TEST-001",
            "action_class": "RECON",
            "mitre_attack": {
                "tactic": "Discovery",
                "technique_id": "INVALID-ID",  # Must match ^T[0-9]{4}(\.[0-9]{3})?$
            },
        }
        errors = validate_shape(bad_mitre, self.schema)
        self.assertTrue(any("pattern mismatch" in e for e in errors))

    def test_plan_arguments_reject_free_form_values_and_extra_fields(self):
        schema = json.loads((ROOT / "agent/planner/contracts/plan.schema.json").read_text(encoding="utf-8"))
        plan = {"objective_id": "OBJ-1", "action_id": "ACTION-WEB-001",
                "target_id": "lab-ecommerce", "reason_code": "bounded_test", "confidence": 1.0}
        self.assertIs(schema["additionalProperties"], False)
        self.assertEqual(validate_shape(plan, schema), [])
        self.assertEqual(validate_shape({**plan, "arguments": {}}, schema), [])
        self.assertEqual(validate_shape({**plan, "arguments": {
            "probe_family": "quote", "method": "GET"}}, schema), [])
        for arguments in (None, [], "quote", {"probe_family": "unknown_family"},
                          {"method": "DELETE"}, {"probe_family": 1},
                          {"probe_family": ["quote"]}, {"url": "untrusted"},
                          {"host": "untrusted"}, {"port": 1}, {"credential": "untrusted"},
                          {"headers": {}}, {"shell": "untrusted"},
                          {"payload": "untrusted"}):
            with self.subTest(arguments=arguments):
                self.assertTrue(validate_shape({**plan, "arguments": arguments}, schema))


if __name__ == "__main__":
    unittest.main()
