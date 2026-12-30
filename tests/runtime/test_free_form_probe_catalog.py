"""Contract tests for the ACTION-PROBE-001 catalog entry and registry route."""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from runtime.lab.capability_registry import (
    ACTION_EXECUTION_DETAILS,
    CAPABILITY_SPECS,
    CapabilityRegistry,
)
from runtime.lab.free_form_probe import FreeFormProbeExecutor

ROOT = Path(__file__).resolve().parents[2]
CATALOG_PATH = ROOT / "actions/catalog/action-catalog.json"
FIXTURE_PATH = ROOT / "actions/catalog/ACTION-PROBE-001.json"
ACTION_ID = "ACTION-PROBE-001"


def load_catalog() -> dict:
    return json.loads(CATALOG_PATH.read_text(encoding="utf-8"))


def probe_entry() -> dict:
    return next(action for action in load_catalog()["actions"] if action["action_id"] == ACTION_ID)


class FreeFormProbeCatalogTests(unittest.TestCase):
    def test_registry_routes_probe_action(self) -> None:
        executor = CapabilityRegistry().get_executor(ACTION_ID)
        self.assertIsInstance(executor, FreeFormProbeExecutor)

    def test_registry_spec_is_dispatch(self) -> None:
        spec = CAPABILITY_SPECS[ACTION_ID]
        self.assertIs(spec.executor_class, FreeFormProbeExecutor)
        self.assertEqual(spec.execution_kind, "dispatch")

    def test_execution_details_name_the_executor(self) -> None:
        self.assertEqual(
            ACTION_EXECUTION_DETAILS[ACTION_ID],
            {"tool": "FreeFormProbeExecutor", "family": "IMPACT_PROBE"},
        )

    def test_catalog_places_probe_in_primary_actions(self) -> None:
        catalog = load_catalog()
        self.assertIn(ACTION_ID, {action["action_id"] for action in catalog["actions"]})
        self.assertNotIn(ACTION_ID, {action["action_id"] for action in catalog["enterprise_actions"]})

    def test_catalog_metadata_is_bounded(self) -> None:
        entry = probe_entry()
        self.assertEqual(entry["action_class"], "WEB_TEST")
        self.assertEqual(entry["classification"], "LEGACY_WEB_COMPAT")
        self.assertEqual(entry["target_kind"], "ENDPOINT")
        self.assertEqual(entry["required_capability"], "HTTP_PROBE")
        self.assertEqual(entry["step_cost"], 2)
        self.assertEqual(entry["noise_cost"], 5.0)
        self.assertEqual(
            entry["preconditions"],
            {"target_visible": True, "service_observed": True},
        )
        self.assertEqual(
            entry["expected_effects"]["potential_facts"],
            ["CONFIRMED_FINDING", "ACTION_OUTCOME"],
        )
        self.assertEqual(
            entry["mitre_attack"],
            {
                "tactic": "Initial Access",
                "technique_id": "T1190",
                "technique_name": "Exploit Public-Facing Application",
            },
        )

    def test_catalog_probe_schema_is_closed(self) -> None:
        schema = probe_entry()["argument_schema"]
        self.assertIs(schema["additionalProperties"], False)
        self.assertEqual(set(schema), {"type", "additionalProperties", "properties", "required"})
        self.assertEqual(set(schema["properties"]), {"payload", "variants", "method", "intent_family"})
        self.assertEqual(schema["required"], ["payload"])

    def test_variants_batch_is_bounded(self) -> None:
        variants = probe_entry()["argument_schema"]["properties"]["variants"]
        self.assertEqual(variants["type"], "array")
        self.assertEqual(variants["maxItems"], 9)
        self.assertEqual(variants["items"]["type"], "string")
        self.assertEqual(variants["items"]["maxLength"], 512)

    def test_payload_bounds_are_one_to_512(self) -> None:
        payload = probe_entry()["argument_schema"]["properties"]["payload"]
        self.assertEqual(payload["type"], "string")
        self.assertEqual(payload["minLength"], 1)
        self.assertEqual(payload["maxLength"], 512)

    def test_method_and_intent_family_enums_are_closed(self) -> None:
        properties = probe_entry()["argument_schema"]["properties"]
        self.assertEqual(properties["method"]["enum"], ["GET", "POST"])
        self.assertEqual(properties["intent_family"]["enum"], ["SQLI", "XSS", "PATH"])

    def test_fixture_matches_pattern_without_payload(self) -> None:
        fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
        self.assertEqual(
            fixture,
            {
                "action_id": ACTION_ID,
                "target_id": "lab-sqli-001",
                "action_class": "WEB_TEST",
                "parameters": {},
            },
        )
        self.assertNotIn("payload", fixture)

if __name__ == "__main__":
    unittest.main()
