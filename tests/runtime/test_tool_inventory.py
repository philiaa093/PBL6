"""Relevance ranking for the tool inventory."""
from __future__ import annotations

import unittest

from runtime.planners.tool_inventory import rank_tool_inventory

INVENTORY = [
    {
        "action_id": f"ACTION-T{i:02d}-001",
        "action_class": "TEST",
        "target_kind": "ENDPOINT",
        "preconditions": {},
        "expected_facts": ["ENDPOINT"],
        "step_cost": 1,
        "noise_cost": float(i),
        "required_capability": "HTTP_PROBE",
    }
    for i in range(1, 25)
]


class ToolInventoryRankingTests(unittest.TestCase):
    def test_hypothesis_action_is_ranked_first(self) -> None:
        ranked = rank_tool_inventory(INVENTORY, {"ACTION-T24-001"}, {"ENDPOINT"}, limit=5)
        self.assertEqual(ranked["entries"][0]["action_id"], "ACTION-T24-001")
        self.assertEqual(ranked["total_count"], 24)
        self.assertEqual(ranked["omitted_count"], 19)
        self.assertEqual(len(ranked["entries"]), 5)

    def test_omitted_ids_stay_visible(self) -> None:
        ranked = rank_tool_inventory(INVENTORY, set(), {"ENDPOINT"}, limit=5)
        shown = {entry["action_id"] for entry in ranked["entries"]}
        omitted = set(ranked["omitted_tool_ids"])
        self.assertEqual(len(shown | omitted), 24)
        self.assertFalse(shown & omitted)
        self.assertEqual(ranked["omitted_count"], 19)

    def test_low_cost_is_preferred_when_relevance_ties(self) -> None:
        ranked = rank_tool_inventory(INVENTORY, set(), {"ENDPOINT"}, limit=3)
        self.assertEqual([entry["action_id"] for entry in ranked["entries"]],
                         ["ACTION-T01-001", "ACTION-T02-001", "ACTION-T03-001"])

    def test_ranking_is_deterministic(self) -> None:
        first = rank_tool_inventory(INVENTORY, {"ACTION-T05-001"}, {"ENDPOINT"}, limit=4)
        second = rank_tool_inventory(list(reversed(INVENTORY)), {"ACTION-T05-001"},
                                     {"ENDPOINT"}, limit=4)
        self.assertEqual(first, second)

    def test_closed_argument_choices_are_projected(self) -> None:
        from runtime.planners.tool_inventory import build_tool_inventory
        entries = {entry["action_id"]: entry for entry in build_tool_inventory()}
        web = entries["ACTION-WEB-002"]
        families = web["argument_schema"]["properties"]["probe_family"]["enum"]
        self.assertEqual(families, ["inert_tag_marker", "escaped_tag_marker"])
        self.assertFalse(web["argument_schema"]["additionalProperties"])

    def test_empty_inventory_is_safe(self) -> None:
        ranked = rank_tool_inventory([], set(), set(), limit=5)
        self.assertEqual(ranked["entries"], [])
        self.assertEqual(ranked["total_count"], 0)
        self.assertEqual(ranked["omitted_tool_ids"], [])


if __name__ == "__main__":
    unittest.main()
