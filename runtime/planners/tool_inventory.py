"""Bounded, target-free projection of the action catalog for planner context.

The inventory exposes what each tool is for and what it costs. It never carries
target ids, vulnerability fixtures, expected answers or run-specific scope, so a
planner can evaluate every tool without receiving an answer key.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CATALOG = ROOT / "actions" / "catalog" / "action-catalog.json"
DEFAULT_MAX_ENTRIES = 24


def _project(entry: dict[str, Any]) -> dict[str, Any]:
    effects = entry.get("expected_effects")
    potential = effects.get("potential_facts") if isinstance(effects, dict) else None
    return {
        "action_id": entry.get("action_id"),
        "action_class": entry.get("action_class"),
        "target_kind": entry.get("target_kind"),
        "preconditions": entry.get("preconditions") or {},
        "expected_facts": list(potential) if isinstance(potential, list) else [],
        "argument_schema": entry.get("argument_schema") or {},
        "step_cost": entry.get("step_cost"),
        "noise_cost": entry.get("noise_cost"),
        "required_capability": entry.get("required_capability"),
    }


def rank_tool_inventory(
    inventory: list[dict[str, Any]] | None,
    hypothesis_actions: set[str] | frozenset[str] | None = None,
    fact_types: set[str] | frozenset[str] | None = None,
    limit: int = 12,
) -> dict[str, Any]:
    """Rank tools by relevance while keeping the omitted ones visible by id.

    Omission is a presentation decision, not a capability filter: the model is
    told how many tools exist and which ids were left out, so it can still ask
    for them or reason about them.
    """
    entries = [entry for entry in (inventory or []) if isinstance(entry, dict)]
    preferred = set(hypothesis_actions or ())
    types = {str(item).upper() for item in (fact_types or ())}
    has_endpoints = "ENDPOINT" in types

    def score(entry: dict[str, Any]) -> float:
        value = 0.0
        action_id = entry.get("action_id")
        if action_id in preferred:
            value += 100.0
        target_kind = str(entry.get("target_kind") or "")
        if target_kind == "ENDPOINT" and has_endpoints:
            value += 10.0
        elif target_kind == "TARGET":
            value += 5.0
        effects = {str(item).upper() for item in (entry.get("expected_facts") or [])}
        value += 3.0 * len(effects & types)
        value -= float(entry.get("noise_cost") or 0.0)
        value -= 0.5 * float(entry.get("step_cost") or 0.0)
        return value

    ranked = sorted(entries, key=lambda entry: (-score(entry), str(entry.get("action_id"))))
    size = max(1, int(limit))
    shown = ranked[:size]
    omitted = ranked[size:]
    return {
        "entries": shown,
        "omitted_tool_ids": [str(entry.get("action_id")) for entry in omitted],
        "omitted_count": len(omitted),
        "total_count": len(ranked),
        "ranked_by": "HYPOTHESIS_ACTION_THEN_SURFACE_THEN_COST",
    }


def build_tool_inventory(
    catalog_path: Path | str | None = None,
    max_entries: int = DEFAULT_MAX_ENTRIES,
) -> list[dict[str, Any]]:
    """Load the catalog and return a bounded list of metadata projections.

    The catalog is a shipped contract, so a malformed file is a configuration
    error and raises. An empty inventory is returned only when the file holds no
    action entries.
    """
    path = Path(catalog_path) if catalog_path is not None else DEFAULT_CATALOG
    data = json.loads(path.read_text(encoding="utf-8"))
    entries: list[dict[str, Any]] = []
    for key in ("actions", "enterprise_actions"):
        items = data.get(key)
        if isinstance(items, list):
            entries.extend(item for item in items if isinstance(item, dict))
    limit = max(0, int(max_entries))
    return [_project(entry) for entry in entries[:limit]]
