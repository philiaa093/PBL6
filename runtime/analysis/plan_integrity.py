"""AC-02 traceability check for planner-authored plans.

A subgoal is traceable when at least one plan step names it, or when the plan
explicitly abandons it with a reason. The checker is pure: it never dispatches,
persists, or mutates planner state.
"""
from __future__ import annotations

import re
from typing import Any

_CONTRADICTING_VALUES = frozenset({"NEGATIVE", "REFUTED", "FAILED", "DENIED", "CONSTRAINT"})
_FACT_TYPE = re.compile(r"fact:([A-Z_]+)", re.IGNORECASE)


def classify_kept_plan(
    subgoals: list[dict[str, Any]] | None,
    facts: list[dict[str, Any]] | None,
) -> dict[str, Any]:
    """Classify a kept plan against the facts that arrived since it was made.

    The check is a string heuristic over ``success_predicate``, not a semantic
    evaluation of the plan. It can only say whether a referenced fact type
    received a contradicting value; it cannot judge whether keeping the plan
    was the better decision.

    - KEPT_STALE: a new fact contradicts a fact type an active subgoal depends on.
    - KEPT_VALID: the active subgoals reference observed fact types and none
      of them is contradicted.
    - KEPT_UNKNOWN: no active subgoal or no parseable success predicate, so the
      decision cannot be judged either way.
    """
    active = [
        subgoal for subgoal in (subgoals or [])
        if isinstance(subgoal, dict)
        and str(subgoal.get("status") or "OPEN").upper() in {"OPEN", "ACTIVE"}
    ]
    if not active:
        return {"classification": "KEPT_UNKNOWN",
                "basis": "no active subgoal", "contradicted_fact_ids": []}

    referenced: set[str] = set()
    for subgoal in active:
        predicate = subgoal.get("success_predicate")
        if isinstance(predicate, str):
            referenced.update(_FACT_TYPE.findall(predicate.upper()))
    if not referenced:
        return {"classification": "KEPT_UNKNOWN",
                "basis": "success predicate does not reference a fact type",
                "contradicted_fact_ids": []}

    contradicted: list[str] = []
    for fact in facts or []:
        if not isinstance(fact, dict):
            continue
        if str(fact.get("fact_type") or "").upper() not in referenced:
            continue
        value = str(fact.get("value") or "").upper()
        if value in _CONTRADICTING_VALUES:
            fact_id = fact.get("fact_id")
            if isinstance(fact_id, str) and fact_id and fact_id not in contradicted:
                contradicted.append(fact_id)

    if contradicted:
        return {"classification": "KEPT_STALE",
                "basis": "new fact contradicts an active subgoal fact type",
                "contradicted_fact_ids": contradicted}
    return {"classification": "KEPT_VALID",
            "basis": "no active subgoal fact type was contradicted",
            "contradicted_fact_ids": []}



def check_subgoal_traceability(
    subgoals: list[dict[str, Any]] | None,
    steps: list[dict[str, Any]] | None,
) -> dict[str, Any]:
    """Return link, abandoned and orphan sets for one plan version.

    - ``linked``: subgoal ids referenced by at least one step.
    - ``abandoned``: subgoal ids with status ABANDONED/BLOCKED and a reason.
    - ``orphans``: remaining subgoal ids. Any orphan fails AC-02.
    """
    linked: dict[str, list[int]] = {}
    for step in steps or []:
        if not isinstance(step, dict):
            continue
        subgoal_id = step.get("linked_subgoal_id")
        if isinstance(subgoal_id, str) and subgoal_id:
            index = step.get("step")
            linked.setdefault(subgoal_id, []).append(index if isinstance(index, int) else -1)

    abandoned: list[str] = []
    orphans: list[str] = []
    seen: set[str] = set()
    for subgoal in subgoals or []:
        if not isinstance(subgoal, dict):
            continue
        subgoal_id = subgoal.get("subgoal_id")
        if not isinstance(subgoal_id, str) or not subgoal_id or subgoal_id in seen:
            continue
        seen.add(subgoal_id)
        if subgoal_id in linked:
            continue
        status = str(subgoal.get("status") or "").upper()
        reason = subgoal.get("abandon_reason")
        if status in {"ABANDONED", "BLOCKED"} and isinstance(reason, str) and reason:
            abandoned.append(subgoal_id)
            continue
        orphans.append(subgoal_id)

    return {
        "ok": not orphans,
        "linked": {key: sorted(value) for key, value in linked.items()},
        "abandoned": abandoned,
        "orphans": orphans,
    }
