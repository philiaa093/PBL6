"""Map falsifiable hypotheses to concrete tool proposals.

The selector only ranks actions the run is already allowed to use. It never
widens scope: the safety gate still decides whether a recommendation executes.
"""
from __future__ import annotations

from typing import Any


def select_tools(
    hypotheses: list[dict[str, Any]] | None,
    available_actions: set[str] | frozenset[str] | None,
) -> list[dict[str, Any]]:
    """Return deterministic tool recommendations derived from hypotheses."""
    allowed = set(available_actions or ())
    recommendations: list[dict[str, Any]] = []
    for hypothesis in hypotheses or []:
        if not isinstance(hypothesis, dict):
            continue
        action = hypothesis.get("action")
        if not isinstance(action, dict):
            continue
        action_id = action.get("action_id")
        if not isinstance(action_id, str) or action_id not in allowed:
            continue
        recommendations.append({
            "hypothesis_id": hypothesis.get("hypothesis_id"),
            "action_id": action_id,
            "resource_ref": action.get("resource_ref"),
            "parameter_name": action.get("parameter_name"),
            "method": action.get("method") or "GET",
            "expected_observation": hypothesis.get("expected_observation"),
            "falsifier": hypothesis.get("falsifier"),
            "evidence_refs": list(hypothesis.get("evidence_refs") or []),
            "confidence": hypothesis.get("confidence"),
        })
    return sorted(
        recommendations,
        key=lambda item: (-(item["confidence"] or 0.0), item["hypothesis_id"], item["action_id"]),
    )
