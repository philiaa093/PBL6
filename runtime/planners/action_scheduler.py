"""Deterministic scheduling for planner-visible actions.

Three signals decide the order, none of them supplied by the model:

1. Symbolic value — the existing ``SymbolicScorer`` progress heuristic, minus costs
   and observable repetition/failure penalties.
2. Exploration — a UCB term that lifts actions this run has not tried yet.
3. Pruning — an action that failed ``prune_after_failures`` times with no success
   leaves the shortlist instead of being proposed again.

The planner still writes the content of the chosen action; it no longer decides
which action is worth trying.
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from runtime.planners.planner_context import PlannerDecisionContext
from runtime.planners.symbolic_scorer import HybridScoringConfig, SymbolicScorer

SUCCESS_OUTCOMES = frozenset({"SUCCESS", "VERIFIED_IN_LAB", "IMPACT_PROVEN", "NEGATIVE"})
FAILURE_OUTCOMES = frozenset({"REFUSED", "FAILURE", "TIMEOUT", "CANCELLED", "INCONCLUSIVE"})


@dataclass(frozen=True)
class RankedAction:
    """One scored candidate. Lower is never better: the list is sorted descending."""

    action_id: str
    score: float
    progress: float
    ucb: float
    repeat_count: int
    failure_count: int
    pruned: bool
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "action_id": self.action_id,
            "score": round(self.score, 6),
            "progress": round(self.progress, 6),
            "ucb": round(self.ucb, 6),
            "repeat_count": self.repeat_count,
            "failure_count": self.failure_count,
            "pruned": self.pruned,
            "reason": self.reason,
        }


def _action_history(state: Mapping[str, Any], target_id: str) -> list[dict[str, Any]]:
    """Turn the observed action id list into the history shape the scorer reads.

    String entries carry no target, so the target is attached here. Without it the
    repeat penalty never matches and repetition stays invisible to the scheduler.
    """
    history: list[dict[str, Any]] = []
    for item in state.get("previous_actions") or []:
        if isinstance(item, Mapping):
            entry = dict(item)
        elif isinstance(item, str):
            entry = {"action_id": item}
        else:
            continue
        entry.setdefault("target_id", target_id)
        history.append(entry)
    return history


def outcome_counts(facts: Sequence[Mapping[str, Any]]) -> tuple[dict[str, int], dict[str, int]]:
    """Count observable successes and failures per action id."""
    successes: dict[str, int] = {}
    failures: dict[str, int] = {}
    for fact in facts:
        if not isinstance(fact, Mapping) or fact.get("fact_type") != "ACTION_OUTCOME":
            continue
        action_id = fact.get("subject")
        value = fact.get("value")
        if not isinstance(action_id, str):
            continue
        if value in SUCCESS_OUTCOMES:
            successes[action_id] = successes.get(action_id, 0) + 1
        elif value in FAILURE_OUTCOMES:
            failures[action_id] = failures.get(action_id, 0) + 1
    return successes, failures


def rank_actions(
    *,
    actions: Sequence[Any],
    state: Mapping[str, Any],
    belief: Any,
    target_id: str,
    visible_target_ids: set[str],
    facts: Sequence[Mapping[str, Any]],
    config: HybridScoringConfig | None = None,
    exploration_weight: float = 0.35,
    prune_after_failures: int = 3,
) -> list[RankedAction]:
    """Score and order candidate actions deterministically.

    ``actions`` are registry definitions; only their id, step and noise cost are read.
    ``belief`` must be a ``BeliefState`` because the scorer reads its accessors.
    """
    cfg = config or HybridScoringConfig.symbolic_only()
    scorer = SymbolicScorer(cfg)
    history = _action_history(state, target_id)
    successes, failures = outcome_counts(facts)

    remaining = state.get("remaining_budget")
    budget = 1
    if isinstance(remaining, Mapping):
        raw = remaining.get("actions")
        if type(raw) is int and raw > 0:
            budget = raw
    context = PlannerDecisionContext(
        run_id=str(state.get("run_id") or "RUN-UNKNOWN"),
        step_index=len(history),
        max_steps=max(budget, len(history) + 1),
        current_phase=str(state.get("phase") or "RECON"),
        remaining_budget=budget,
        max_budget=max(budget, len(history) + 1),
        visible_target_ids=frozenset(visible_target_ids),
        belief_state=belief,
        candidate_proposals=(),
        eligible_proposals=(),
        rejected_proposals=(),
        action_history=tuple(history),
    )

    repeat_counts: dict[str, int] = {}
    for entry in history:
        action_id = entry.get("action_id")
        if isinstance(action_id, str):
            repeat_counts[action_id] = repeat_counts.get(action_id, 0) + 1

    attempts = {action_id: successes.get(action_id, 0) + failures.get(action_id, 0)
                for action_id in {**successes, **failures}}
    for action_id, count in repeat_counts.items():
        attempts[action_id] = attempts.get(action_id, 0) + count
    total_attempts = sum(attempts.values())

    ranked: list[RankedAction] = []
    for action in actions:
        action_id = getattr(action, "action_id", None)
        if not isinstance(action_id, str) or not action_id:
            continue
        proposal = {
            "action_id": action_id,
            "target_id": target_id,
            "step_cost": getattr(action, "step_cost", 1),
            "noise_cost": getattr(action, "noise_cost", 0.0),
        }
        breakdown = scorer.score_candidate(proposal, None, 0.0, context)
        tried = attempts.get(action_id, 0)
        ucb = exploration_weight * math.sqrt(math.log(total_attempts + 2) / (tried + 1))
        failed = failures.get(action_id, 0)
        succeeded = successes.get(action_id, 0)
        pruned = failed >= prune_after_failures and succeeded == 0
        reason = "pruned_after_repeated_failure" if pruned else "ranked"
        ranked.append(RankedAction(
            action_id=action_id,
            score=-math.inf if pruned else breakdown.fused_score + ucb,
            progress=breakdown.progress_score,
            ucb=ucb,
            repeat_count=breakdown.repeat_count,
            failure_count=failed,
            pruned=pruned,
            reason=reason,
        ))

    ranked.sort(key=lambda item: (-item.score, item.action_id))
    return ranked
