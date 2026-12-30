"""Deterministic hypothesis generation from a bounded application model.

A hypothesis is a falsifiable statement: it names the action, the observation
that would confirm it, and the observation that would refute it. The generator
never calls a provider and never invents evidence; every hypothesis inherits
``evidence_refs`` from the model or the facts it was derived from.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
SCHEMA_PATH = ROOT / "agent" / "planner" / "contracts" / "hypothesis.schema.json"

QUANTITY_PARAMS = frozenset({"quantity", "qty", "count", "amount"})


def _refs(item: dict[str, Any]) -> list[str]:
    refs = item.get("evidence_refs")
    if isinstance(refs, list):
        return [ref for ref in refs if isinstance(ref, str) and ref]
    return []


def _entity_of(model: dict[str, Any], kind: str) -> dict[str, Any] | None:
    for entity in model.get("entities") or []:
        if isinstance(entity, dict) and entity.get("kind") == kind:
            return entity
    return None


def build_hypotheses(
    app_model: dict[str, Any] | None,
    facts: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Return a bounded, schema-shaped list of falsifiable hypotheses."""
    model = app_model if isinstance(app_model, dict) else {}
    facts = [fact for fact in (facts or []) if isinstance(fact, dict)]
    hypotheses: list[dict[str, Any]] = []

    invariants = {
        item.get("invariant_id"): item
        for item in (model.get("invariants") or [])
        if isinstance(item, dict)
    }
    coupon_invariant = invariants.get("INV-COUPON-AFFECTS-TOTAL")
    cart = _entity_of(model, "CART")
    if coupon_invariant is not None and cart is not None:
        refs = _refs(coupon_invariant)
        if refs:
            hypotheses.append({
                "hypothesis_id": "HYP-COUPON-REUSE",
                "statement": "Applying the coupon more than once changes the order total more than once",
                "precondition": {
                    "fact_type": "PARAMETER",
                    "subject_value": "coupon_code",
                    "entity_kind": "CART",
                },
                "action": {
                    "action_id": "ACTION-PROBE-001",
                    "resource_ref": cart.get("name"),
                    "parameter_name": "coupon_code",
                    "method": "GET",
                },
                "expected_observation": {
                    "fact_type": "ORDER_TOTAL",
                    "operator": "CHANGES",
                    "value": None,
                },
                "falsifier": {
                    "fact_type": "ORDER_TOTAL",
                    "operator": "EQUALS",
                    "value": None,
                },
                "evidence_refs": refs,
                "confidence": 0.35,
            })

    for fact in facts:
        if fact.get("fact_type") != "PARAMETER":
            continue
        value = fact.get("value")
        if not isinstance(value, str) or value.lower() not in QUANTITY_PARAMS:
            continue
        subject = fact.get("subject")
        cart_name = str(cart.get("name") or "") if cart is not None else ""
        if cart is None or not isinstance(subject, str) or not cart_name:
            continue
        if subject != cart_name and not subject.startswith(cart_name + "/"):
            continue
        refs = _refs({"evidence_refs": [fact.get("fact_id"), fact.get("source_observation_id")]})
        if not refs:
            continue
        hypotheses.append({
            "hypothesis_id": "HYP-CART-QUANTITY",
            "statement": "Increasing the cart quantity above the available stock is still accepted",
            "precondition": {
                "fact_type": "PARAMETER",
                "subject_value": value,
                "entity_kind": "CART",
            },
            "action": {
                "action_id": "ACTION-PROBE-001",
                "resource_ref": subject,
                "parameter_name": value,
                "method": "POST",
            },
            "expected_observation": {
                "fact_type": "ACTION_OUTCOME",
                "operator": "CHANGES",
                "value": None,
            },
            "falsifier": {
                "fact_type": "ACTION_OUTCOME",
                "operator": "EQUALS",
                "value": "REJECTED",
            },
            "evidence_refs": refs,
            "confidence": 0.3,
        })
        break

    return sorted(hypotheses, key=lambda item: item["hypothesis_id"])


def validate_hypothesis(hypothesis: dict[str, Any]) -> list[str]:
    """Validate one hypothesis against the shipped contract without raising."""
    from shared.schema_validation import validate_shape

    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    return validate_shape(hypothesis, schema)
