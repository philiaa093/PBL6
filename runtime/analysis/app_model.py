"""Deterministic app-model extraction from observed facts.

The extractor turns disconnected observations (endpoints, parameters, findings)
into a small application model that a planner can reason about. It never calls a
provider, never dispatches, and never invents evidence: every entity, relation,
flow and invariant carries at least one fact or observation reference.
"""
from __future__ import annotations

import json
import urllib.parse
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
SCHEMA_PATH = ROOT / "agent" / "planner" / "contracts" / "app-model.schema.json"

KIND_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("CART", ("/cart", "/basket")),
    ("ORDER", ("/checkout", "/order")),
    ("COUPON", ("/coupon", "/discount", "/promo")),
    ("ACCOUNT", ("/login", "/account", "/register", "/user")),
    ("PAYMENT", ("/payment", "/pay")),
    ("PRODUCT", ("/product", "/catalog")),
    ("SESSION", ("/session",)),
)


def _ref(fact: dict[str, Any]) -> str | None:
    for key in ("fact_id", "source_observation_id", "observation_id"):
        value = fact.get(key)
        if isinstance(value, str) and value:
            return value
    return None


def _path(value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    parsed = urllib.parse.urlsplit(value.strip())
    path = parsed.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    return path.rstrip("/") or "/"


def _kind_for(path: str) -> str | None:
    lowered = path.lower()
    for kind, prefixes in KIND_RULES:
        if any(lowered == prefix or lowered.startswith(prefix + "/") for prefix in prefixes):
            return kind
    return None


def _endpoint_facts(facts: list[dict[str, Any]]) -> list[tuple[str, dict[str, Any]]]:
    found: list[tuple[str, dict[str, Any]]] = []
    for fact in facts:
        if not isinstance(fact, dict) or fact.get("fact_type") != "ENDPOINT":
            continue
        path = _path(fact.get("value"))
        if path is not None:
            found.append((path, fact))
    return found


def build_app_model(facts: list[dict[str, Any]] | None) -> dict[str, Any]:
    """Build a bounded, evidence-referenced model from observed facts."""
    facts = [fact for fact in (facts or []) if isinstance(fact, dict)]
    endpoints = _endpoint_facts(facts)

    entities: dict[str, dict[str, Any]] = {}
    endpoint_entity: dict[str, str] = {}
    unknown_paths: list[str] = []

    for path, fact in endpoints:
        ref = _ref(fact)
        if ref is None:
            continue
        kind = _kind_for(path)
        if kind is None:
            unknown_paths.append(path)
            continue
        entity_id = f"ENT-{kind}-{path}"
        existing = entities.get(entity_id)
        if existing is None:
            entities[entity_id] = {
                "entity_id": entity_id,
                "name": path,
                "kind": kind,
                "evidence_refs": [ref],
                "confidence": 0.6,
            }
        elif ref not in existing["evidence_refs"]:
            existing["evidence_refs"].append(ref)
        endpoint_entity[path] = entity_id

    by_kind: dict[str, list[dict[str, Any]]] = {}
    for entity in entities.values():
        by_kind.setdefault(entity["kind"], []).append(entity)

    def first(kind: str) -> dict[str, Any] | None:
        candidates = by_kind.get(kind)
        return candidates[0] if candidates else None

    cart, order, coupon = first("CART"), first("ORDER"), first("COUPON")
    account, product = first("ACCOUNT"), first("PRODUCT")

    relations: list[dict[str, Any]] = []

    def add_relation(source: dict[str, Any], target: dict[str, Any], kind: str) -> None:
        refs = list(dict.fromkeys(source["evidence_refs"] + target["evidence_refs"]))
        relations.append({
            "from": source["entity_id"],
            "to": target["entity_id"],
            "kind": kind,
            "evidence_refs": refs,
            "confidence": 0.5,
        })

    if cart and order:
        add_relation(cart, order, "REQUIRES")
    if coupon and cart:
        add_relation(coupon, cart, "APPLIES_TO")
    if account and cart:
        add_relation(cart, account, "REFERENCES")

    invariants: list[dict[str, Any]] = []
    cart_coupon_param: dict[str, Any] | None = None
    for fact in facts:
        if fact.get("fact_type") != "PARAMETER":
            continue
        subject = _path(fact.get("subject"))
        value = fact.get("value")
        if subject and _kind_for(subject) == "CART" and isinstance(value, str) \
                and value.lower() in {"coupon", "coupon_code", "promo", "discount"}:
            cart_coupon_param = fact
            break

    if cart_coupon_param is not None and cart and order:
        refs = [r for r in (_ref(cart_coupon_param), *order["evidence_refs"]) if r]
        invariants.append({
            "invariant_id": "INV-COUPON-AFFECTS-TOTAL",
            "statement": "Applying a coupon parameter on the cart changes the order total",
            "check": {
                "kind": "CORRELATION",
                "left_fact_type": "PARAMETER",
                "subject_value": "coupon_code",
                "operator": "AFFECTS",
                "right_fact_type": "ORDER_TOTAL",
                "right_literal": None,
            },
            "confidence": 0.4,
            "evidence_refs": list(dict.fromkeys(refs)),
            "unknowns": ["discount rule", "total formula"],
        })

    flows: list[dict[str, Any]] = []

    def add_flow(flow_id: str, name: str, steps: list[tuple[str, dict[str, Any]]]) -> None:
        refs: list[str] = []
        flow_steps: list[dict[str, Any]] = []
        for index, (path, fact) in enumerate(steps, start=1):
            ref = _ref(fact)
            if ref is None:
                continue
            refs.append(ref)
            flow_steps.append({
                "step": index,
                "endpoint": path,
                "method": "GET",
                "evidence_refs": [ref],
            })
        if not flow_steps:
            return
        flows.append({
            "flow_id": flow_id,
            "name": name,
            "steps": flow_steps,
            "invariants": [item["invariant_id"] for item in invariants],
            "evidence_refs": list(dict.fromkeys(refs)),
        })

    if cart and order:
        cart_path = cart["name"]
        order_path = order["name"]
        add_flow("FLOW-PURCHASE", "PURCHASE",
                 [(cart_path, next(f for p, f in endpoints if p == cart_path)),
                  (order_path, next(f for p, f in endpoints if p == order_path))])
    if coupon and cart:
        add_flow("FLOW-COUPON", "COUPON_APPLY",
                 [(cart["name"], next(f for p, f in endpoints if p == cart["name"])),
                  (coupon["name"], next(f for p, f in endpoints if p == coupon["name"]))])
    if account:
        add_flow("FLOW-AUTH", "AUTH",
                 [(account["name"], next(f for p, f in endpoints if p == account["name"]))])
    if product:
        add_flow("FLOW-BROWSE", "BROWSE",
                 [(product["name"], next(f for p, f in endpoints if p == product["name"]))])

    unknowns: list[str] = []
    if not endpoints:
        unknowns.append("insufficient observations")
    if order is not None:
        unknowns.append("total formula")
    if coupon is not None:
        unknowns.append("discount rule")
    if account is not None:
        unknowns.append("authorization model")
    if unknown_paths:
        unknowns.append("unclassified surface: " + ", ".join(sorted(set(unknown_paths))[:8]))

    model = {
        "schema_version": "1.0",
        "entities": sorted(entities.values(), key=lambda item: (item["kind"], item["name"])),
        "relations": sorted(relations, key=lambda item: (item["from"], item["to"], item["kind"])),
        "flows": sorted(flows, key=lambda item: item["flow_id"]),
        "invariants": sorted(invariants, key=lambda item: item["invariant_id"]),
        "unknowns": unknowns,
    }
    return model


def validate_app_model(model: dict[str, Any]) -> list[str]:
    """Validate a model against the shipped contract without raising."""
    from shared.schema_validation import validate_shape

    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    return validate_shape(model, schema)
