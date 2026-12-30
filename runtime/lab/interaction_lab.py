"""Bounded same-origin interaction seed for stateful application surfaces.

The seed performs a small, deterministic sequence through the safety gate:
open one product page, submit its add-to-cart form with a benign quantity, then
read the cart and checkout pages. The resulting observations are ingested into
planner state so the app model can see the purchase flow.

It never bypasses the gate, never leaves the origin, and never uses a payload.
"""
from __future__ import annotations

import re
import json
import urllib.parse
import uuid
from typing import Any

from runtime.safety.discovery_gate import DiscoveryRequest
from runtime.discovery.discovery_engine import InventoryItem
from runtime.lab.endpoint_contract import EndpointContract
from runtime.lab.session_context import SessionContext

_FORM_PRODUCT_ID = re.compile(r'name=["\']product_id["\'][^>]*value=["\']([0-9]+)', re.IGNORECASE)
_FORM_QUANTITY = re.compile(r'name=["\']quantity["\']', re.IGNORECASE)
_FORM_QTY_MIN = re.compile(
    r'name=["\']quantity["\'][^>]*\bmin=["\']([0-9]+)', re.IGNORECASE)
_FORM_QTY_MAX = re.compile(
    r'name=["\']quantity["\'][^>]*\bmax=["\']([0-9]+)', re.IGNORECASE)
_FORM_CSRF = re.compile(
    r'name=["\']csrf_token["\'][^>]*value=["\']([a-f0-9]{64})', re.IGNORECASE)


def _cookie(headers: dict[str, str]) -> str | None:
    for key, value in headers.items():
        if key.lower() == "set-cookie" and value:
            return value.split(";", 1)[0].strip() or None
    return None


def _dispatch(
    gate: Any,
    approval: Any,
    run_id: str,
    target_id: str,
    action_id: str,
    url: str,
    *,
    method: str = "GET",
    form: dict[str, str] | None = None,
    headers: dict[str, str] | None = None,
) -> Any:
    return gate.dispatch(DiscoveryRequest(
        run_id=run_id,
        target_id=target_id,
        action_id=action_id,
        url=url,
        method=method,
        headers=dict(headers or {}),
        approval=approval,
        form=dict(form or {}),
    ))


def seed_interaction(
    runner: Any,
    gate: Any,
    approval: Any,
    origin: str,
    recorder: Any,
    run_id: str,
    target_id: str,
) -> dict[str, Any] | None:
    """Run the bounded interaction sequence and ingest its observations."""
    origin = str(origin or "").rstrip("/")
    if not origin:
        return None
    headers: dict[str, str] = {}
    trace: list[dict[str, Any]] = []
    session = SessionContext(
        session_id=f"SES-{uuid.uuid4().hex[:12]}",
        csrf_url=f"{origin}/products/1",
        state_oracle=True,
    )

    product = _dispatch(
        gate, approval, run_id, target_id, "ACTION-RECON-002", f"{origin}/products/1")
    trace.append({"step": "product", "status": getattr(product, "status_code", 0)})
    if getattr(product, "status_code", 0) != 200:
        return _finish(recorder, runner, run_id, target_id, trace, status="SKIPPED_PRODUCT")

    cookie = _cookie(getattr(product, "headers", {}) or {})
    if cookie:
        headers["Cookie"] = cookie
        session.absorb({"Set-Cookie": cookie})
    body = getattr(product, "body", "") or ""
    match = _FORM_PRODUCT_ID.search(body)
    product_id = match.group(1) if match else "1"
    if not _FORM_QUANTITY.search(body):
        return _finish(recorder, runner, run_id, target_id, trace, status="NO_CART_FORM")
    csrf = _FORM_CSRF.search(body)
    if csrf is None:
        return _finish(recorder, runner, run_id, target_id, trace, status="NO_CSRF_TOKEN")
    session.set_csrf(csrf.group(1))
    form = {"product_id": product_id, "quantity": "1", "csrf_token": csrf.group(1)}

    add = _dispatch(
        gate, approval, run_id, target_id, "ACTION-WEB-001", f"{origin}/cart/add",
        method="POST", form=form, headers=headers)
    trace.append({"step": "cart_add", "status": getattr(add, "status_code", 0)})
    if getattr(add, "status_code", 0) not in (200, 302, 303, 307):
        return _finish(recorder, runner, run_id, target_id, trace, status="CART_ADD_FAILED")
    cookie = _cookie(getattr(add, "headers", {}) or {}) or cookie
    if cookie:
        headers["Cookie"] = cookie
        session.absorb({"Set-Cookie": cookie})

    cart = _dispatch(
        gate, approval, run_id, target_id, "ACTION-RECON-002", f"{origin}/cart", headers=headers)
    trace.append({"step": "cart", "status": getattr(cart, "status_code", 0)})
    checkout = _dispatch(
        gate, approval, run_id, target_id, "ACTION-RECON-002", f"{origin}/checkout", headers=headers)
    trace.append({"step": "checkout", "status": getattr(checkout, "status_code", 0)})

    artifact = recorder.persist_phase_artifact("interaction_seed", {
        "run_id": run_id,
        "target_id": target_id,
        "origin": origin,
        "steps": trace,
        "product_id": product_id,
        "status": "SEEDED",
    })
    cart_form: dict[str, Any] | None = None
    if csrf is not None:
        cart_form = {
            "action": "/cart/add",
            "method": "POST",
            "enctype": "application/x-www-form-urlencoded",
            "source_url": f"{origin}/products/1",
            "session_id": session.session_id,
            "inputs": [
                {"name": "product_id", "type": "hidden", "value": product_id},
                {"name": "quantity", "type": "number", "value": "1",
                 "min": (_FORM_QTY_MIN.search(body).group(1)
                         if _FORM_QTY_MIN.search(body) else None),
                 "max": (_FORM_QTY_MAX.search(body).group(1)
                         if _FORM_QTY_MAX.search(body) else None)},
                {"name": "csrf_token", "type": "hidden", "value": csrf.group(1)},
            ],
        }
    contract_summaries: list[dict[str, Any]] = []
    if cart_form is not None:
        contract_summaries.append(
            EndpointContract.from_form(cart_form, path="/cart/add").summary())
    observation = {
        "observation_id": f"OBS-INTERACT-{uuid.uuid4().hex[:8]}",        "run_id": run_id,
        "action_id": "ACTION-RECON-002",
        "timestamp_utc": _utc_now_iso(),
        "outcome": "SUCCESS",
        "evidence_refs": [artifact["evidence_id"]],
        "source_kind": "EXECUTOR",
        "new_facts": [
            {"fact_id": f"FACT-INTERACT-EP-{i}", "fact_type": "ENDPOINT",
             "subject": target_id, "value": path, "confidence": 0.9}
            for i, path in enumerate(("/cart/add", "/cart", "/checkout"), start=1)
        ] + [
            {"fact_id": "FACT-INTERACT-PID", "fact_type": "PARAMETER",
             "subject": "/cart/add", "value": "product_id", "confidence": 0.8},
            {"fact_id": "FACT-INTERACT-QTY", "fact_type": "PARAMETER",
             "subject": "/cart/add", "value": "quantity", "confidence": 0.8},
            {"fact_id": "FACT-INTERACT-OUT", "fact_type": "ACTION_OUTCOME",
             "subject": "ACTION-WEB-001:/cart/add", "value": "SUCCESS", "confidence": 0.9},
        ] + [
            {"fact_id": f"FACT-CONTRACT-{uuid.uuid4().hex[:8]}",
             "fact_type": "CONTROL",
             "subject": f"ENDPOINT_CONTRACT:POST {summary['path']}",
             "value": json.dumps(summary, separators=(",", ":")),
             "confidence": 1.0}
            for summary in contract_summaries
        ],
    }
    runner._ingest_and_update_visibility(observation)
    setattr(gate, "session_context", session)
    setattr(gate, "state_oracle_enabled", True)
    for path, method in (("/cart/add", "POST"), ("/cart", "GET"), ("/checkout", "GET")):
        forms: list[dict[str, Any]] = [cart_form] if (path == "/cart/add" and cart_form) else []
        try:
            runner.inventory.record_item(InventoryItem(
                canonical_url=f"{origin}{path}",
                path=path,
                method=method,
                source_observation_id=observation["observation_id"],
                parent_url=None,
                depth=0,
                status_code=200,
                content_type="text/html",
                body_bytes=0,
                truncated=False,
                forms=forms,
                links_found=[],
                redirect_to=None,
                discovered_at_utc=_utc_now_iso(),
                redacted=True,
            ))
        except Exception:
            pass
    runner.evidence_refs.append(artifact["evidence_id"])
    return {"status": "SEEDED", "steps": trace, "product_id": product_id}


def _finish(recorder, runner, run_id, target_id, trace, *, status):
    artifact = recorder.persist_phase_artifact("interaction_seed", {
        "run_id": run_id,
        "target_id": target_id,
        "steps": trace,
        "status": status,
    })
    runner.evidence_refs.append(artifact["evidence_id"])
    return {"status": status, "steps": trace}


def _utc_now_iso() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
