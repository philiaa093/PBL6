"""Cart state oracle for the ShopLab target.

Reads the observed cart page through the safety gate and extracts the real
total and line quantities. The probe uses the before/after diff as evidence
instead of treating an empty 302 body as the measurement.
"""
from __future__ import annotations

import json
import re
import urllib.parse
from dataclasses import asdict, dataclass
from typing import Any

_TOTAL_RE = re.compile(
    r"cart-total[^>]*>.*?\$\s*([0-9][0-9,]*\.[0-9]{2})", re.IGNORECASE | re.DOTALL)
_QTY_RE = re.compile(
    r"name=[\"']quantity[\"'][^>]*value=[\"']([0-9]+)[\"']", re.IGNORECASE)
_CART_ID_RE = re.compile(
    r"name=[\"']cart_id[\"'][^>]*value=[\"']([0-9]+)[\"']", re.IGNORECASE)
_CSRF_RE = re.compile(
    r"name=[\"']csrf_token[\"'][^>]*value=[\"']([a-f0-9]{64})[\"']", re.IGNORECASE)


@dataclass(frozen=True)
class CartState:
    total_cents: int | None
    quantities: tuple[int, ...]

    def as_dict(self) -> dict[str, Any]:
        return {"total_cents": self.total_cents,
                "quantities": list(self.quantities)}


def _cents(raw: str) -> int | None:
    try:
        return int(round(float(raw.replace(",", "")) * 100))
    except (TypeError, ValueError):
        return None


def parse_cart_state(html: str) -> CartState | None:
    if not isinstance(html, str) or not html:
        return None
    total_match = _TOTAL_RE.search(html)
    quantities = tuple(int(value) for value in _QTY_RE.findall(html))
    total = _cents(total_match.group(1)) if total_match else None
    if total is None and not quantities:
        if "your cart is empty" in html.lower():
            return CartState(total_cents=0, quantities=())
        return None
    return CartState(total_cents=total, quantities=quantities)


def snapshot_cart(
    gate: Any,
    session: Any,
    *,
    run_id: str,
    target_id: str,
    approval: Any,
    debug: dict[str, Any] | None = None,
) -> CartState | None:
    """Read /cart through the gate; never bypasses policy or evidence."""
    from runtime.safety.discovery_gate import DiscoveryRequest

    base = str(getattr(gate, "base_origin", "") or "").rstrip("/")
    if not base:
        return None
    headers = dict(session.headers()) if session is not None else {}
    response = gate.dispatch(DiscoveryRequest(
        run_id=run_id,
        target_id=target_id,
        action_id="ACTION-PROBE-001",
        url=f"{base}/cart",
        method="GET",
        headers=headers,
        approval=approval,
        payload="cart-state",
    ))
    if session is not None:
        session.absorb(getattr(response, "headers", {}) or {})
    body = getattr(response, "body", "")
    state = parse_cart_state(body if isinstance(body, str) else "")
    if debug is not None:
        debug.update({
            "status": getattr(response, "status_code", 0),
            "outcome": getattr(response, "outcome", ""),
            "body_len": len(body) if isinstance(body, str) else 0,
            "parsed": state is not None,
            "refusal": getattr(response, "refusal_reason", None),
        })
    return state


def state_diff(before: CartState | None, after: CartState | None) -> dict[str, Any] | None:
    if before is None or after is None:
        return None
    before_qty = sum(before.quantities)
    after_qty = sum(after.quantities)
    total_delta = (
        after.total_cents - before.total_cents
        if after.total_cents is not None and before.total_cents is not None else None)
    return {
        "total_delta_cents": total_delta,
        "quantity_delta": after_qty - before_qty,
        "changed": bool(total_delta) or after.quantities != before.quantities,
    }


def reset_cart(
    gate: Any,
    session: Any,
    *,
    run_id: str,
    target_id: str,
    approval: Any,
) -> bool:
    """Remove the current cart line through the observed /cart/remove form."""
    from runtime.safety.discovery_gate import DiscoveryRequest
    import urllib.parse

    base = str(getattr(gate, "base_origin", "") or "").rstrip("/")
    if not base:
        return False
    headers = dict(session.headers()) if session is not None else {}
    page = gate.dispatch(DiscoveryRequest(
        run_id=run_id, target_id=target_id, action_id="ACTION-PROBE-001",
        url=f"{base}/cart", method="GET", headers=headers, approval=approval,
        payload="cart-state",
    ))
    if session is not None:
        session.absorb(getattr(page, "headers", {}) or {})
    body = getattr(page, "body", "")
    body = body if isinstance(body, str) else ""
    cart_id = _CART_ID_RE.search(body)
    if cart_id is None:
        return True
    csrf = _CSRF_RE.search(body)
    if csrf is None:
        return False
    if session is not None:
        session.set_csrf(csrf.group(1))
    payload = urllib.parse.urlencode({
        "csrf_token": csrf.group(1), "cart_id": cart_id.group(1)}).encode("utf-8")
    form = {"csrf_token": csrf.group(1), "cart_id": cart_id.group(1)}
    response = gate.dispatch(DiscoveryRequest(
        run_id=run_id, target_id=target_id, action_id="ACTION-PROBE-001",
        url=f"{base}/cart/remove", method="POST", headers=headers,
        approval=approval, form=form, body=payload,
        content_type="application/x-www-form-urlencoded", payload="cart-reset",
    ))
    if session is not None:
        session.absorb(getattr(response, "headers", {}) or {})
    return getattr(response, "status_code", 0) in (200, 302, 303, 307)


def snapshot_fact(state: CartState | None, subject: str) -> dict[str, Any] | None:
    if state is None:
        return None
    return {
        "fact_type": "CONTROL",
        "subject": subject,
        "value": json.dumps(state.as_dict(), separators=(",", ":")),
        "confidence": 1.0,
    }
