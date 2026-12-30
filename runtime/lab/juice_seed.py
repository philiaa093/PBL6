"""Bounded target seed for the Juice Shop SPA.

The HTML crawler sees only the Angular shell, so the platform registers the
observed public API surface as contracts. No operator credentials and no hidden
routes are invented: the surface is what the shipped bundle literal-strings and
the documented public API expose.

Two sources, both recorded in the phase artifact:

* ``bundle`` — literal ``/rest/*`` and ``/api/*`` strings harvested from
  ``/main.js`` through the safety gate. The gate bounds each response, so a
  truncated read is recorded as truncated rather than silently completing the
  picture.
* ``documented`` — public endpoints that exist in the shipped bundle but sit
  past the read boundary (the bundle is >1 MB). Kept as data with provenance so
  a later widening of the read budget shrinks this list instead of changing it.

Login is opt-in and off by default: a cold-start run has no authenticated
approval, so the seed must not create one behind the operator's back. When the
caller passes ``allow_login`` and the environment supplies credentials, the
seed performs one bounded login, adopts the session cookie and publishes the
identity to the coverage ledger through ``gate.session_context``.
"""
from __future__ import annotations

import json
import os
import re
import uuid
from typing import Any

from runtime.discovery.discovery_engine import InventoryItem

_BUNDLE_PATH = "/main.js"
_ROUTE_RE = re.compile(r"""[`'"](?P<path>/(?:rest|api)/[A-Za-z0-9_./-]+)[`'"]""")

_DOCUMENTED = (
    # Public product surface.
    {"path": "/rest/products/search", "method": "GET", "query": "?q=test", "parameter": "q"},
    # Redirect helper: observed GET input for the bounded open-redirect check.
    {"path": "/redirect", "method": "GET", "query": "?to=profile", "parameter": "to"},
    {"path": "/api/Products", "method": "GET"},
    {"path": "/api/Challenges", "method": "GET"},
    {"path": "/api/Quantitys", "method": "GET"},
    # Basket and reviews are addressed per object in the shipped SPA.
    {"path": "/api/BasketItems", "method": "GET"},
    {"path": "/rest/basket/1", "method": "GET"},
    {"path": "/rest/products/1/reviews", "method": "GET"},
    # Registration and feedback are public POST contracts.
    {
        "path": "/rest/user/login",
        "method": "POST",
        "enctype": "application/json",
        "inputs": [
            {"name": "email", "type": "email", "value": "user@example.invalid"},
            {"name": "password", "type": "password", "value": "test"},
        ],
    },
    {
        "path": "/api/Users",
        "method": "POST",
        "enctype": "application/json",
        "inputs": [
            {"name": "email", "type": "email", "value": "seed@example.invalid"},
            {"name": "password", "type": "password", "value": "test"},
            {"name": "securityQuestion", "type": "text", "value": ""},
            {"name": "securityAnswer", "type": "text", "value": ""},
        ],
    },
    {
        "path": "/api/Feedbacks",
        "method": "POST",
        "enctype": "application/json",
        "inputs": [
            {"name": "comment", "type": "text", "value": "seed"},
            {"name": "rating", "type": "number", "value": "1"},
        ],
    },
)


def _utc_now_iso() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _entry_for(path: str) -> dict[str, Any]:
    for entry in _DOCUMENTED:
        if entry["path"] == path:
            return entry
    return {"path": path, "method": "GET"}


def harvest_bundle_routes(
    gate: Any,
    origin: str,
    approval: Any,
    run_id: str,
    target_id: str,
) -> dict[str, Any] | None:
    """Read the Angular bundle through the gate and harvest API path literals.

    Returns ``None`` when the gate cannot dispatch at all (unit fakes). The call
    is a read-only GET under an allowlisted recon action; nothing is mutated.
    """
    if not hasattr(gate, "dispatch"):
        return None
    from runtime.safety.discovery_gate import DiscoveryRequest

    request = DiscoveryRequest(
        run_id=run_id,
        target_id=target_id,
        action_id="ACTION-RECON-002",
        url=f"{origin.rstrip('/')}{_BUNDLE_PATH}",
        method="GET",
        headers={},
        approval=approval,
    )
    response = gate.dispatch(request)
    status = getattr(response, "status_code", 0)
    body = getattr(response, "body", "") or ""
    if not isinstance(body, str) or status != 200:
        return {"status": status, "routes": [], "bytes": 0,
                "truncated": bool(getattr(response, "truncated", False))}
    routes = sorted({match.group("path") for match in _ROUTE_RE.finditer(body)})
    return {
        "status": status,
        "routes": routes,
        "bytes": len(body),
        "truncated": bool(getattr(response, "truncated", False)),
    }


def _seed_entries() -> list[dict[str, Any]]:
    return list(_DOCUMENTED)


def _observe_get(gate: Any, origin: str, approval: Any, run_id: str,
                 target_id: str, entry: dict[str, Any]) -> int:
    """One read-only GET so the item carries a real status, not an assumption."""
    if not hasattr(gate, "dispatch"):
        return 0
    from runtime.safety.discovery_gate import DiscoveryRequest

    path = entry["path"] + entry.get("query", "")
    request = DiscoveryRequest(
        run_id=run_id,
        target_id=target_id,
        action_id="ACTION-RECON-002",
        url=f"{origin.rstrip('/')}{path}",
        method="GET",
        headers={},
        approval=approval,
    )
    response = gate.dispatch(request)
    if getattr(response, "outcome", "") == "DENIED":
        return 0
    return int(getattr(response, "status_code", 0) or 0)


def _merge(bundle: list[str]) -> list[str]:
    seen = [entry["path"] for entry in _DOCUMENTED]
    merged = list(seen)
    for path in bundle:
        if path not in merged:
            merged.append(path)
    return merged


def seed_juice_surface(
    runner: Any,
    gate: Any,
    approval: Any,
    origin: str,
    recorder: Any,
    run_id: str,
    target_id: str,
    *,
    allow_login: bool = False,
    allow_secondary_identity: bool = False,
    auth_action_id: str = "ACTION-PROBE-001",
) -> dict[str, Any] | None:
    """Register the public Juice Shop API surface without dispatching probes."""
    origin = str(origin or "").rstrip("/")
    if not origin:
        return None

    discovery = harvest_bundle_routes(gate, origin, approval, run_id, target_id) or {
        "status": 0, "routes": [], "bytes": 0, "truncated": False}
    bundle_routes = list(discovery["routes"])
    entries = [_entry_for(path) for path in _merge(bundle_routes)]

    observed: list[dict[str, Any]] = []
    statuses: dict[str, int] = {}
    for entry in entries:
        if entry["method"] == "GET":
            status = _observe_get(gate, origin, approval, run_id, target_id, entry)
            statuses[entry["path"]] = status
            observed.append({"path": entry["path"], "status": status, "contract_only": False})
        else:
            statuses[entry["path"]] = 0
            observed.append({"path": entry["path"], "status": None, "contract_only": True})

    # A status code from a dispatched GET is proof that an HTTP service answered.
    # Publish exactly one SERVICE fact per origin, grounded in the first path that
    # answered, so service_observed reflects an observation rather than a guess.
    service_grounding = next(
        ((path, code) for path, code in statuses.items() if code), None)

    artifact = recorder.persist_phase_artifact("juice_surface_seed", {
        "run_id": run_id,
        "target_id": target_id,
        "origin": origin,
        "endpoints": [entry["path"] for entry in entries],
        "observed": observed,
        "service_fact": (
            {"subject": target_id, "value": "HTTP",
             "grounded_by": service_grounding[0],
             "http_status": service_grounding[1]}
            if service_grounding else None),
        "bundle_read": {
            "status": discovery["status"],
            "bytes": discovery["bytes"],
            "truncated": discovery["truncated"],
            "routes": len(bundle_routes),
        },
        "status": "SEEDED",
    })
    facts: list[dict[str, Any]] = []
    if service_grounding is not None:
        facts.append({
            "fact_id": f"FACT-JUICE-SVC-{uuid.uuid4().hex[:8]}",
            "fact_type": "SERVICE",
            "subject": target_id,
            "value": "HTTP",
            "confidence": 1.0,
        })
    for entry in entries:
        path = entry["path"]
        method = entry["method"]
        forms: list[dict[str, Any]] = []
        if entry.get("inputs"):
            forms = [{
                "action": path,
                "method": method,
                "enctype": entry.get("enctype", "application/json"),
                "source_url": f"{origin}{path}",
                "session_id": None,
                "inputs": entry["inputs"],
            }]
        try:
            runner.inventory.record_item(InventoryItem(
                canonical_url=f"{origin}{path}{entry.get('query', '')}",
                path=f"{path}{entry.get('query', '')}",
                method=method,
                source_observation_id=f"OBS-JUICE-{uuid.uuid4().hex[:8]}",
                parent_url=None,
                depth=0,
                status_code=statuses.get(path, 0),
                content_type=("application/json" if method == "GET" else entry.get("enctype", "application/json")),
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
        facts.append({
            "fact_id": f"FACT-JUICE-EP-{uuid.uuid4().hex[:8]}",
            "fact_type": "ENDPOINT",
            "subject": target_id,
            "value": path,
            "confidence": 0.9,
        })
        if entry.get("parameter"):
            facts.append({
                "fact_id": f"FACT-JUICE-PARAM-{uuid.uuid4().hex[:8]}",
                "fact_type": "PARAMETER",
                "subject": path,
                "value": entry["parameter"],
                "confidence": 0.8,
            })
        if entry.get("inputs"):
            for field in entry["inputs"]:
                facts.append({
                    "fact_id": f"FACT-JUICE-PARAM-{uuid.uuid4().hex[:8]}",
                    "fact_type": "PARAMETER",
                    "subject": path,
                    "value": field["name"],
                    "confidence": 0.8,
                })
    observation = {
        "observation_id": f"OBS-JUICE-{uuid.uuid4().hex[:8]}",
        "run_id": run_id,
        "action_id": "ACTION-RECON-002",
        "timestamp_utc": _utc_now_iso(),
        "outcome": "SUCCESS",
        "new_facts": facts,
        "evidence_refs": [artifact["evidence_id"]],
        "source_kind": "EXECUTOR",
    }
    runner._ingest_and_update_visibility(observation)
    runner.evidence_refs.append(artifact["evidence_id"])

    login_action = auth_action_id if allow_secondary_identity else "ACTION-PROBE-001"
    session = login_juice_session(
        runner, gate, approval, origin, recorder, run_id, target_id,
        allow_login=bool(allow_login or allow_secondary_identity),
        action_id=login_action)
    authenticated_surface = None
    secondary = None
    if isinstance(session, dict) and session.get("status") == "AUTHENTICATED":
        if allow_secondary_identity:
            secondary = register_secondary_juice_identity(
                runner, gate, approval, origin, recorder, run_id, target_id,
                action_id=auth_action_id)
        authenticated_surface = seed_authenticated_surface(
            runner, gate, approval, origin, recorder, run_id, target_id,
            getattr(gate, "session_context", None), session.get("basket_id"))
    return {
        "status": "SEEDED",
        "endpoints": len(entries),
        "bundle_routes": len(bundle_routes),
        "session": session,
        "secondary": secondary,
        "authenticated_surface": authenticated_surface,
    }


def login_juice_session(
    runner: Any,
    gate: Any,
    approval: Any,
    origin: str,
    recorder: Any,
    run_id: str,
    target_id: str,
    *,
    allow_login: bool,
    identity: str = "seed:user",
    action_id: str = "ACTION-PROBE-001",
    artifact_name: str = "juice_session",
    session_slot: str = "primary",
    email: str | None = None,
    password: str | None = None,
    session: Any = None,
) -> dict[str, Any]:
    """One bounded login that publishes an identity to the coverage ledger.

    Disabled unless the caller approved authenticated state and the operator
    supplied credentials in the environment (or generated in memory for a
    disposable secondary identity). No credential value is written to evidence;
    only the identity label and the fact that a cookie was adopted.
    """
    if email is None:
        email = os.environ.get("JUICE_SEED_EMAIL", "").strip()
    if password is None:
        password = os.environ.get("JUICE_SEED_PASSWORD", "")
    if not allow_login:
        return {"status": "SKIPPED", "reason": "AUTHENTICATED_SCOPE_NOT_APPROVED"}
    if not email or not password:
        return {"status": "SKIPPED", "reason": "NO_SEED_CREDENTIALS_IN_ENVIRONMENT"}
    if not hasattr(gate, "dispatch"):
        return {"status": "SKIPPED", "reason": "GATE_CANNOT_DISPATCH"}

    from runtime.lab.session_context import SessionContext
    from runtime.safety.discovery_gate import DiscoveryRequest
    from runtime.lab.http_executor import HttpExecutor

    if session is None:
        session = SessionContext(
            session_id=f"SES-JUICE-{uuid.uuid4().hex[:6]}",
            identity=identity,
            cookie_names=("token", "session"),
        )
    body = json.dumps({"email": email, "password": password}).encode("utf-8")
    request = DiscoveryRequest(
        run_id=run_id,
        target_id=target_id,
        action_id=action_id,
        url=f"{origin.rstrip('/')}/rest/user/login",
        method="POST",
        form={"email": email, "password": password},
        headers={"Content-Type": "application/json"},
        approval=approval,
        payload=("login" if action_id == "ACTION-PROBE-001" else None),
        body=body,
        content_type="application/json",
    )
    response = HttpExecutor(gate, session).send(request)
    status = getattr(response, "status_code", 0)
    adopted = bool(session.cookie)
    basket_id = None
    if status == 200:
        # The lab gateway can drop Set-Cookie; the typed response still carries
        # the JWT and the basket id. Adopt the token into the repr-hidden fields
        # whether or not a cookie already arrived.
        try:
            body_json = json.loads(getattr(response, "body", "") or "{}")
        except (TypeError, ValueError):
            body_json = {}
        auth = body_json.get("authentication") if isinstance(body_json, dict) else None
        auth = auth if isinstance(auth, dict) else {}
        token = auth.get("token")
        basket_id = auth.get("bid")
        if isinstance(token, str) and token:
            session.set_bearer(token)
            adopted = session.set_cookie(f"token={token}") or adopted
    payload = {
        "run_id": run_id,
        "target_id": target_id,
        "status": "AUTHENTICATED" if status == 200 and adopted else "LOGIN_FAILED",
        "http_status": status,
        "identity": session.identity,
        "session_id": session.session_id,
        "cookie_adopted": adopted,
    }
    artifact = recorder.persist_phase_artifact(artifact_name, payload)
    runner.evidence_refs.append(artifact["evidence_id"])
    if payload["status"] != "AUTHENTICATED":
        return {"status": payload["status"], "http_status": status}
    if session_slot == "primary":
        gate.session_context = session
    else:
        gate.secondary_session_context = session
    return {
        "status": "AUTHENTICATED",
        "identity": session.identity,
        "session_id": session.session_id,
        "basket_id": basket_id,
    }


def register_secondary_juice_identity(
    runner: Any,
    gate: Any,
    approval: Any,
    origin: str,
    recorder: Any,
    run_id: str,
    target_id: str,
    *,
    action_id: str = "ACTION-AUTH-002",
) -> dict[str, Any]:
    """Register and log in one disposable secondary identity, in memory only.

    Runs only when the live scope carries ``approve_secondary_identity``. The
    generated email/password never enter evidence; the registration artifact
    stores only status, identity label and session id.
    """
    if not hasattr(gate, "dispatch"):
        return {"status": "SKIPPED", "reason": "GATE_CANNOT_DISPATCH"}
    from runtime.lab.http_executor import HttpExecutor
    from runtime.lab.session_context import SessionContext
    from runtime.safety.discovery_gate import DiscoveryRequest

    origin = str(origin or "").rstrip("/")
    email = f"pbl6.secondary.{uuid.uuid4().hex[:10]}@example.com"
    password = f"Pbl6!{uuid.uuid4().hex[:12]}"
    session = SessionContext(
        session_id=f"SES-JUICE-SEC-{uuid.uuid4().hex[:6]}",
        identity="seed:secondary",
        cookie_names=("token", "session"),
    )
    body = json.dumps({
        "email": email, "password": password, "passwordRepeat": password,
    }).encode("utf-8")
    request = DiscoveryRequest(
        run_id=run_id,
        target_id=target_id,
        action_id=action_id,
        url=f"{origin}/api/Users",
        method="POST",
        form={"email": email, "password": password, "passwordRepeat": password},
        headers={"Content-Type": "application/json"},
        approval=approval,
        body=body,
        content_type="application/json",
    )
    response = HttpExecutor(gate, session).send(request)
    status = getattr(response, "status_code", 0)
    registration = {
        "run_id": run_id,
        "target_id": target_id,
        "action_id": action_id,
        "status": "REGISTERED" if status in (200, 201) else "REGISTRATION_FAILED",
        "http_status": status,
        "identity": "seed:secondary",
        "session_id": session.session_id,
    }
    artifact = recorder.persist_phase_artifact("juice_secondary_registration", registration)
    runner.evidence_refs.append(artifact["evidence_id"])
    if registration["status"] != "REGISTERED":
        return {"status": "REGISTRATION_FAILED", "http_status": status}
    return login_juice_session(
        runner, gate, approval, origin, recorder, run_id, target_id,
        allow_login=True,
        identity="seed:secondary",
        action_id=action_id,
        artifact_name="juice_secondary_session",
        session_slot="secondary",
        email=email,
        password=password,
        session=session,
    )


def seed_authenticated_surface(
    runner: Any,
    gate: Any,
    approval: Any,
    origin: str,
    recorder: Any,
    run_id: str,
    target_id: str,
    session: Any,
    basket_id: Any,
) -> dict[str, Any]:
    """Observe the post-login surface: basket, orders and the user list.

    Read-only GETs through the same gate and session. The identity that owns
    the session is already published to the ledger; this function adds the
    endpoints that only exist for an authenticated principal, each carrying the
    status the lab actually returned.
    """
    if session is None or not hasattr(gate, "dispatch"):
        return {"status": "SKIPPED", "reason": "NO_SESSION_OR_GATE"}
    from runtime.lab.http_executor import HttpExecutor
    from runtime.safety.discovery_gate import DiscoveryRequest

    origin = origin.rstrip("/")
    executor = HttpExecutor(gate, session)
    observed: list[dict[str, Any]] = []
    facts: list[dict[str, Any]] = []

    def fetch(path: str) -> tuple[int, str]:
        request = DiscoveryRequest(
            run_id=run_id, target_id=target_id, action_id="ACTION-RECON-002",
            url=f"{origin}{path}", method="GET", headers={}, approval=approval)
        response = executor.send(request)
        status = int(getattr(response, "status_code", 0) or 0)
        observed.append({"path": path, "status": status})
        return status, getattr(response, "body", "") or ""

    whoami_status, whoami_body = fetch("/rest/user/whoami")
    facts.append({
        "fact_id": f"FACT-JUICE-AUTH-EP-{uuid.uuid4().hex[:8]}",
        "fact_type": "ENDPOINT",
        "subject": target_id,
        "value": "/rest/user/whoami",
        "confidence": 0.9,
    })
    user_id = None
    if whoami_status == 200:
        try:
            user = (json.loads(whoami_body) or {}).get("user") or {}
            if isinstance(user, dict) and user.get("id") is not None:
                user_id = int(user["id"])
        except (TypeError, ValueError):
            user_id = None

    surface: list[tuple[str, str | None]] = []
    has_secondary = getattr(gate, "secondary_session_context", None) is not None
    if basket_id is not None:
        surface.append((f"/rest/basket/{basket_id}", "bid" if has_secondary else None))
        surface.append((f"/api/BasketItems?basketId={basket_id}", "basketId"))
    surface.append(("/api/Users", None))
    surface.append(("/rest/order-history", None))
    if user_id is not None:
        surface.append((f"/rest/user/authentication-details/{user_id}", None))

    for path, parameter in surface:
        status, _ = fetch(path)
        base = path.split("?", 1)[0]
        try:
            runner.inventory.record_item(InventoryItem(
                canonical_url=f"{origin}{path}",
                path=path,
                method="GET",
                source_observation_id=f"OBS-JUICE-AUTH-{uuid.uuid4().hex[:8]}",
                parent_url=None,
                depth=0,
                status_code=status,
                content_type="application/json",
                body_bytes=0,
                truncated=False,
                forms=[],
                links_found=[],
                redirect_to=None,
                discovered_at_utc=_utc_now_iso(),
                redacted=True,
            ))
        except Exception:
            pass
        facts.append({
            "fact_id": f"FACT-JUICE-AUTH-EP-{uuid.uuid4().hex[:8]}",
            "fact_type": "ENDPOINT",
            "subject": target_id,
            "value": base,
            "confidence": 0.9,
        })
        if parameter:
            facts.append({
                "fact_id": f"FACT-JUICE-AUTH-PARAM-{uuid.uuid4().hex[:8]}",
                "fact_type": "PARAMETER",
                "subject": base,
                "value": parameter,
                "confidence": 0.8,
            })

    # Publish opaque ACTIVE session facts (no cookies/tokens) so precondition
    # evaluation (e.g. ACTION-WEB-005 require_active_session) sees the live
    # authenticated sessions in both RULE and LLM modes.
    for ctx in (session, getattr(gate, "secondary_session_context", None)):
        sid = getattr(ctx, "session_id", None)
        if isinstance(sid, str) and sid:
            facts.append({
                "fact_id": f"FACT-JUICE-SESSION-{uuid.uuid4().hex[:8]}",
                "fact_type": "SESSION",
                "subject": target_id,
                "value": {
                    "session_id": sid,
                    "target_id": target_id,
                    "access_level": "USER",
                    "state": "ACTIVE",
                },
                "confidence": 1.0,
            })

    artifact = recorder.persist_phase_artifact("juice_authenticated_surface", {
        "run_id": run_id,
        "target_id": target_id,
        "origin": origin,
        "basket_id": basket_id,
        "user_id": user_id,
        "endpoints": ["/rest/user/whoami"] + [path for path, _ in surface],
        "observed": observed,
        "status": "SEEDED",
    })
    observation = {
        "observation_id": f"OBS-JUICE-AUTH-{uuid.uuid4().hex[:8]}",
        "run_id": run_id,
        "action_id": "ACTION-RECON-002",
        "timestamp_utc": _utc_now_iso(),
        "outcome": "SUCCESS",
        "new_facts": facts,
        "evidence_refs": [artifact["evidence_id"]],
        "source_kind": "EXECUTOR",
    }
    runner._ingest_and_update_visibility(observation)
    runner.evidence_refs.append(artifact["evidence_id"])
    return {
        "status": "SEEDED",
        "endpoints": 1 + len(surface),
        "user_id": user_id,
        "observed_ok": sum(1 for row in observed if row["status"] == 200),
    }
