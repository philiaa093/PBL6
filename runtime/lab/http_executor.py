"""HTTP transport owned by the platform, not the planner.

``HttpExecutor`` injects session state, absorbs rotated cookies, and refreshes
the CSRF token through the same safety gate. The planner only receives typed
outcomes; it never builds Cookie headers or form tokens itself.
"""
from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

from runtime.lab.session_context import SessionContext

if TYPE_CHECKING:  # Typing only; the gate imports no executor at runtime.
    from runtime.safety.discovery_gate import ApprovalToken, CentralizedSafetyGate

_CSRF_RE = re.compile(
    r'name=["\']csrf_token["\'][^>]*value=["\']([a-f0-9]{64})', re.IGNORECASE)


def extract_csrf_token(body: str) -> str | None:
    match = _CSRF_RE.search(body or "")
    return match.group(1) if match else None


class HttpExecutor:
    """Session-aware wrapper around ``gate.dispatch``."""

    def __init__(
        self,
        gate: "CentralizedSafetyGate",
        session: SessionContext | None = None,
        *,
        recorder: Any | None = None,
    ) -> None:
        self.gate = gate
        self.session = session
        self.recorder = recorder

    def send(self, request: Any) -> Any:
        if self.session is not None:
            merged = dict(self.session.headers())
            merged.update(dict(getattr(request, "headers", {}) or {}))
            request.headers = merged
        response = self.gate.dispatch(request)
        if self.session is not None:
            self.session.absorb(getattr(response, "headers", {}) or {})
        return response

    def refresh_csrf(
        self,
        *,
        run_id: str,
        target_id: str,
        approval: "ApprovalToken | None",
    ) -> bool:
        """Refresh the CSRF token from the session's observed form URL.

        Uses the same action and approval so the gate policy is unchanged.
        """
        from runtime.safety.discovery_gate import DiscoveryRequest

        session = self.session
        if session is None or not session.csrf_url:
            return False
        request = DiscoveryRequest(
            run_id=run_id,
            target_id=target_id,
            action_id="ACTION-PROBE-001",
            url=session.csrf_url,
            method="GET",
            headers=session.headers(),
            approval=approval,
        )
        response = self.gate.dispatch(request)
        session.absorb(getattr(response, "headers", {}) or {})
        token = extract_csrf_token(getattr(response, "body", "") or "")
        if token is None:
            return False
        session.set_csrf(token)
        return True
