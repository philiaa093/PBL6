"""In-memory session kernel for bounded lab verification.

A session owns its cookie, CSRF token, refresh URL and identity. Inventory
forms carry the ``session_id`` they were observed under; the executor refuses
to pair a form with a different session before any network dispatch. Secrets
never enter evidence and are excluded from ``repr``.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any


def _set_cookie(headers: Any, names: tuple[str, ...] = ("session",)) -> str | None:
    if not isinstance(headers, dict):
        return None
    prefixes = tuple(f"{name.lower()}=" for name in names)
    for key, value in headers.items():
        if str(key).lower() != "set-cookie" or not value:
            continue
        cookie = str(value).split(";", 1)[0].strip()
        if cookie.lower().startswith(prefixes):
            return cookie
    return None


@dataclass
class SessionContext:
    session_id: str
    identity: str = "anonymous"
    csrf_url: str | None = None
    ttl_s: float = 3600.0
    state_oracle: bool = False
    cookie_names: tuple[str, ...] = ("session",)
    issued_at: float = field(default_factory=time.monotonic)
    _cookie: str | None = field(default=None, repr=False)
    _csrf_token: str | None = field(default=None, repr=False)
    _bearer: str | None = field(default=None, repr=False)

    @property
    def cookie(self) -> str | None:
        return self._cookie

    @property
    def csrf_token(self) -> str | None:
        return self._csrf_token

    @property
    def bearer(self) -> str | None:
        return self._bearer

    def headers(self) -> dict[str, str]:
        headers: dict[str, str] = {}
        if self._cookie:
            headers["Cookie"] = self._cookie
        if self._bearer:
            headers["Authorization"] = f"Bearer {self._bearer}"
        return headers

    def is_expired(self, now: float | None = None) -> bool:
        return (now if now is not None else time.monotonic()) - self.issued_at > self.ttl_s

    def bind_form(self, form: dict[str, Any] | None) -> bool:
        """True when the form was observed under this session (or carries no id)."""
        if not isinstance(form, dict):
            return False
        observed = form.get("session_id")
        return not observed or observed == self.session_id

    def absorb(self, headers: Any) -> bool:
        """Adopt a rotated session cookie from response headers."""
        cookie = _set_cookie(headers, self.cookie_names)
        if cookie is None or cookie == self._cookie:
            return False
        self._cookie = cookie
        self.issued_at = time.monotonic()
        return True

    def set_cookie(self, cookie: str) -> bool:
        """Adopt a cookie the transport could not carry in Set-Cookie.

        Some lab gateways forward the body but drop response headers. Callers
        may pass ``name=value`` from a typed login response instead; the value
        stays in the same repr-hidden field.
        """
        value = str(cookie or "").strip()
        if not value or value == self._cookie:
            return False
        self._cookie = value
        self.issued_at = time.monotonic()
        return True

    def set_bearer(self, token: str | None) -> bool:
        """Adopt a bearer token from a typed login response (repr-hidden)."""
        value = str(token or "").strip()
        if not value or value == self._bearer:
            return False
        self._bearer = value
        self.issued_at = time.monotonic()
        return True

    def set_csrf(self, token: str | None) -> None:
        self._csrf_token = token or None

    def redacted(self) -> dict[str, Any]:
        """Safe projection for events; never includes cookie or token values."""
        return {
            "session_id": self.session_id,
            "identity": self.identity,
            "has_cookie": bool(self._cookie),
            "has_csrf_token": bool(self._csrf_token),
            "csrf_url": self.csrf_url,
            "expired": self.is_expired(),
        }
