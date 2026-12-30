"""Outcome taxonomy for bounded verification requests.

The planner must never interpret raw HTTP. It sees one of these outcomes:
``AUTH_REQUIRED``, ``INPUT_REJECTED``, ``NOT_FOUND``, ``RATE_LIMITED``,
``TESTED_NEGATIVE`` or ``SIGNAL``. Only the last two mean the input was
actually evaluated; the rest are pre-handler conditions and must not become
findings.
"""
from __future__ import annotations

from enum import Enum
from typing import Any


class ProbeOutcome(str, Enum):
    AUTH_REQUIRED = "AUTH_REQUIRED"
    INPUT_REJECTED = "INPUT_REJECTED"
    CONTRACT_REJECTED = "CONTRACT_REJECTED"
    NOT_FOUND = "NOT_FOUND"
    RATE_LIMITED = "RATE_LIMITED"
    TESTED_NEGATIVE = "TESTED_NEGATIVE"
    SIGNAL = "SIGNAL"
    INCONCLUSIVE = "INCONCLUSIVE"


_AUTH_MARKERS = (
    "not authorized",
    "unauthorized",
    "authentication required",
    "login required",
    "invalid csrf",
    "forbidden",
)

_INPUT_MARKERS = (
    "invalid request",
    "validation error",
    "bad request",
    "invalid value",
    "malformed",
    "invalid input",
)


def _body_text(response: Any) -> str:
    body = getattr(response, "body", "")
    return body.lower() if isinstance(body, str) else ""


def classify_precondition(response: Any) -> tuple[ProbeOutcome | None, str | None]:
    """Classify a response that failed before the input handler ran.

    Returns ``(outcome, detail)``. ``(None, None)`` means the response reached
    the handler and the caller may run the payload/control comparison.
    """
    status = getattr(response, "status_code", 0)
    text = _body_text(response)

    if status in (401, 403) or any(marker in text for marker in _AUTH_MARKERS):
        return ProbeOutcome.AUTH_REQUIRED, f"HTTP {status}"
    if status == 429:
        return ProbeOutcome.RATE_LIMITED, f"HTTP {status}"
    if status == 404:
        return ProbeOutcome.NOT_FOUND, f"HTTP {status}"
    if status in (400, 422) or any(marker in text for marker in _INPUT_MARKERS):
        return ProbeOutcome.INPUT_REJECTED, f"HTTP {status}"
    return None, None


def classify_differential(*, impact_observed: bool, signal_observed: bool) -> ProbeOutcome:
    """Classify a completed payload/control pair."""
    if impact_observed or signal_observed:
        return ProbeOutcome.SIGNAL
    return ProbeOutcome.TESTED_NEGATIVE


def is_precondition(outcome: ProbeOutcome | None) -> bool:
    return outcome in {
        ProbeOutcome.AUTH_REQUIRED,
        ProbeOutcome.INPUT_REJECTED,
        ProbeOutcome.CONTRACT_REJECTED,
        ProbeOutcome.NOT_FOUND,
        ProbeOutcome.RATE_LIMITED,
    }


def allows_finding(outcome: ProbeOutcome | None) -> bool:
    """Only an evaluated input may produce a verification finding."""
    return outcome in {ProbeOutcome.TESTED_NEGATIVE, ProbeOutcome.SIGNAL}
