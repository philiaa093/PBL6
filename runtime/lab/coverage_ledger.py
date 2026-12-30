"""Coverage ledger: endpoint x parameter x method x identity x family x payload.

A family is only exhausted after a bounded number of *distinct* payload shapes
have been evaluated, not after the first one. The payload fingerprint is what
separates "same test again" from "a new shape against the same input": SQL
injection is only ever proven by varying the shape, so a ledger that ignores
the payload turns the second, third and fourth honest attempts into duplicate
refusals.

Rules:

* The exact same fixture (all six dimensions) with a tested outcome is a
  duplicate and must not be re-dispatched.
* Distinct fingerprints on the same five surface dimensions share a family
  budget of ``MAX_ATTEMPTS_PER_FAMILY``.
* An entry with no fingerprint keeps the original single-shot behaviour, so
  actions that carry no payload cannot be replayed 5 times.
* Refusals and duplicates are recorded for visibility but do not consume the
  family budget: nothing was dispatched, so nothing was learned.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

MAX_ATTEMPTS_PER_FAMILY = 10

_TESTED = {"TESTED_NEGATIVE", "SIGNAL"}
_UNEXECUTED = {"COVERAGE_DUPLICATE", "COVERAGE_FAMILY_EXHAUSTED", "REFUSED", "CONTRACT_REJECTED"}


def payload_fingerprint(payload: Any) -> str:
    """Stable short fingerprint of a probe payload, or '' when there is none."""
    if payload is None:
        return ""
    if isinstance(payload, str):
        text = payload.strip()
    else:
        try:
            text = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).strip()
        except (TypeError, ValueError):
            text = str(payload).strip()
    if not text:
        return ""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class CoverageKey:
    endpoint: str
    parameter: str
    method: str
    identity: str
    family: str
    payload_fp: str = ""


@dataclass
class CoverageLedger:
    entries: dict[CoverageKey, dict[str, Any]] = field(default_factory=dict)
    max_attempts_per_family: int = MAX_ATTEMPTS_PER_FAMILY

    def record(
        self,
        *,
        endpoint: str,
        parameter: str,
        method: str,
        identity: str,
        family: str,
        outcome: str,
        payload_fp: str = "",
        executed: bool = True,
    ) -> bool:
        key = CoverageKey(
            endpoint, parameter, method.upper(), identity, family, payload_fp or "")
        entry = self.entries.setdefault(key, {"attempts": 0, "outcomes": []})
        if outcome and outcome not in entry["outcomes"]:
            entry["outcomes"].append(outcome)
        if not executed or not outcome or outcome in _UNEXECUTED:
            return False
        entry["attempts"] += 1
        return entry["attempts"] == 1

    def block_reason(
        self,
        *,
        endpoint: str,
        parameter: str,
        method: str,
        identity: str,
        family: str,
        payload_fp: str = "",
        max_attempts_per_family: int | None = None,
    ) -> str | None:
        """Why a fixture may not run, or None when it may.

        ``COVERAGE_DUPLICATE`` is the exact fixture already tested: repeating it
        teaches nothing. ``COVERAGE_FAMILY_EXHAUSTED`` is a new shape on a
        surface whose family budget is spent: a different failure the planner
        should answer by choosing another surface, not by replaying this one.
        """
        key = CoverageKey(
            endpoint, parameter, method.upper(), identity, family, payload_fp or "")
        entry = self.entries.get(key)
        if entry and _TESTED.intersection(entry["outcomes"]):
            return "COVERAGE_DUPLICATE"
        if not payload_fp:
            return None
        budget = (
            self.max_attempts_per_family
            if max_attempts_per_family is None
            else max_attempts_per_family
        )
        if self._family_attempts(endpoint, parameter, method, identity, family) >= budget:
            return "COVERAGE_FAMILY_EXHAUSTED"
        return None

    def has_tested(
        self,
        *,
        endpoint: str,
        parameter: str,
        method: str,
        identity: str,
        family: str,
        payload_fp: str = "",
        max_attempts_per_family: int | None = None,
    ) -> bool:
        return self.block_reason(
            endpoint=endpoint, parameter=parameter, method=method,
            identity=identity, family=family, payload_fp=payload_fp,
            max_attempts_per_family=max_attempts_per_family,
        ) is not None

    def _family_attempts(self, endpoint: str, parameter: str,
                         method: str, identity: str, family: str) -> int:
        surface = (endpoint, parameter, method.upper(), identity, family)
        return sum(
            entry["attempts"]
            for key, entry in self.entries.items()
            if (key.endpoint, key.parameter, key.method,
                key.identity, key.family) == surface
        )

    def summary(self) -> list[dict[str, Any]]:
        return [
            {
                "endpoint": key.endpoint,
                "parameter": key.parameter,
                "method": key.method,
                "identity": key.identity,
                "family": key.family,
                "payload_fp": key.payload_fp,
                "attempts": entry["attempts"],
                "outcomes": list(entry["outcomes"]),
            }
            for key, entry in self.entries.items()
        ]
