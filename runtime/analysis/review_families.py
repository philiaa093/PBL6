"""Decision-layer review for bounded web verification families.

This module measures nothing. Each executor measures once and records two
structural booleans; this layer re-applies the evidence rules to the claim and
is allowed to weaken it, never to strengthen it.

Independence is decision-layer only: the labels below are not trusted, but the
booleans still come from the executor because raw response bodies are never
persisted.
"""
from __future__ import annotations

RESOLVED = frozenset({"NEGATIVE", "VERIFIED_IN_LAB", "IMPACT_PROVEN"})
CLAIMS = frozenset({"NEGATIVE", "SIGNAL", "VERIFIED_IN_LAB", "IMPACT_PROVEN",
                    "INCONCLUSIVE", "REFUSED"})

FAMILIES = {
    "ACTION-WEB-001": "SQLI_DIFFERENTIAL",
    "ACTION-WEB-002": "REFLECTION_ENCODING",
    "ACTION-WEB-003": "PATH_FIXTURE",
    "ACTION-WEB-004": "REDIRECT_LOCATION",
    "ACTION-WEB-005": "OBJECT_AUTHORIZATION",
}

PROBE_ACTION = "ACTION-PROBE-001"
IMPACT_CHECKS = {"SQLI": "SQLI_IMPACT", "PATH": "PATH_IMPACT", "XSS": "XSS_IMPACT"}
_HEX_DIGITS = frozenset("0123456789abcdef")


def _guard_record(artifact):
    """Return the executor's guard_inputs mapping, or None when unusable."""
    if not isinstance(artifact, dict):
        return None
    record = artifact.get("guard_inputs")
    return record if isinstance(record, dict) else None


def check_for(action_id: str, artifact=None) -> str | None:
    """Resolve the check family for an action.

    Legacy web actions are fixed by action id. The free-form probe carries its
    family in the detector's guard inputs, so the artifact is required; an
    unknown or missing family supports no review and fails closed.
    """
    if action_id == PROBE_ACTION:
        record = _guard_record(artifact)
        family = record.get("check_family") if record is not None else None
        if not isinstance(family, str):
            return None
        return IMPACT_CHECKS.get(family.strip().upper())
    return FAMILIES.get(action_id)


def _tri(value):
    """Strict three-state boolean. Anything else is unusable evidence."""
    if value is True:
        return True
    if value is False:
        return False
    return None


def derive(artifact):
    """Extract the executor's structural booleans.

    Missing, malformed or non-boolean input fails closed: an unverifiable claim
    is treated as incomplete control, which can only weaken the conclusion.
    """
    if not isinstance(artifact, dict):
        return False, False, None
    record = artifact.get("guard_inputs")
    if not isinstance(record, dict):
        return False, False, None
    control = _tri(record.get("control_complete"))
    signal = _tri(record.get("signal_observed"))
    if control is None or signal is None:
        return False, False, None
    return control, signal, record


def derive_impact(artifact) -> tuple[bool, bool]:
    """Extract ``(impact_observed, sentinel_match)``; missing input is False.

    The two booleans come from the impact detector. A failed-closed read can
    only weaken the verdict, never manufacture impact.
    """
    record = _guard_record(artifact)
    if record is None:
        return False, False
    impact = _tri(record.get("impact_observed"))
    sentinel = _tri(record.get("sentinel_match"))
    if impact is None or sentinel is None:
        return False, False
    return impact, sentinel


def _sha256(value):
    """Accept only a lowercase sha256 hex digest; anything else is absent."""
    if isinstance(value, str) and len(value) == 64 and set(value) <= _HEX_DIGITS:
        return value
    return None


def decide(claimed: str, control_complete: bool, signal_observed: bool,
           impact_observed: bool = False, sentinel_match: bool = False) -> str:
    """Strictly weakening lattice.

    Properties, each independently tested:
      P1  VERIFIED_IN_LAB out only when a signal was seen.
      P2  An unresolved claim never comes out resolved.
      P3  No usable control means no conclusion, whatever the claim.
      P4  No promotion of any kind: a stronger output than the claim is never
          produced. A claim that contradicts its own structural signal is an
          inconsistent executor, and inconsistency is resolved as INCONCLUSIVE.
      P5  IMPACT_PROVEN out only when the claim is IMPACT_PROVEN and the
          control is complete, a signal was observed and the detector reports
          impact. The sentinel is optional: differential evidence (error or row
          difference after reflection is removed) is decisive on its own.
          An impact claim without any observed impact falls back to
          VERIFIED_IN_LAB.
    """
    if claimed not in CLAIMS:
        return "INCONCLUSIVE"
    if claimed == "REFUSED":
        # A refusal happened before any dispatch; it proves nothing new and
        # must not be reframed as a measurement.
        return "REFUSED"
    if not control_complete:
        return "INCONCLUSIVE"
    if claimed == "IMPACT_PROVEN":
        if not signal_observed:
            return "INCONCLUSIVE"
        if impact_observed:
            return "IMPACT_PROVEN"
        return "VERIFIED_IN_LAB"
    if claimed == "VERIFIED_IN_LAB":
        return "VERIFIED_IN_LAB" if signal_observed else "INCONCLUSIVE"
    if claimed == "SIGNAL":
        return "SIGNAL"
    if claimed == "NEGATIVE":
        # A negative verdict that nevertheless produced the family signal is
        # self-contradictory; neither side is trusted.
        return "INCONCLUSIVE" if signal_observed else "NEGATIVE"
    return "INCONCLUSIVE"


def review(action_id: str, claimed: str, artifact) -> dict | None:
    """Return the reviewed verdict for a supported family, else None."""
    check_id = check_for(action_id, artifact)
    if check_id is None:
        return None
    control, signal, _ = derive(artifact)
    impact, sentinel = derive_impact(artifact)
    record = _guard_record(artifact)
    check_family = None
    payload_sha256 = None
    counts = {}
    if record is not None:
        for key in ("probe_count", "expected_probe_count"):
            value = record.get(key)
            counts[key] = value if type(value) is int and value >= 0 else None
        family = record.get("check_family")
        if isinstance(family, str):
            check_family = family
        payload_sha256 = _sha256(record.get("payload_sha256"))
    if isinstance(artifact, dict):
        top_level_sha = _sha256(artifact.get("payload_sha256"))
        if top_level_sha is not None:
            payload_sha256 = top_level_sha
    return {
        "check_id": check_id,
        "check_family": check_family,
        "claimed": claimed,
        "effective": decide(claimed, control, signal, impact, sentinel),
        "control_complete": control,
        "signal_observed": signal,
        "impact_observed": impact,
        "sentinel_match": sentinel,
        "payload_sha256": payload_sha256,
        "probe_count": counts.get("probe_count"),
        "expected_probe_count": counts.get("expected_probe_count"),
    }
