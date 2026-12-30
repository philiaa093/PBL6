"""Build the immutable review conclusion and the belief observation for one artifact.

Pure construction: no network, no model, no clock beyond what the source record
already carries. Everything that reaches the planner is derived from bytes that
were durable before this function ran.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from runtime.analysis.review_families import RESOLVED, check_for, review
from runtime.evidence.evidence_readonly import bounded_bytes

SCHEMA = "review-concluded/1"


def _digest(*parts) -> str:
    material = "\x1f".join("" if part is None else str(part) for part in parts)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def load_payload(artifact: dict, root: Path) -> dict | None:
    """Read the payload this evidence record already points at, bounded to root."""
    path = artifact.get("payload_path")
    if not isinstance(path, str) or not path:
        return None
    try:
        raw = bounded_bytes(Path(path), Path(root))
        value = json.loads(raw)
    except (OSError, ValueError, TypeError):
        return None
    return value if isinstance(value, dict) else None


def build(run_id: str, artifact: dict, source_evidence_id: str,
          created_at_utc: str) -> dict | None:
    """Return the review artifact payload, or None when the family is unsupported.

    Raises ValueError when the artifact contradicts itself. A caller that cannot
    reconcile the source must record a blocker rather than review it.
    """
    payload = artifact
    if not isinstance(payload, dict):
        raise ValueError("review source payload must be an object")
    action_id = payload.get("action_id")
    check_id = check_for(action_id if isinstance(action_id, str) else "", payload)
    if check_id is None:
        return None
    claimed = payload.get("classification")
    resource = payload.get("resource")
    parameter = payload.get("parameter")
    if not all(isinstance(value, str) and value for value in (run_id, source_evidence_id,
                                                             action_id, resource, parameter)):
        raise ValueError("review source identity incomplete")
    if not isinstance(claimed, str):
        raise ValueError("review source classification missing")
    verdict = review(action_id, claimed, payload)
    if verdict is None:
        return None
    if verdict["check_id"] != check_id:
        raise ValueError("review family mismatch")
    # Keep every source identity the executor already recorded, so a reviewer can
    # walk from the review back to the exact probe results it was based on.
    sources = []
    derived = payload.get("derived_from")
    if isinstance(derived, list):
        sources.extend(item for item in derived if isinstance(item, str) and item)
    finding = payload.get("finding")
    if isinstance(finding, dict):
        refs = finding.get("result_evidence_refs")
        if isinstance(refs, list):
            sources.extend(item for item in refs if isinstance(item, str) and item)
    return {
        "schema": SCHEMA,
        "run_id": run_id,
        "action_id": action_id,
        "source_result_evidence_id": source_evidence_id,
        "resource": resource,
        "parameter": parameter,
        "claimed": claimed,
        "effective": verdict["effective"],
        "check_id": check_id,
        "check_family": verdict["check_family"],
        "guard_inputs": {
            "control_complete": verdict["control_complete"],
            "signal_observed": verdict["signal_observed"],
            "probe_count": verdict["probe_count"],
            "expected_probe_count": verdict["expected_probe_count"],
        },
        "impact_observed": verdict["impact_observed"],
        "sentinel_match": verdict["sentinel_match"],
        "payload_sha256": verdict["payload_sha256"],
        "source_derived_from": list(dict.fromkeys(sources)),
        "utc": created_at_utc,
    }


def observation_id_for(run_id: str, source_evidence_id: str, action_id: str,
                       resource: str, parameter: str, check_id: str) -> str:
    """Content-addressed so a replay of the same artifact is a no-op."""
    return "OBS-REVIEW-" + _digest(run_id, source_evidence_id, action_id,
                                   resource, parameter, check_id)[:12]


def build_observation(review_payload: dict, evidence_id: str,
                      created_at_utc: str) -> dict | None:
    """One ACTION_OUTCOME observation, keeping the executor's subject shape.

    Returns None when the review agrees with the claim: silence is not evidence,
    and a fact every iteration would permanently disable the no-progress guard.
    """
    claimed = review_payload["claimed"]
    effective = review_payload["effective"]
    if effective == claimed:
        return None
    action_id = review_payload["action_id"]
    resource = review_payload["resource"]
    parameter = review_payload["parameter"]
    subject = f"{action_id}:{resource}:{parameter}"
    fact_id = "FACT-REVIEW-" + _digest(action_id, resource, parameter,
                                      review_payload["check_id"])[:12]
    return {
        "observation_id": observation_id_for(
            review_payload["run_id"], review_payload["source_result_evidence_id"],
            action_id, resource, parameter, review_payload["check_id"]),
        "run_id": review_payload["run_id"],
        "action_id": action_id,
        "timestamp_utc": created_at_utc,
        "outcome": "SUCCESS" if effective in RESOLVED else "PARTIAL",
        "new_facts": [{
            "fact_id": fact_id,
            "fact_type": "ACTION_OUTCOME",
            "subject": subject,
            "value": effective,
            "confidence": 0.8,
        }],
        "evidence_refs": [evidence_id],
        "source_kind": "EXECUTOR",
    }
