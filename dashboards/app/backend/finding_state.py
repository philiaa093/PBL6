"""Verification review ledger and finding state projection."""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
import re

from runtime.evidence.evidence_readonly import no_link_ancestors
from runtime.findings.lifecycle import FindingLedger, LifecycleError


RUN_ID_PATTERN = r"^[a-zA-Z0-9_-]{1,128}$"


def review_state(ledger, entry, *, decision=None, digest=None, reason=None,
                 attached_run_id=None, lookup_run=None):
    """Only review metadata lives here. The lifecycle ledger owns opening and closing."""
    state = {"state": entry.to_state, "reason": entry.reason, "updated_at_utc": entry.utc}
    if entry.to_state != "VERIFYING":
        return state
    path = ledger.directory / f"review-{entry.entry_sha256}.jsonl"
    try:
        no_link_ancestors(path)
        if path.exists():
            if path.stat().st_size > 16384:
                raise ValueError
            for line in path.read_bytes().splitlines(keepends=True):
                row = json.loads(line)
                allowed = {"VERIFYING": ("PLAN_SUBMITTED",),
                           "PLAN_SUBMITTED": ("APPROVED", "REFUSED"),
                           "APPROVED": ("ATTACHED",)}
                if (not line.endswith(b"\n") or row["session_id"] != entry.session_id
                        or row["finding_id"] != entry.finding_id or row["actor"] != "OPERATOR"
                        or row["from_state"] != state["state"]
                        or row["to_state"] not in allowed.get(state["state"], ())
                        or row["plan_sha256"] != state.get("plan_sha256", row["plan_sha256"])):
                    raise ValueError
                state = {"state": row["to_state"], "reason": row["reason"],
                         "updated_at_utc": row["utc"], "plan_sha256": row["plan_sha256"]}
                if row["to_state"] == "ATTACHED":
                    if not re.fullmatch(RUN_ID_PATTERN, row["run_id"]):
                        raise ValueError
                    state["attached_run_id"] = row["run_id"]
        if decision is None:
            return state
        expected = {"PLAN_SUBMITTED": "VERIFYING", "ATTACHED": "APPROVED"}.get(
            decision, "PLAN_SUBMITTED")
        if decision == "ATTACHED":
            if state["state"] not in ("APPROVED", "ATTACHED"):
                raise LifecycleError("plan_not_approved", 403)
            if digest != state["plan_sha256"]:
                raise LifecycleError("plan_digest_mismatch", 409)
            if state["state"] == "ATTACHED":
                if state["attached_run_id"] != attached_run_id:
                    raise LifecycleError("verification_already_attached", 409)
                return state
            summary = lookup_run(attached_run_id)
            if summary is None or summary.run_id != attached_run_id:
                raise LifecycleError("run_not_found", 404)
        if state["state"] != expected:
            raise LifecycleError("plan_already_submitted" if expected == "VERIFYING"
                                 else "plan_not_pending", 409)
        if expected == "PLAN_SUBMITTED" and digest != state["plan_sha256"]:
            raise LifecycleError("plan_digest_mismatch", 409)
        utc = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        row = {"session_id": entry.session_id, "finding_id": entry.finding_id,
               "actor": "OPERATOR", "utc": utc, "from_state": expected,
               "to_state": decision, "reason": reason, "plan_sha256": digest}
        if decision == "ATTACHED":
            row["run_id"] = attached_run_id
        with path.open("ab") as stream:
            stream.write(json.dumps(row).encode() + b"\n")
            stream.flush()
            os.fsync(stream.fileno())
        result = {"state": decision, "reason": reason, "updated_at_utc": utc, "plan_sha256": digest}
        if decision == "ATTACHED":
            result["attached_run_id"] = attached_run_id
        return result
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise LifecycleError("review_ledger_unavailable", 503) from error


def finding_states(run_manager, run_id: str) -> dict | None:
    """Join recorded findings with their verification ledger. Reads only."""
    findings = run_manager.get_run_findings(run_id)
    if findings is None:
        return None
    ledger = FindingLedger(run_manager.output_root / run_id, run_id)
    latest = {entry.finding_id: entry for entry in ledger.entries()}
    states = {key: review_state(ledger, entry) for key, entry in latest.items()}
    return {
        "run_id": run_id,
        "items": [{"finding_id": item.finding_id,
                   "state": states.get(item.finding_id, {}).get("state", "OPEN"),
                   "updated_at_utc": states.get(item.finding_id, {}).get("updated_at_utc")}
                  for item in findings.items],
    }
