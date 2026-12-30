"""Open one bounded verification session. Records intent; never dispatches."""
from __future__ import annotations

from pathlib import Path
import uuid

from runtime.findings.lifecycle import FindingLedger, LifecycleError
from runtime.verification.plan import PLAN_SCHEMA, REQUIRED_FIELDS


VERIFY_BUDGET = {"max_steps": 4, "max_dispatches": 6}
_OPEN_STATES = frozenset({"VERIFYING", "PROVEN"})


class VerificationError(RuntimeError):
    def __init__(self, code: str, status: int = 409):
        super().__init__(code)
        self.code, self.status = code, status


def open_verification(output_root: Path, run_id: str, finding_ids: set[str],
                      finding_id: str) -> dict:
    """Transition one finding to VERIFYING and return its plan contract."""
    if finding_id not in finding_ids:
        raise VerificationError(f"Finding {finding_id} not found for run {run_id}", 404)
    ledger = FindingLedger(Path(output_root) / run_id, run_id)
    try:
        entries = ledger.entries()
        state = ledger.state_of(finding_id, entries)
    except LifecycleError as error:
        raise VerificationError(error.code, error.status) from None
    if state in _OPEN_STATES:
        detail = f"Finding is already {state}"
        if state == "VERIFYING":
            session = next((entry.session_id for entry in reversed(entries)
                            if entry.finding_id == finding_id and entry.session_id), None)
            if session:
                detail = f"{detail}: {session}"
        raise VerificationError(detail, 409)
    session_id = "VERIFY-" + uuid.uuid4().hex[:12].upper()
    try:
        entry = ledger.transition(finding_id, "VERIFYING",
                                  reason="operator requested bounded verification",
                                  session_id=session_id, actor="OPERATOR")
    except LifecycleError as error:
        raise VerificationError(error.code, error.status) from None
    return {
        "run_id": run_id, "finding_id": finding_id, "session_id": entry.session_id,
        "state": entry.to_state, "approval": "PENDING", "budget": dict(VERIFY_BUDGET),
        "plan_schema": PLAN_SCHEMA, "required_fields": list(REQUIRED_FIELDS),
        "created_at_utc": entry.utc, "ledger_entry_sha256": entry.entry_sha256,
    }
