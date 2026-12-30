"""Append-only verification lifecycle for recorded findings.

Findings and their evidence stay immutable. This ledger records only what an
operator or agent did about a finding: opened verification, then recorded an
outcome. Each entry chains to the previous hash and a head file pins the last
entry, so a reordered or truncated history is rejected instead of silently
accepted. The ledger lives outside the evidence package on purpose: it is not
evidence, it never rewrites evidence, and it cannot invent a finding.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import threading
from typing import Iterable

from runtime.evidence.evidence_readonly import no_link_ancestors


STATES = ("OPEN", "VERIFYING", "PROVEN", "NEGATIVE", "INCONCLUSIVE")
TRANSITIONS = {
    "OPEN": frozenset({"VERIFYING"}),
    "VERIFYING": frozenset({"PROVEN", "NEGATIVE", "INCONCLUSIVE"}),
    "INCONCLUSIVE": frozenset({"VERIFYING"}),
    "NEGATIVE": frozenset({"VERIFYING"}),
    "PROVEN": frozenset(),
}
ACTORS = frozenset({"OPERATOR", "AGENT"})
FINDING_ID = re.compile(r"^FIND-[A-Za-z0-9_]+-[0-9a-f]{4,}$")
EVIDENCE_ID = re.compile(r"^EV-[A-Za-z0-9_]+-[0-9a-f]{4,}$")
SESSION_ID = re.compile(r"^[A-Za-z0-9_\-]{1,128}$")
MAX_ENTRY_BYTES = 8 * 1024
MAX_LEDGER_BYTES = 4 * 1024 * 1024
HEAD_NAME = "lifecycle.head.json"
LEDGER_NAME = "lifecycle.jsonl"

_LOCKS: dict[str, threading.Lock] = {}
_LOCKS_GUARD = threading.Lock()


class LifecycleError(RuntimeError):
    def __init__(self, code: str, status: int = 422):
        super().__init__(code)
        self.code, self.status = code, status


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def _sha256(value: object) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _text(value: object, limit: int) -> str | None:
    if type(value) is not str:
        return None
    value = value.strip()
    return value if 0 < len(value) <= limit else None


def _lock_for(path: Path) -> threading.Lock:
    key = str(path)
    with _LOCKS_GUARD:
        return _LOCKS.setdefault(key, threading.Lock())


@dataclass(frozen=True)
class Transition:
    sequence: int
    finding_id: str
    from_state: str
    to_state: str
    reason: str
    session_id: str | None
    evidence_ids: tuple[str, ...]
    actor: str
    utc: str
    prev_sha256: str
    entry_sha256: str

    def as_dict(self) -> dict:
        return {
            "sequence": self.sequence, "finding_id": self.finding_id,
            "from_state": self.from_state, "to_state": self.to_state,
            "reason": self.reason, "session_id": self.session_id,
            "evidence_ids": list(self.evidence_ids), "actor": self.actor,
            "utc": self.utc, "prev_sha256": self.prev_sha256,
            "entry_sha256": self.entry_sha256,
        }


class FindingLedger:
    """One run's finding lifecycle. Reads never create files."""

    def __init__(self, run_dir: Path, run_id: str):
        if type(run_id) is not str or not SESSION_ID.fullmatch(run_id):
            raise LifecycleError("Invalid run identity", 400)
        self.run_id = run_id
        self.directory = Path(run_dir).absolute() / "findings"
        self.path = self.directory / LEDGER_NAME
        self.head_path = self.directory / HEAD_NAME

    def _exists(self) -> bool:
        return self.path.is_file() or self.head_path.is_file()

    def entries(self) -> list[Transition]:
        if not self._exists():
            return []
        try:
            no_link_ancestors(self.directory)
        except ValueError:
            raise LifecycleError("Finding ledger is corrupt", 503) from None
        if not self.path.is_file() or not self.head_path.is_file():
            raise LifecycleError("Finding ledger is corrupt", 503)
        if self.path.stat().st_size > MAX_LEDGER_BYTES:
            raise LifecycleError("Finding ledger is oversized", 503)
        result: list[Transition] = []
        previous = "0" * 64
        with self.path.open("rb") as stream:
            for raw in stream:
                if len(raw) > MAX_ENTRY_BYTES:
                    raise LifecycleError("Finding ledger is corrupt", 503)
                try:
                    value = json.loads(raw)
                except ValueError:
                    raise LifecycleError("Finding ledger is corrupt", 503) from None
                if not isinstance(value, dict) or set(value) != {
                        "sequence", "finding_id", "from_state", "to_state", "reason",
                        "session_id", "evidence_ids", "actor", "utc", "prev_sha256",
                        "entry_sha256"}:
                    raise LifecycleError("Finding ledger is corrupt", 503)
                body = {key: value[key] for key in value if key != "entry_sha256"}
                if (_sha256(body) != value["entry_sha256"]
                        or value["prev_sha256"] != previous
                        or value["sequence"] != len(result) + 1
                        or value["from_state"] not in STATES
                        or value["to_state"] not in TRANSITIONS[value["from_state"]]
                        or value["actor"] not in ACTORS
                        or not FINDING_ID.fullmatch(str(value["finding_id"]))
                        or not isinstance(value["evidence_ids"], list)
                        or len(value["evidence_ids"]) > 32
                        or any(not isinstance(item, str) or not EVIDENCE_ID.fullmatch(item)
                               for item in value["evidence_ids"])
                        or _text(value["reason"], 500) is None
                        or (value["session_id"] is not None
                            and not SESSION_ID.fullmatch(str(value["session_id"])))):
                    raise LifecycleError("Finding ledger is corrupt", 503)
                entry = Transition(
                    sequence=value["sequence"], finding_id=value["finding_id"],
                    from_state=value["from_state"], to_state=value["to_state"],
                    reason=value["reason"], session_id=value["session_id"],
                    evidence_ids=tuple(value["evidence_ids"]), actor=value["actor"],
                    utc=value["utc"], prev_sha256=value["prev_sha256"],
                    entry_sha256=value["entry_sha256"])
                result.append(entry)
                previous = entry.entry_sha256
        head = self._read_head()
        if head != previous:
            raise LifecycleError("Finding ledger is corrupt", 503)
        return result

    def _read_head(self) -> str:
        try:
            value = json.loads(self.head_path.read_bytes())
        except (OSError, ValueError):
            raise LifecycleError("Finding ledger is corrupt", 503) from None
        if (not isinstance(value, dict) or set(value) != {"run_id", "sequence", "entry_sha256"}
                or value["run_id"] != self.run_id
                or not isinstance(value["sequence"], int) or value["sequence"] < 1
                or not isinstance(value["entry_sha256"], str)
                or not re.fullmatch(r"[0-9a-f]{64}", value["entry_sha256"])):
            raise LifecycleError("Finding ledger is corrupt", 503)
        return value["entry_sha256"]

    def state_of(self, finding_id: str, entries: Iterable[Transition] | None = None) -> str:
        state = "OPEN"
        for entry in entries if entries is not None else self.entries():
            if entry.finding_id == finding_id:
                state = entry.to_state
        return state

    def states(self) -> dict[str, str]:
        states: dict[str, str] = {}
        for entry in self.entries():
            states[entry.finding_id] = entry.to_state
        return states

    def last_update(self) -> dict[str, str]:
        updates: dict[str, str] = {}
        for entry in self.entries():
            updates[entry.finding_id] = entry.utc
        return updates

    def transition(self, finding_id: str, to_state: str, *, reason: object,
                   session_id: object = None, evidence_ids: Iterable[str] = (),
                   actor: str = "OPERATOR") -> Transition:
        if not isinstance(finding_id, str) or not FINDING_ID.fullmatch(finding_id):
            raise LifecycleError("Invalid finding identity", 422)
        if to_state not in STATES:
            raise LifecycleError("Invalid finding state", 422)
        reason_text = _text(reason, 500)
        if reason_text is None:
            raise LifecycleError("Finding transition needs a reason", 422)
        if actor not in ACTORS:
            raise LifecycleError("Invalid finding actor", 422)
        if session_id is not None and (not isinstance(session_id, str)
                                       or not SESSION_ID.fullmatch(session_id)):
            raise LifecycleError("Invalid verification session", 422)
        evidence = list(evidence_ids)
        if len(evidence) > 32 or any(not isinstance(item, str) or not EVIDENCE_ID.fullmatch(item)
                                     for item in evidence) or len(set(evidence)) != len(evidence):
            raise LifecycleError("Invalid verification evidence", 422)
        with _lock_for(self.directory):
            entries = self.entries()
            current = self.state_of(finding_id, entries)
            if to_state not in TRANSITIONS[current]:
                raise LifecycleError(f"Invalid finding transition {current} -> {to_state}", 409)
            body = {
                "sequence": len(entries) + 1, "finding_id": finding_id,
                "from_state": current, "to_state": to_state, "reason": reason_text,
                "session_id": session_id, "evidence_ids": list(evidence), "actor": actor,
                "utc": _utc_now(), "prev_sha256": entries[-1].entry_sha256 if entries else "0" * 64,
            }
            entry = Transition(entry_sha256=_sha256(body),
                               **{**body, "evidence_ids": tuple(evidence)})
            self._append(entry)
            return entry

    def _append(self, entry: Transition) -> None:
        try:
            self.directory.mkdir(parents=True, exist_ok=True)
            no_link_ancestors(self.directory)
            line = _canonical(entry.as_dict()) + b"\n"
            with self.path.open("ab") as stream:
                stream.write(line)
                stream.flush()
                os.fsync(stream.fileno())
            temporary = self.head_path.with_suffix(".tmp")
            with temporary.open("wb") as stream:
                stream.write(_canonical({"run_id": self.run_id, "sequence": entry.sequence,
                                         "entry_sha256": entry.entry_sha256}))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.head_path)
        except (OSError, ValueError):
            raise LifecycleError("Finding ledger could not be preserved", 503) from None
