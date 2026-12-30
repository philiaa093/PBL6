"""Finding lifecycle checks. Temporary run directories only."""
import json
from pathlib import Path
import tempfile
import unittest

from runtime.findings.lifecycle import FindingLedger, LifecycleError

RUN_ID = "RUN-DASH-45fa03fb89d44c4ca191d3e3f36a9170"
FINDING = "FIND-PROBE-4db45402"
OTHER = "FIND-PROBE-187c5273"
EVIDENCE = "EV-ACTION_PROBE_001_VERIFICATION-13da04ac1803"


class FindingLedgerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.ledger = FindingLedger(self.root, RUN_ID)

    def test_fresh_run_has_no_entries_and_defaults_to_open(self):
        self.assertEqual(self.ledger.entries(), [])
        self.assertEqual(self.ledger.states(), {})
        self.assertEqual(self.ledger.state_of(FINDING), "OPEN")
        self.assertFalse((self.root / "findings").exists())

    def test_open_to_verifying_is_recorded_and_reloads(self):
        entry = self.ledger.transition(FINDING, "VERIFYING", reason="operator opened verification",
                                       session_id="VERIFY-ABC")
        self.assertEqual((entry.from_state, entry.to_state, entry.sequence), ("OPEN", "VERIFYING", 1))
        reloaded = FindingLedger(self.root, RUN_ID)
        self.assertEqual(reloaded.state_of(FINDING), "VERIFYING")
        self.assertEqual(len(reloaded.entries()), 1)

    def test_full_flow_reaches_proven(self):
        self.ledger.transition(FINDING, "VERIFYING", reason="start")
        entry = self.ledger.transition(FINDING, "PROVEN", reason="payload/control paired",
                                       session_id="VERIFY-ABC", evidence_ids=(EVIDENCE,))
        self.assertEqual(entry.to_state, "PROVEN")
        self.assertEqual(entry.evidence_ids, (EVIDENCE,))
        self.assertEqual(self.ledger.state_of(FINDING), "PROVEN")

    def test_findings_are_independent(self):
        self.ledger.transition(FINDING, "VERIFYING", reason="start")
        self.ledger.transition(OTHER, "VERIFYING", reason="start")
        self.ledger.transition(FINDING, "NEGATIVE", reason="control matched")
        self.assertEqual(self.ledger.states(), {FINDING: "NEGATIVE", OTHER: "VERIFYING"})

    def test_open_cannot_jump_to_proven(self):
        with self.assertRaises(LifecycleError) as caught:
            self.ledger.transition(FINDING, "PROVEN", reason="skip")
        self.assertEqual(caught.exception.status, 409)

    def test_proven_is_terminal(self):
        self.ledger.transition(FINDING, "VERIFYING", reason="start")
        self.ledger.transition(FINDING, "PROVEN", reason="paired", evidence_ids=(EVIDENCE,))
        with self.assertRaises(LifecycleError) as caught:
            self.ledger.transition(FINDING, "VERIFYING", reason="again")
        self.assertEqual(caught.exception.status, 409)

    def test_inconclusive_can_be_retried(self):
        self.ledger.transition(FINDING, "VERIFYING", reason="start")
        self.ledger.transition(FINDING, "INCONCLUSIVE", reason="no signal")
        self.ledger.transition(FINDING, "VERIFYING", reason="retry")
        self.assertEqual(self.ledger.state_of(FINDING), "VERIFYING")

    def test_invalid_inputs_are_rejected(self):
        for call in (
            lambda: self.ledger.transition("FIND-bad", "VERIFYING", reason="x"),
            lambda: self.ledger.transition(FINDING, "DONE", reason="x"),
            lambda: self.ledger.transition(FINDING, "VERIFYING", reason=""),
            lambda: self.ledger.transition(FINDING, "VERIFYING", reason="x", actor="ROOT"),
            lambda: self.ledger.transition(FINDING, "VERIFYING", reason="x", session_id="../x"),
            lambda: self.ledger.transition(FINDING, "VERIFYING", reason="x", evidence_ids=("EV-bad",)),
        ):
            with self.assertRaises(LifecycleError) as caught:
                call()
            self.assertEqual(caught.exception.status, 422)

    def test_tampered_entry_breaks_the_chain(self):
        self.ledger.transition(FINDING, "VERIFYING", reason="start")
        path = self.root / "findings" / "lifecycle.jsonl"
        record = json.loads(path.read_text(encoding="utf-8").strip())
        record["reason"] = "changed after the fact"
        path.write_text(json.dumps(record) + "\n", encoding="utf-8")
        with self.assertRaises(LifecycleError) as caught:
            FindingLedger(self.root, RUN_ID).entries()
        self.assertEqual(caught.exception.status, 503)

    def test_truncated_history_is_detected_by_head(self):
        self.ledger.transition(FINDING, "VERIFYING", reason="start")
        self.ledger.transition(FINDING, "NEGATIVE", reason="control matched")
        path = self.root / "findings" / "lifecycle.jsonl"
        lines = path.read_text(encoding="utf-8").splitlines()
        path.write_text(lines[0] + "\n", encoding="utf-8")
        with self.assertRaises(LifecycleError) as caught:
            FindingLedger(self.root, RUN_ID).entries()
        self.assertEqual(caught.exception.status, 503)

    def test_missing_head_is_corrupt(self):
        self.ledger.transition(FINDING, "VERIFYING", reason="start")
        (self.root / "findings" / "lifecycle.head.json").unlink()
        with self.assertRaises(LifecycleError):
            FindingLedger(self.root, RUN_ID).entries()


if __name__ == "__main__":
    unittest.main()
