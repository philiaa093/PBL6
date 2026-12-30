"""Invariant tests for the review observation builder (I4-I9)."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from runtime.analysis.review_loop import build, build_observation, load_payload, observation_id_for
from runtime.evidence.discovery_recorder import DurableEvidenceRecorder

RUN_ID = "RUN-DASH-0123456789abcdef0123456789abcdef"


def _payload(claimed, control, signal, action="ACTION-WEB-001", resource="/search", param="q"):
    return {
        "run_id": RUN_ID,
        "target_id": "lab-ecommerce",
        "action_id": action,
        "resource": resource,
        "parameter": param,
        "classification": claimed,
        "reason": "fixture",
        "finding": {"finding_id": "FIND-1"},
        "dispatches_made": 3,
        "derived_from": ["EV-INTENT-aaa", "EV-RESULT-bbb"],
        "guard_inputs": {
            "control_complete": control,
            "signal_observed": signal,
            "probe_count": 3,
            "expected_probe_count": 3,
        },
    }


class ReviewBuilderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name).resolve()
        self.recorder = DurableEvidenceRecorder(run_id=RUN_ID, base_dir=self.root)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _persist(self, payload):
        return self.recorder.persist_phase_artifact("action_web_001_verification", payload)

    def test_i4_build_preserves_identity_and_records_verdict(self) -> None:
        art = self._persist(_payload("VERIFIED_IN_LAB", True, False))
        source = load_payload(art, self.root)
        reviewed = build(RUN_ID, source, art["evidence_id"], art["created_at_utc"])
        self.assertEqual(reviewed["action_id"], "ACTION-WEB-001")
        self.assertEqual(reviewed["resource"], "/search")
        self.assertEqual(reviewed["parameter"], "q")
        self.assertEqual(reviewed["claimed"], "VERIFIED_IN_LAB")
        self.assertEqual(reviewed["effective"], "INCONCLUSIVE")
        self.assertEqual(reviewed["check_id"], "SQLI_DIFFERENTIAL")
        self.assertEqual(reviewed["source_result_evidence_id"], art["evidence_id"])
        self.assertIn("EV-INTENT-aaa", reviewed["source_derived_from"])
        self.assertIn("EV-RESULT-bbb", reviewed["source_derived_from"])

    def test_build_carries_finding_result_refs_for_provenance(self) -> None:
        payload = _payload("NEGATIVE", True, False)
        payload["finding"] = {"finding_id": "F1", "result_evidence_refs": ["EV-RESULT-ccc"]}
        art = self._persist(payload)
        reviewed = build(RUN_ID, load_payload(art, self.root), art["evidence_id"],
                         art["created_at_utc"])
        self.assertIn("EV-RESULT-ccc", reviewed["source_derived_from"])

    def test_build_is_deterministic_for_same_source(self) -> None:
        art = self._persist(_payload("NEGATIVE", True, False))
        source = load_payload(art, self.root)
        first = build(RUN_ID, source, art["evidence_id"], art["created_at_utc"])
        second = build(RUN_ID, source, art["evidence_id"], art["created_at_utc"])
        self.assertEqual(json.dumps(first, sort_keys=True), json.dumps(second, sort_keys=True))

    def test_unsupported_action_builds_nothing(self) -> None:
        art = self._persist(_payload("NEGATIVE", True, False, action="ACTION-LOGIC-001"))
        source = load_payload(art, self.root)
        self.assertIsNone(build(RUN_ID, source, art["evidence_id"], art["created_at_utc"]))

    def test_build_rejects_incomplete_identity(self) -> None:
        broken = _payload("NEGATIVE", True, False)
        broken.pop("resource")
        with self.assertRaises(ValueError):
            build(RUN_ID, broken, "EV-X", "2026-12-05T00:00:00Z")

    def test_observation_id_is_content_addressed(self) -> None:
        args = (RUN_ID, "EV-A", "ACTION-WEB-001", "/search", "q", "SQLI_DIFFERENTIAL")
        self.assertEqual(observation_id_for(*args), observation_id_for(*args))
        self.assertNotEqual(observation_id_for(*args),
                            observation_id_for(RUN_ID, "EV-B", *args[2:]))

    def test_i5_observation_id_ignores_clock(self) -> None:
        """I5: the id depends on the source, never on when the review ran."""
        first = observation_id_for(RUN_ID, "EV-A", "ACTION-WEB-001", "/search", "q", "SQLI_DIFFERENTIAL")
        second = observation_id_for(RUN_ID, "EV-A", "ACTION-WEB-001", "/search", "q", "SQLI_DIFFERENTIAL")
        self.assertEqual(first, second)

    def test_i5_reingest_is_idempotent(self) -> None:
        art = self._persist(_payload("VERIFIED_IN_LAB", True, False))
        source = load_payload(art, self.root)
        reviewed = build(RUN_ID, source, art["evidence_id"], art["created_at_utc"])
        observation = build_observation(reviewed, "EV-REVIEW-1", art["created_at_utc"])
        from agent.memory.state.state_manager import StateManager
        from runtime.planners.planner_adapter import PlannerStateAdapter

        manager = StateManager(RUN_ID, "SCN-001", "OBJ-1")
        adapter = PlannerStateAdapter(manager)
        self.assertTrue(adapter.ingest_observation(observation))
        self.assertFalse(adapter.ingest_observation(dict(observation)))

    def test_i5_replay_from_disk_is_stable(self) -> None:
        """Rebuilding from the persisted artifact yields a byte-identical conclusion."""
        art = self._persist(_payload("SIGNAL", True, True))
        once = build(RUN_ID, load_payload(art, self.root), art["evidence_id"], art["created_at_utc"])
        twice = build(RUN_ID, load_payload(art, self.root), art["evidence_id"], art["created_at_utc"])
        self.assertEqual(json.dumps(once, sort_keys=True), json.dumps(twice, sort_keys=True))

    def test_i9_no_fact_when_review_agrees_with_claim(self) -> None:
        """I9: silence is not progress — an unchanged verdict writes no fact."""
        art = self._persist(_payload("NEGATIVE", True, False))
        reviewed = build(RUN_ID, load_payload(art, self.root), art["evidence_id"], art["created_at_utc"])
        self.assertEqual(reviewed["effective"], reviewed["claimed"])
        self.assertIsNone(build_observation(reviewed, "EV-REVIEW-1", art["created_at_utc"]))

    def test_i9_fact_written_when_verdict_changes(self) -> None:
        art = self._persist(_payload("VERIFIED_IN_LAB", True, False))
        reviewed = build(RUN_ID, load_payload(art, self.root), art["evidence_id"], art["created_at_utc"])
        observation = build_observation(reviewed, "EV-REVIEW-1", art["created_at_utc"])
        self.assertIsNotNone(observation)
        fact = observation["new_facts"][0]
        self.assertEqual(fact["fact_type"], "ACTION_OUTCOME")
        self.assertEqual(fact["subject"], "ACTION-WEB-001:/search:q")
        self.assertEqual(fact["value"], "INCONCLUSIVE")
        self.assertEqual(observation["source_kind"], "EXECUTOR")

    def test_i8_review_never_touches_findings_or_scope(self) -> None:
        """I8: the observation carries exactly one fact and one evidence reference."""
        art = self._persist(_payload("VERIFIED_IN_LAB", True, False))
        reviewed = build(RUN_ID, load_payload(art, self.root), art["evidence_id"], art["created_at_utc"])
        observation = build_observation(reviewed, "EV-REVIEW-1", art["created_at_utc"])
        self.assertEqual(len(observation["new_facts"]), 1)
        self.assertEqual(observation["evidence_refs"], ["EV-REVIEW-1"])
        self.assertNotIn("finding", observation)
        self.assertNotIn("scope", observation)

    def test_observation_outcome_matches_resolution_state(self) -> None:
        for claimed, control, signal, outcome in (
            ("NEGATIVE", True, False, "SUCCESS"),
            ("VERIFIED_IN_LAB", False, True, "PARTIAL"),
            ("VERIFIED_IN_LAB", True, True, "SUCCESS"),
        ):
            art = self._persist(_payload(claimed, control, signal))
            reviewed = build(RUN_ID, load_payload(art, self.root), art["evidence_id"],
                             art["created_at_utc"])
            observation = build_observation(reviewed, "EV-REVIEW-1", art["created_at_utc"])
            if observation is not None:
                self.assertEqual(observation["outcome"], outcome)

    def test_payload_reader_rejects_outside_root(self) -> None:
        art = self._persist(_payload("NEGATIVE", True, False))
        escaped = dict(art, payload_path=str(self.root.parent / "elsewhere.json"))
        self.assertIsNone(load_payload(escaped, self.root))

    def test_review_artifact_passes_recorder_schema(self) -> None:
        art = self._persist(_payload("VERIFIED_IN_LAB", True, False))
        reviewed = build(RUN_ID, load_payload(art, self.root), art["evidence_id"], art["created_at_utc"])
        persisted = self.recorder.persist_phase_artifact(
            "review_concluded", reviewed, expected_state="OBSERVED", observed_state="OBSERVED",
            derived_from=[art["evidence_id"]], source="EXECUTOR",
        )
        self.assertTrue(persisted["evidence_id"].startswith("EV-REVIEW_CONCLUDED-"))
        self.assertEqual(persisted["derived_from"], [art["evidence_id"]])


if __name__ == "__main__":
    unittest.main()
