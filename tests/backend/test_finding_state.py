"""Finding state projection. Temporary run directories and a stub manager only."""
from pathlib import Path
import tempfile
import unittest

from dashboards.app.backend.finding_state import finding_states
from dashboards.app.backend.models import FindingItem, FindingsListResponse
from runtime.findings.lifecycle import FindingLedger, LifecycleError

RUN_ID = "RUN-DASH-45fa03fb89d44c4ca191d3e3f36a9170"
FINDING = "FIND-PROBE-4db45402"


class StubManager:
    def __init__(self, root, known=True):
        self.output_root = root
        self.known = known

    def get_run_findings(self, run_id):
        if not self.known or run_id != RUN_ID:
            return None
        return FindingsListResponse(run_id=run_id, findings_count=1, items=[FindingItem(
            finding_id=FINDING, run_id=run_id, category="IMPACT_PROBE", severity="HIGH",
            title="Differential auth bypass", detail="payload 200, control 401",
            classification="IMPACT_PROVEN", resource_ref="/rest/user/login", input_ref="email")])


class FindingStateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def test_unknown_run_returns_none(self):
        self.assertIsNone(finding_states(StubManager(self.root, known=False), RUN_ID))

    def test_recorded_finding_defaults_to_open(self):
        result = finding_states(StubManager(self.root), RUN_ID)
        self.assertEqual(result["items"], [{"finding_id": FINDING, "state": "OPEN",
                                            "updated_at_utc": None}])

    def test_ledger_state_is_projected(self):
        ledger = FindingLedger(self.root / RUN_ID, RUN_ID)
        ledger.transition(FINDING, "VERIFYING", reason="operator opened verification")
        result = finding_states(StubManager(self.root), RUN_ID)
        item = result["items"][0]
        self.assertEqual(item["state"], "VERIFYING")
        self.assertTrue(item["updated_at_utc"].endswith("Z"))

    def test_corrupt_ledger_is_refused(self):
        ledger = FindingLedger(self.root / RUN_ID, RUN_ID)
        ledger.transition(FINDING, "VERIFYING", reason="start")
        (self.root / RUN_ID / "findings" / "lifecycle.head.json").unlink()
        with self.assertRaises(LifecycleError):
            finding_states(StubManager(self.root), RUN_ID)


if __name__ == "__main__":
    unittest.main()
