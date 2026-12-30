"""B3: one probe decision carries a bounded batch of same-family shapes."""
from __future__ import annotations

from runtime.lab.capability_registry import CapabilityExecutionResult, VerificationFinding
from runtime.orchestration.autonomous_runner import AutonomousRunner
from runtime.planners.observed_planner import get_action_registry, validate_proposal


class _Self:
    target_id = "lab-juice-shop"


def _proposal(*variants: str) -> dict:
    return {
        "action_id": "ACTION-PROBE-001",
        "target_id": "lab-juice-shop",
        "resource_ref": "/rest/products/search",
        "parameter_name": "q",
        "arguments": {
            "payload": "apple'",
            "variants": list(variants),
            "method": "GET",
            "intent_family": "SQLI",
        },
    }


def test_schema_accepts_variants_batch() -> None:
    proposal = _proposal("') OR 1=1--", "')) UNION SELECT 1,2,3--")
    assert get_action_registry().get_action("ACTION-PROBE-001").argument_schema[
        "properties"]["variants"]["maxItems"] == 9
    assert validate_proposal(proposal) == []


def test_schema_still_rejects_variants_on_other_actions() -> None:
    proposal = {
        "action_id": "ACTION-WEB-001",
        "target_id": "lab-juice-shop",
        "resource_ref": "/rest/products/search",
        "parameter_name": "q",
        "arguments": {"method": "GET", "intent_family": "SQLI",
                      "variants": ["x"]},
    }
    assert validate_proposal(proposal) == ["INVALID_ACTION_ARGUMENTS"]


def test_expansion_keeps_order_and_drops_duplicate_shapes() -> None:
    proposal = _proposal("') OR 1=1--", "apple'", "')) UNION SELECT 1,2,3--")
    batch = AutonomousRunner._probe_variants(object(), proposal)
    payloads = [row["arguments"]["payload"] for row in batch]
    assert payloads == ["apple'", "') OR 1=1--", "')) UNION SELECT 1,2,3--"]
    assert all("variants" not in row["arguments"] for row in batch)


def test_expansion_caps_at_ten_shapes() -> None:
    proposal = _proposal(*[f"shape-{index}" for index in range(20)])
    batch = AutonomousRunner._probe_variants(object(), proposal)
    assert len(batch) == 10


def _finding(classification: str, fid: str) -> VerificationFinding:
    return VerificationFinding(
        finding_id=fid, family="IMPACT_PROBE", classification=classification,
        resource_ref="/rest/products/search", input_ref="q",
        source_observation_refs=[], verification_action="ACTION-PROBE-001",
        result_evidence_refs=[], confidence=0.5, limitations=[], reason="r")


def test_merge_keeps_every_finding_and_leads_with_best() -> None:
    neg = CapabilityExecutionResult(
        action_id="ACTION-PROBE-001", target_id="lab-juice-shop",
        outcome="SUCCESS", classification="NEGATIVE",
        findings=[_finding("NEGATIVE", "F1")],
        details={"probe_outcome": "TESTED_NEGATIVE"},
        evidence_ids=["EV-1"], duration_ms=10)
    pos = CapabilityExecutionResult(
        action_id="ACTION-PROBE-001", target_id="lab-juice-shop",
        outcome="SUCCESS", classification="IMPACT_PROVEN",
        findings=[_finding("IMPACT_PROVEN", "F2")],
        details={"probe_outcome": "SIGNAL"},
        evidence_ids=["EV-2"], duration_ms=20)
    merged = AutonomousRunner._merge_probe_results(_Self(), [neg, pos])
    assert merged.classification == "IMPACT_PROVEN"
    assert [f.finding_id for f in merged.findings] == ["F1", "F2"]
    assert merged.evidence_ids == ["EV-1", "EV-2"]
    assert merged.details["probe_outcome"] == "SIGNAL"
    assert merged.duration_ms == 30


def test_merge_fails_closed_when_every_variant_was_blocked() -> None:
    merged = AutonomousRunner._merge_probe_results(_Self(), [])
    assert merged.classification == "INCONCLUSIVE"
    assert merged.details["probe_outcome"] == "COVERAGE_FAMILY_EXHAUSTED"


def test_harness_arguments_accept_variants() -> None:
    from runtime.planners.harness_adapter import Arguments
    parsed = Arguments(payload='x', variants=['a', 'b'])
    assert parsed.variants == ['a', 'b']



class _RuleSelf:
    def __init__(self) -> None:
        from runtime.lab.coverage_ledger import CoverageLedger
        self.coverage_ledger = CoverageLedger()
        self._surface_cooldowns = {}
        self._coverage_duplicate_count = 0


def _scope(payload_fp: str) -> dict:
    return {
        'endpoint': '/rest/products/search', 'parameter': 'q', 'method': 'GET',
        'identity': 'seed:user', 'family': 'SQLI', 'payload_fp': payload_fp,
    }


def _spend_family(self_) -> None:
    for index in range(10):
        self_.coverage_ledger.record(**_scope(f'fp-{index}'), outcome='TESTED_NEGATIVE')


def test_family_exhaustion_arms_a_surface_cooldown() -> None:
    from runtime.orchestration.autonomous_runner import SURFACE_COOLDOWN_ROUNDS
    self_ = _RuleSelf()
    _spend_family(self_)
    assert AutonomousRunner._coverage_block_for(self_, _scope('new'), 5) == 'COVERAGE_FAMILY_EXHAUSTED'
    key = ('/rest/products/search', 'q', 'SQLI')
    assert self_._surface_cooldowns[key] == 5 + SURFACE_COOLDOWN_ROUNDS


def test_surface_is_closed_during_the_cooldown_window() -> None:
    self_ = _RuleSelf()
    _spend_family(self_)
    AutonomousRunner._coverage_block_for(self_, _scope('new'), 5)
    for iteration in range(6, 5 + 4):
        assert AutonomousRunner._coverage_block_for(
            self_, _scope('new'), iteration) == 'SURFACE_IN_COOLDOWN'


def test_other_surfaces_are_not_closed() -> None:
    self_ = _RuleSelf()
    _spend_family(self_)
    AutonomousRunner._coverage_block_for(self_, _scope('new'), 5)
    other = dict(_scope('new'), endpoint='/api/BasketItems', parameter='basketId')
    assert AutonomousRunner._coverage_block_for(self_, other, 6) is None



def test_combined_resource_form_maps_to_one_surface() -> None:
    from runtime.orchestration.autonomous_runner import canonical_surface
    assert canonical_surface('/rest/products/search|q', 'q') == ('/rest/products/search', 'q')
    assert canonical_surface('/rest/products/search|q', '/rest/products/search|q') == (
        '/rest/products/search', 'q')
    assert canonical_surface('/api/BasketItems', 'basketId') == ('/api/BasketItems', 'basketId')

