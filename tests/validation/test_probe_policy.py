"""Contract tests for the ADR-020 scoped payload exception.

The exception is data, not a relaxed regex: exactly ACTION-PROBE-001 may carry
`payload` at `argument_schema.properties.payload`; every other action, key
spelling, and nesting still fails the forbidden-field walk.
"""
from __future__ import annotations

import json
from pathlib import Path

from scripts.validation import validate_scaffold as v

ROOT = Path(__file__).resolve().parents[2]


def load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def forbidden(data, relative: str = "actions/catalog/action-catalog.json") -> list[str]:
    errors: list[str] = []
    v._check_forbidden(data, ROOT / relative, errors)
    return errors


def probe_entry() -> dict:
    return {
        "action_id": v.PROBE_ACTION_ID,
        "action_class": "WEB_TEST",
        "argument_schema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "payload": {"type": "string", "minLength": 1, "maxLength": 512},
                "method": {"type": "string", "enum": ["GET", "POST"]},
            },
            "required": ["payload"],
        },
    }


def valid_safety_values(actions: dict) -> dict:
    return {
        "policy": {"lab_mode": True, "public_targets": False, "dry_run": True, "external_network": False},
        "targets": {
            "deny_public_targets": True,
            "deny_external_hosts": True,
            "allowed_target_ids": ["lab-probe-001"],
        },
        "actions": actions,
        "budget": {"max_actions": 100, "max_requests": 2000, "max_rps": 5, "on_exhaustion": "ACTION-END-002"},
        "rate": {"requests_per_second": 5, "burst": 1},
        "kill": {
            "enabled": True,
            "halts_new_actions": True,
            "preserve_evidence": True,
            "activation_action_id": "ACTION-END-003",
        },
    }


def scoped_actions() -> dict:
    return {
        "deny_unknown_actions": True,
        "deny_payload_fields": True,
        "payload_actions": [v.PROBE_ACTION_ID],
        "deny_command_fields": True,
        "allowed_action_ids": sorted(v.ACTION_IDS),
        "action_classes": dict(v.ACTION_CLASSES),
    }


def test_probe_action_is_registered():
    assert v.PROBE_ACTION_ID == "ACTION-PROBE-001"
    assert v.PROBE_ACTION_ID in v.ACTION_IDS
    assert v.ACTION_CLASSES[v.PROBE_ACTION_ID] == "WEB_TEST"


def test_probe_action_is_allowed():
    policy = load_json(ROOT / v.ACTION_ALLOWLIST_PATH)
    assert policy["allowed_action_ids"].count(v.PROBE_ACTION_ID) == 1
    assert policy["payload_actions"] == [v.PROBE_ACTION_ID]
    assert policy["deny_payload_fields"] is True
    assert policy["action_classes"][v.PROBE_ACTION_ID] == "WEB_TEST"


def test_policy_file_is_the_only_owner_of_payload_actions():
    assert forbidden(load_json(ROOT / v.ACTION_ALLOWLIST_PATH), v.ACTION_ALLOWLIST_PATH) == []
    errors = forbidden({"payload_actions": [v.PROBE_ACTION_ID]}, "configs/safety/lab-policy.yaml")
    assert any("forbidden command/payload field payload_actions" in error for error in errors), errors


def test_safety_contract_requires_exactly_one_payload_action():
    values = valid_safety_values(scoped_actions())
    assert v.safety_contract_errors(**values) == []

    for mutated in (None, [], ["ACTION-WEB-001"],
                    [v.PROBE_ACTION_ID, "ACTION-WEB-001"], v.PROBE_ACTION_ID):
        candidate = {**scoped_actions(), "payload_actions": mutated}
        assert "action allowlist unsafe" in v.safety_contract_errors(**valid_safety_values(candidate))

    candidate = {**scoped_actions(), "deny_payload_fields": False}
    assert "action allowlist unsafe" in v.safety_contract_errors(**valid_safety_values(candidate))


def test_probe_schema_payload_is_allowed():
    assert forbidden({"actions": [probe_entry()]}) == []


def test_probe_payload_outside_argument_schema_is_rejected():
    for mutate in (
        lambda entry: entry.update({"payload": "top-level"}),
        lambda entry: entry["argument_schema"].update({"payload": "schema-level"}),
        lambda entry: entry.update({"parameters": {"payload": "parameter-level"}}),
    ):
        entry = probe_entry()
        mutate(entry)
        errors = forbidden({"actions": [entry]})
        assert any("forbidden command/payload field payload" in error for error in errors), errors


def test_payload_in_other_action_is_rejected():
    catalog = load_json(ROOT / "actions/catalog/action-catalog.json")
    web = next(action for action in catalog["actions"] if action["action_id"] == "ACTION-WEB-001")
    web["argument_schema"]["properties"]["payload"] = {"type": "string"}
    errors = forbidden(catalog)
    assert any("forbidden command/payload field payload" in error for error in errors), errors


def test_probe_payload_slot_is_not_class_wide():
    catalog = {"actions": [{
        "action_id": "ACTION-WEB-001",
        "action_class": "WEB_TEST",
        "argument_schema": {"properties": {"payload": {"type": "string"}}},
    }]}
    errors = forbidden(catalog)
    assert any("forbidden command/payload field payload" in error for error in errors), errors


def test_plural_payloads_is_rejected_even_for_probe():
    entry = probe_entry()
    entry["argument_schema"]["properties"]["payloads"] = {"type": "string"}
    errors = forbidden({"actions": [entry]})
    assert any("forbidden command/payload field payloads" in error for error in errors), errors
