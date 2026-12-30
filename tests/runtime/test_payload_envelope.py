"""Offline envelope checks for bounded ``ACTION-PROBE-001`` payloads.

No gate, no network: only byte bounds, URL/control-character refusal, and
inventory provenance for the observed resource/input/method pair.
"""
from __future__ import annotations

import pytest

from runtime.discovery.discovery_engine import InventoryItem, InventoryStore
from runtime.safety.payload_envelope import (
    PAYLOAD_MAX_BYTES,
    validate_payload,
    validate_probe_arguments,
)


def item(canonical_url: str, path: str, forms: list[dict] | None = None) -> InventoryItem:
    return InventoryItem(
        canonical_url=canonical_url,
        path=path,
        method="GET",
        source_observation_id="OBS-ENVELOPE-001",
        parent_url=None,
        depth=0,
        status_code=200,
        content_type="text/html",
        body_bytes=512,
        truncated=False,
        forms=forms or [],
        links_found=[],
        redirect_to=None,
        discovered_at_utc="2026-12-12T00:00:00Z",
        redacted=True,
    )


@pytest.fixture
def inventory() -> InventoryStore:
    store = InventoryStore()
    # Observed GET query input: /search?q=...
    store.record_item(item("http://127.0.0.1:18088/search?q=test", "/search?q=test"))
    # Observed GET form input on the same path it submits to.
    store.record_item(item(
        "http://127.0.0.1:18088/catalog",
        "/catalog",
        forms=[{
            "action": "/catalog",
            "method": "GET",
            "inputs": [{"name": "term", "type": "text"}],
            "is_same_origin": True,
        }],
    ))
    # Observed POST form input with a control field that must never be probed.
    store.record_item(item(
        "http://127.0.0.1:18088/feedback",
        "/feedback",
        forms=[{
            "action": "/feedback",
            "method": "POST",
            "inputs": [
                {"name": "message", "type": "text"},
                {"name": "csrf", "type": "hidden"},
            ],
            "is_same_origin": True,
        }],
    ))
    return store


def test_payload_max_bytes_is_512() -> None:
    assert PAYLOAD_MAX_BYTES == 512


@pytest.mark.parametrize("payload, reason", [
    ("", "PAYLOAD_EMPTY"),
    ("a" * 512, None),
    ("a" * 513, "PAYLOAD_TOO_LONG"),
    ("a" * 511 + "é", "PAYLOAD_TOO_LONG"),          # 512 characters, 513 bytes
    ("a" * 510 + "é", None),                        # 512 bytes exactly
    ("http://evil.invalid", "PAYLOAD_EXTERNAL_URL"),
    ("https://evil.invalid", "PAYLOAD_EXTERNAL_URL"),
    ("HTTP://EVIL.INVALID", "PAYLOAD_EXTERNAL_URL"),
    ("http%3A%2F%2Fevil.invalid", "PAYLOAD_EXTERNAL_URL"),
    ("//evil.invalid", "PAYLOAD_EXTERNAL_URL"),
    ("/search?next=//evil.invalid", "PAYLOAD_EXTERNAL_URL"),
    ("a\r\nb", "PAYLOAD_CONTROL_CHARS"),
    ("a\nb", "PAYLOAD_CONTROL_CHARS"),
    ("a%0d%0ab", "PAYLOAD_CONTROL_CHARS"),
    ("a%0D%0Ab", "PAYLOAD_CONTROL_CHARS"),
    ("a\x00b", "PAYLOAD_CONTROL_CHARS"),
    ("a%00b", "PAYLOAD_CONTROL_CHARS"),
    ("' OR 1=1--", None),
    ("<script>alert(1)</script>", None),
    # The envelope does not interpret payload semantics: a traversal string is
    # only impact when the response contains the sentinel planted for the lab.
    ("../../PBL6_SENTINEL.txt", None),
])
def test_validate_payload(payload: str, reason: str | None) -> None:
    assert validate_payload(payload) == reason


def test_observed_get_input_is_accepted(inventory: InventoryStore) -> None:
    assert validate_probe_arguments(
        {"payload": "x", "method": "GET"}, inventory, "/search", "q"
    ) is None


def test_missing_method_defaults_to_observed_input(inventory: InventoryStore) -> None:
    assert validate_probe_arguments({"payload": "x"}, inventory, "/search", "q") is None


def test_unobserved_parameter_is_rejected(inventory: InventoryStore) -> None:
    assert validate_probe_arguments(
        {"payload": "x", "method": "GET"}, inventory, "/search", "missing"
    ) == "UNOBSERVED_INPUT"


def test_invented_parameter_on_observed_form_is_rejected(inventory: InventoryStore) -> None:
    assert validate_probe_arguments(
        {"payload": "x", "method": "POST"}, inventory, "/feedback", "subject"
    ) == "UNOBSERVED_INPUT"


def test_unobserved_resource_is_rejected(inventory: InventoryStore) -> None:
    assert validate_probe_arguments(
        {"payload": "x", "method": "GET"}, inventory, "/admin", "q"
    ) == "UNOBSERVED_RESOURCE"


def test_empty_inventory_rejects_every_resource() -> None:
    assert validate_probe_arguments(
        {"payload": "x", "method": "GET"}, InventoryStore(), "/search", "q"
    ) == "UNOBSERVED_RESOURCE"


def test_absolute_same_path_resource_is_accepted(inventory: InventoryStore) -> None:
    assert validate_probe_arguments(
        {"payload": "x", "method": "GET"},
        inventory,
        "http://127.0.0.1:18088/search?q=test",
        "q",
    ) is None


def test_get_form_input_is_accepted(inventory: InventoryStore) -> None:
    assert validate_probe_arguments(
        {"payload": "x", "method": "GET"}, inventory, "/catalog", "term"
    ) is None


def test_post_method_requires_an_observed_post_form(inventory: InventoryStore) -> None:
    assert validate_probe_arguments(
        {"payload": "x", "method": "POST"}, inventory, "/feedback", "message"
    ) is None
    assert validate_probe_arguments(
        {"payload": "x", "method": "GET"}, inventory, "/feedback", "message"
    ) == "UNOBSERVED_PROBE_METHOD"
    assert validate_probe_arguments(
        {"payload": "x", "method": "POST"}, inventory, "/search", "q"
    ) == "UNOBSERVED_PROBE_METHOD"


@pytest.mark.parametrize("method", ["DELETE", "PUT", "PATCH", "HEAD", "POSTX"])
def test_unobserved_or_unsupported_method_is_rejected(inventory: InventoryStore, method: str) -> None:
    assert validate_probe_arguments(
        {"payload": "x", "method": method}, inventory, "/search", "q"
    ) == "UNOBSERVED_PROBE_METHOD"
