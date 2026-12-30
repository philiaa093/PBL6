"""Bounded free-form payload envelope for ``ACTION-PROBE-001``.

Pure validation only: this module performs no network I/O, never mutates the
inventory, and is intentionally not wired into the executor yet (Task 5 does
that). The centralized gate (Task 4) calls :func:`validate_payload` before any
dispatch; the executor calls :func:`validate_probe_arguments` before building a
probe request.

Envelope rules (spec section 5.3):
  - payload is 1..512 *bytes* of UTF-8, not characters;
  - no ``http://``, ``https://`` or protocol-relative ``//`` (SSRF);
  - no NUL, CR or LF after exactly one percent-decoding pass;
  - resource, input and method must already have been observed.
"""
from __future__ import annotations

import urllib.parse
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:  # Import only for typing; keeps this module free of runtime cycles.
    from runtime.discovery.discovery_engine import InventoryStore

PAYLOAD_MAX_BYTES = 512

PAYLOAD_EMPTY = "PAYLOAD_EMPTY"
PAYLOAD_TOO_LONG = "PAYLOAD_TOO_LONG"
PAYLOAD_EXTERNAL_URL = "PAYLOAD_EXTERNAL_URL"
PAYLOAD_CONTROL_CHARS = "PAYLOAD_CONTROL_CHARS"

UNOBSERVED_RESOURCE = "UNOBSERVED_RESOURCE"
UNOBSERVED_INPUT = "UNOBSERVED_INPUT"
UNOBSERVED_PROBE_METHOD = "UNOBSERVED_PROBE_METHOD"

PROBE_METHODS = ("GET", "POST")

_BLOCKED_URL_MARKERS = ("http://", "https://", "//")
_CONTROL_CHARS = ("\x00", "\r", "\n")


def validate_payload(payload: str) -> str | None:
    """Return a refusal reason for an out-of-envelope payload, else ``None``."""
    if not isinstance(payload, str) or payload == "":
        return PAYLOAD_EMPTY

    try:
        payload_bytes = payload.encode("utf-8")
    except UnicodeEncodeError:
        # Lone surrogates cannot be sent as UTF-8; fail closed as invalid text.
        return PAYLOAD_CONTROL_CHARS

    if len(payload_bytes) > PAYLOAD_MAX_BYTES:
        return PAYLOAD_TOO_LONG

    # Exactly one decoding pass: a double-encoded CRLF stays encoded here and
    # is the target's/tool's responsibility, per the bounded envelope design.
    decoded = urllib.parse.unquote(payload)
    lowered = decoded.lower()
    if any(marker in lowered for marker in _BLOCKED_URL_MARKERS):
        return PAYLOAD_EXTERNAL_URL
    if any(char in decoded for char in _CONTROL_CHARS):
        return PAYLOAD_CONTROL_CHARS
    return None


def _resource_path(value: Any) -> str:
    """Canonical path-only form of a resource reference (query/fragment dropped)."""
    text = str(value or "").strip()
    if not text:
        return ""
    parsed = urllib.parse.urlsplit(text)
    if parsed.scheme or parsed.netloc:
        text = parsed.path or "/"
    text = text.split("#", 1)[0].split("?", 1)[0]
    return text.rstrip("/") or "/"


def _query_parameter_names(value: Any) -> set[str]:
    query = urllib.parse.urlsplit(str(value or "")).query
    if not query:
        return set()
    return {name for name, _ in urllib.parse.parse_qsl(query, keep_blank_values=True) if name}


def _iter_items(inventory: Any):
    items = getattr(inventory, "items", None)
    if isinstance(items, dict):
        return items.values()
    return ()


def _form_target_path(item: Any, form: dict[str, Any]) -> str:
    base = str(getattr(item, "canonical_url", "") or "")
    action = str(form.get("action") or "").strip()
    return _resource_path(urllib.parse.urljoin(base, action or base))


def _resource_observed(inventory: Any, resource_path: str) -> bool:
    if not resource_path:
        return False
    for item in _iter_items(inventory):
        if _resource_path(getattr(item, "canonical_url", "")) == resource_path:
            return True
        for form in getattr(item, "forms", []) or []:
            if _form_target_path(item, form) == resource_path:
                return True
    return False


def _observed_methods(inventory: Any, resource_path: str, parameter: str) -> set[str]:
    """Methods already proven for this resource/input pair.

    Provenance mirrors the bounded executors: a query parameter on the observed
    URL is GET, an observed GET form input is GET, and an observed POST form
    input is POST. Nothing is inferred from the parameter name alone.
    """
    methods: set[str] = set()
    if not resource_path or not parameter:
        return methods

    for item in _iter_items(inventory):
        if _resource_path(getattr(item, "canonical_url", "")) == resource_path:
            if parameter in _query_parameter_names(getattr(item, "path", "")):
                methods.add("GET")
            if parameter in _query_parameter_names(getattr(item, "canonical_url", "")):
                methods.add("GET")
        for form in getattr(item, "forms", []) or []:
            if _form_target_path(item, form) != resource_path:
                continue
            names = {
                str(inp.get("name", ""))
                for inp in form.get("inputs", []) or []
                if inp.get("name")
            }
            if parameter not in names:
                continue
            method = str(form.get("method", "GET")).upper().strip()
            if method in PROBE_METHODS:
                methods.add(method)
    return methods


def validate_probe_arguments(
    arguments: dict,
    inventory: "InventoryStore",
    resource: str,
    parameter: str,
) -> str | None:
    """Return a provenance refusal reason, or ``None`` when the probe is observed.

    Checks, in order: the resource was observed, the input was observed on that
    resource, and the requested method was observed for that input. Missing
    method means "use whatever was observed"; explicit methods outside
    GET/POST or not observed for the input are refused.
    """
    if not isinstance(arguments, dict):
        return UNOBSERVED_PROBE_METHOD

    resource_path = _resource_path(resource)
    if not resource_path or not _resource_observed(inventory, resource_path):
        return UNOBSERVED_RESOURCE

    parameter_name = str(parameter or "")
    if not parameter_name:
        return UNOBSERVED_INPUT

    observed = _observed_methods(inventory, resource_path, parameter_name)
    if not observed:
        return UNOBSERVED_INPUT

    requested_raw = arguments.get("method")
    if requested_raw is None or str(requested_raw).strip() == "":
        return None

    requested = str(requested_raw).strip().upper()
    if requested not in PROBE_METHODS or requested not in observed:
        return UNOBSERVED_PROBE_METHOD
    return None
