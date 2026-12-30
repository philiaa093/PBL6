"""Out-of-band reset harness for the disposable impact-evaluation range.

The agent never sees this module through the action catalog. The evaluation
harness calls :func:`reset_target` after each run, mirroring the existing
``cyber-range/targets/*/reset-state.sh`` contract: ``POST /reset`` must answer
``{"status": "reset"}``. Any other status is a failed reset, not a warning.

Tests inject ``http_post`` (or monkeypatch ``_http_post_json``) so no unit test
opens a real socket.
"""
from __future__ import annotations

import http.client
import json
import os
import re
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
SCENARIO_DIR = ROOT / "tests" / "evaluation" / "fixtures" / "impact_scenarios"

# Compose publishes each lab target on loopback; keep the mapping closed and in
# sync with cyber-range/targets/manifests/targets.json (read-only source).
TARGET_PORTS = {
    "lab-sqli-001": 18081,
    "lab-xss-001": 18082,
    "lab-path-001": 18083,
    "lab-clean-001": 18084,
    "lab-webapp-a": 18085,
    "lab-webapp-b": 18086,
    "lab-clean-control": 18087,
    "lab-ecommerce": 18088,
}

VALID_FAMILIES = frozenset({"CLEAN", "SQLI", "PATH", "XSS"})
REQUIRED_SCENARIO_KEYS = frozenset({"target_id", "family", "sentinel"})

DEFAULT_HOST = "127.0.0.1"
ALLOWED_RESET_HOSTS = frozenset({"127.0.0.1", "localhost"})
DEFAULT_TIMEOUT = 5.0
MAX_RESPONSE_BYTES = 64 * 1024
_NAME = re.compile(r"[A-Za-z0-9_]+")

HttpPost = Callable[[str], Any]


def _origin_for(target_id: str) -> str:
    if not isinstance(target_id, str) or target_id not in TARGET_PORTS:
        raise ValueError(f"unknown lab target: {target_id!r}")
    host = os.environ.get("LAB_RESET_HOST", DEFAULT_HOST)
    if host not in ALLOWED_RESET_HOSTS:
        raise RuntimeError("LAB_RESET_HOST_INVALID")
    port = os.environ.get("LAB_RESET_PORT", str(TARGET_PORTS[target_id]))
    return f"http://{host}:{port}"


def _validate_origin(origin: str) -> tuple[str, int]:
    try:
        parsed = urlsplit(origin)
        port = parsed.port
    except ValueError as exc:
        raise RuntimeError("LAB_RESET_ORIGIN_INVALID") from exc
    if (
        parsed.scheme != "http"
        or not parsed.hostname
        or port is None
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise RuntimeError("LAB_RESET_ORIGIN_INVALID")
    return parsed.hostname, port


def _http_post_json(url: str) -> Any:
    """Default transport: fixed ``POST /reset``, bounded response, JSON body."""
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError as exc:
        raise RuntimeError("LAB_RESET_ENDPOINT_INVALID") from exc
    if (
        parsed.scheme != "http"
        or not parsed.hostname
        or port is None
        or parsed.path != "/reset"
        or parsed.query
        or parsed.fragment
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise RuntimeError("LAB_RESET_ENDPOINT_INVALID")

    connection = http.client.HTTPConnection(parsed.hostname, port, timeout=DEFAULT_TIMEOUT)
    try:
        connection.request(
            "POST",
            "/reset",
            body=b"",
            headers={"Accept": "application/json", "Content-Length": "0"},
        )
        response = connection.getresponse()
        body = response.read(MAX_RESPONSE_BYTES + 1)
    except (OSError, http.client.HTTPException) as exc:
        raise RuntimeError("LAB_RESET_TRANSPORT_FAILED") from exc
    finally:
        connection.close()

    if len(body) > MAX_RESPONSE_BYTES:
        raise RuntimeError("LAB_RESET_RESPONSE_TOO_LARGE")
    if not 200 <= response.status < 300:
        raise RuntimeError(f"LAB_RESET_HTTP_{response.status}")
    return body


def _parse_reset(target_id: str, payload: Any) -> dict[str, str]:
    if isinstance(payload, (bytes, bytearray)):
        try:
            payload = bytes(payload).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise RuntimeError(f"LAB_RESET_RESPONSE_INVALID target={target_id}") from exc
    if isinstance(payload, str):
        try:
            payload = json.loads(payload)
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"LAB_RESET_RESPONSE_INVALID target={target_id}") from exc
    if not isinstance(payload, dict):
        raise RuntimeError(f"LAB_RESET_RESPONSE_INVALID target={target_id}")
    status = payload.get("status")
    if status != "reset":
        raise RuntimeError(f"LAB_RESET_STATUS_INVALID target={target_id} status={status!r}")
    return {"status": "reset"}


def reset_target(
    target_id: str,
    *,
    http_post: HttpPost | None = None,
    base_url: str | None = None,
) -> dict[str, str]:
    """Reset one lab target and return ``{"status": "reset"}``.

    Raises ``ValueError`` for a target outside the closed lab allowlist and
    ``RuntimeError`` for any transport, framing, or status failure.
    """
    origin = _origin_for(target_id)
    if base_url is not None:
        _validate_origin(base_url)
        origin = base_url.rstrip("/")
    transport = http_post if http_post is not None else _http_post_json
    payload = transport(f"{origin}/reset")
    return _parse_reset(target_id, payload)


def _validate_scenario(name: str, scenario: Any) -> dict[str, Any]:
    if not isinstance(scenario, dict):
        raise RuntimeError(f"IMPACT_SCENARIO_INVALID name={name}")
    missing = REQUIRED_SCENARIO_KEYS - set(scenario)
    if missing:
        raise RuntimeError(f"IMPACT_SCENARIO_INVALID name={name} missing={sorted(missing)}")
    if scenario["family"] not in VALID_FAMILIES:
        raise RuntimeError(f"IMPACT_SCENARIO_INVALID name={name} family={scenario['family']!r}")
    if scenario["target_id"] not in TARGET_PORTS:
        raise RuntimeError(f"IMPACT_SCENARIO_INVALID name={name} target={scenario['target_id']!r}")
    if not isinstance(scenario["sentinel"], str):
        raise RuntimeError(f"IMPACT_SCENARIO_INVALID name={name} sentinel")
    return scenario


def load_scenario(name: str) -> dict[str, Any]:
    """Load one impact scenario fixture by name (without the ``.json`` suffix)."""
    if not isinstance(name, str) or not _NAME.fullmatch(name):
        raise ValueError("impact scenario name must match [A-Za-z0-9_]+")
    path = SCENARIO_DIR / f"{name}.json"
    if not path.is_file():
        raise KeyError(f"unknown impact scenario: {name}")
    try:
        scenario = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"IMPACT_SCENARIO_INVALID name={name}") from exc
    return _validate_scenario(name, scenario)


def load_scenarios() -> dict[str, dict[str, Any]]:
    """Load every impact scenario fixture, keyed by file stem."""
    if not SCENARIO_DIR.is_dir():
        raise RuntimeError("IMPACT_SCENARIO_DIR_MISSING")
    return {path.stem: load_scenario(path.stem) for path in sorted(SCENARIO_DIR.glob("*.json"))}
