"""Typed parameter/form contract for web verification requests.

Crawlers produce form metadata only; this module turns one observed form into an
explicit contract (method, path, encoding, fields, session, source) and renders
the exact request body. The planner never concatenates form fields itself.
"""
from __future__ import annotations

import json
import re
import urllib.parse
import uuid
from dataclasses import dataclass, field
from typing import Any

URLENCODED = "application/x-www-form-urlencoded"
MULTIPART = "multipart/form-data"
JSON = "application/json"

_SUPPORTED_ENCODINGS = {URLENCODED, MULTIPART, JSON}
_SENSITIVE = ("token", "csrf", "password", "secret", "session", "auth")


class ContractError(ValueError):
    """Raised when a form cannot be rendered without guessing."""


def _sensitive(name: str) -> bool:
    return any(part in name.lower() for part in _SENSITIVE)


def normalize_enctype(value: Any) -> str:
    raw = str(value or "").split(";", 1)[0].strip().lower()
    return raw if raw in _SUPPORTED_ENCODINGS else URLENCODED


@dataclass(frozen=True)
class FieldSpec:
    name: str
    type: str = "text"
    value: str | None = None
    required: bool = False
    disabled: bool = False
    min_value: float | None = None
    max_value: float | None = None
    step: float | None = None
    pattern: str | None = None
    maxlength: int | None = None


def _number(value: Any) -> float | None:
    if value is None or str(value).strip() == "":
        return None
    try:
        return float(str(value))
    except (TypeError, ValueError):
        return None


def _integer(value: Any) -> int | None:
    number = _number(value)
    return int(number) if number is not None and number.is_integer() else None


_NUMERIC_TYPES = {"number", "range", "decimal", "integer"}


@dataclass(frozen=True)
class EndpointContract:
    method: str
    path: str
    content_type: str
    fields: tuple[FieldSpec, ...]
    session_id: str | None = None
    source_url: str | None = None

    @classmethod
    def from_form(cls, form: dict[str, Any], *, path: str) -> "EndpointContract":
        if not isinstance(form, dict):
            raise ContractError("FORM_NOT_A_CONTRACT")
        method = str(form.get("method", "GET") or "GET").upper().strip()
        fields: list[FieldSpec] = []
        for raw in form.get("inputs", []) or []:
            if not isinstance(raw, dict):
                continue
            name = str(raw.get("name", "")).strip()
            if not name:
                continue
            stored = raw.get("value")
            value = str(stored)[:512] if isinstance(stored, (str, int, float)) else None
            if value is None:
                options = raw.get("options") or []
                selected = [str(o.get("value", "")) for o in options
                            if isinstance(o, dict) and o.get("selected")
                            and str(o.get("value", ""))]
                nonempty = [str(o.get("value", "")) for o in options
                            if isinstance(o, dict) and str(o.get("value", ""))]
                value = selected[0] if selected else (nonempty[0] if nonempty else None)
            fields.append(FieldSpec(
                name=name,
                type=str(raw.get("type", "text") or "text").lower(),
                value=value,
                required=bool(raw.get("required")),
                disabled=bool(raw.get("disabled")),
                min_value=_number(raw.get("min")),
                max_value=_number(raw.get("max")),
                step=_number(raw.get("step")),
                pattern=(str(raw.get("pattern")) if raw.get("pattern") else None),
                maxlength=_integer(raw.get("maxlength")),
            ))
        if not fields:
            raise ContractError("CONTRACT_HAS_NO_FIELDS")
        return cls(
            method=method,
            path=path,
            content_type=normalize_enctype(form.get("enctype")),
            fields=tuple(fields),
            session_id=form.get("session_id"),
            source_url=form.get("source_url"),
        )

    def belongs_to(self, session_id: str | None) -> bool:
        """A contract without an owner is only usable without a session."""
        if session_id is None:
            return self.session_id is None
        return self.session_id == session_id

    def field_names(self) -> set[str]:
        return {item.name for item in self.fields if not item.disabled}

    def defaults(self) -> dict[str, str]:
        values: dict[str, str] = {}
        for item in self.fields:
            if item.disabled:
                continue
            if item.value is not None and item.value != "":
                values[item.name] = item.value
            elif item.type in {"number", "range", "hidden"} or item.name.lower().endswith("_id") \
                    or item.name.lower() == "quantity":
                values[item.name] = "1"
            else:
                values[item.name] = "test"
        return values

    def merge(self, overrides: dict[str, str]) -> dict[str, str]:
        values = self.defaults()
        for name, value in overrides.items():
            if name in self.field_names():
                values[name] = str(value)
        return values

    def validate(self, values: dict[str, str]) -> str | None:
        for item in self.fields:
            if item.disabled or not item.required:
                continue
            if not str(values.get(item.name, "")).strip():
                return f"MISSING_REQUIRED_FIELD:{item.name}"
        return None

    def validate_value(self, name: str, value: Any) -> str | None:
        """Check one value against the observed field type and constraints."""
        spec = next((item for item in self.fields if item.name == name), None)
        if spec is None:
            return f"UNKNOWN_FIELD:{name}"
        if spec.disabled:
            return f"DISABLED_FIELD:{name}"
        text = str(value if value is not None else "").strip()
        if not text:
            return f"EMPTY_VALUE:{name}" if spec.required else None
        if spec.type in _NUMERIC_TYPES:
            if not re.fullmatch(r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)", text):
                return f"INVALID_TYPE:{name}=number"
            number = float(text)
            if spec.min_value is not None and number < spec.min_value:
                return f"BELOW_MIN:{name}={spec.min_value:g}"
            if spec.max_value is not None and number > spec.max_value:
                return f"ABOVE_MAX:{name}={spec.max_value:g}"
            step = spec.step if spec.step is not None else 1.0
            if step > 0:
                base = spec.min_value if spec.min_value is not None else 0.0
                if abs((number - base) / step - round((number - base) / step)) > 1e-9:
                    return f"STEP_MISMATCH:{name}={step:g}"
            return None
        if spec.maxlength is not None and len(text) > spec.maxlength:
            return f"TOO_LONG:{name}>{spec.maxlength}"
        if spec.pattern:
            try:
                if re.fullmatch(spec.pattern, text) is None:
                    return f"PATTERN_MISMATCH:{name}"
            except re.error:
                return None
        return None

    def validate_values(self, values: dict[str, str]) -> str | None:
        missing = self.validate(values)
        if missing is not None:
            return missing
        for name, value in values.items():
            error = self.validate_value(name, value)
            if error is not None:
                return error
        return None

    def summary(self) -> dict[str, Any]:
        """Planner-facing contract: constraints and examples, never secrets."""
        examples = self.defaults()
        fields: list[dict[str, Any]] = []
        for item in self.fields:
            if any(part in item.name.lower()
                   for part in ("token", "csrf", "password", "secret", "session")):
                continue
            entry: dict[str, Any] = {
                "name": item.name,
                "type": item.type,
                "required": item.required,
                "example": examples.get(item.name),
            }
            if item.min_value is not None:
                entry["min"] = item.min_value
            if item.max_value is not None:
                entry["max"] = item.max_value
            if item.step is not None:
                entry["step"] = item.step
            if item.maxlength is not None:
                entry["maxlength"] = item.maxlength
            if item.pattern is not None:
                entry["pattern"] = item.pattern
            fields.append(entry)
        return {
            "method": self.method,
            "path": self.path,
            "content_type": self.content_type,
            "fields": fields,
        }

    def render(self, values: dict[str, str]) -> tuple[str, bytes]:
        """Return (content_type, body) for this contract, without guessing."""
        for item in self.fields:
            if item.disabled:
                values.pop(item.name, None)
        missing = self.validate(values)
        if missing is not None:
            raise ContractError(missing)
        if self.content_type == JSON:
            return JSON, json.dumps(values, separators=(",", ":")).encode("utf-8")
        if self.content_type == MULTIPART:
            boundary = f"PBL6BOUNDARY{uuid.uuid4().hex}"
            chunks: list[bytes] = []
            for name, value in values.items():
                chunks.append(
                    f"--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n"
                    f"{value}\r\n".encode("utf-8"))
            chunks.append(f"--{boundary}--\r\n".encode("utf-8"))
            return f"{MULTIPART}; boundary={boundary}", b"".join(chunks)
        return URLENCODED, urllib.parse.urlencode(values).encode("utf-8")


def find_contract(
    inventory: Any,
    *,
    resource: str,
    parameter: str,
    method: str,
    session_id: str | None,
) -> tuple[dict[str, Any] | None, bool]:
    """Return (form, saw_cross_session) for the active session.

    Forms observed by an unauthenticated crawler are not merged into the
    session-owned form: they are ignored when a session is active.
    """
    resource_path = urllib.parse.urlsplit(resource).path or "/"
    saw_other = False
    for item in getattr(inventory, "items", {}).values():
        base = str(getattr(item, "canonical_url", "") or "")
        for form in getattr(item, "forms", []) or []:
            if not isinstance(form, dict):
                continue
            if str(form.get("method", "GET")).upper().strip() != method:
                continue
            target = urllib.parse.urljoin(base, str(form.get("action") or "").strip() or base)
            if (urllib.parse.urlsplit(target).path or "/") != resource_path:
                continue
            names = {
                str(inp.get("name", ""))
                for inp in form.get("inputs", []) or []
                if isinstance(inp, dict) and inp.get("name")
            }
            if parameter not in names:
                continue
            if session_id is None:
                if form.get("session_id") is None:
                    return form, False
                saw_other = True
                continue
            if form.get("session_id") == session_id:
                return form, False
            saw_other = True
    return None, saw_other


class EndpointRegistry:
    """Minimal target model: contracts keyed by method, path and session."""

    def __init__(self, contracts: list[EndpointContract]) -> None:
        self.contracts = list(contracts)

    @classmethod
    def from_inventory(cls, inventory: Any) -> "EndpointRegistry":
        seen: set[tuple[Any, ...]] = set()
        contracts: list[EndpointContract] = []
        for item in getattr(inventory, "items", {}).values():
            base = str(getattr(item, "canonical_url", "") or "")
            for form in getattr(item, "forms", []) or []:
                if not isinstance(form, dict):
                    continue
                target = urllib.parse.urljoin(base, str(form.get("action") or "").strip() or base)
                path = urllib.parse.urlsplit(target).path or "/"
                try:
                    contract = EndpointContract.from_form(form, path=path)
                except ContractError:
                    continue
                key = (
                    contract.method, contract.path, contract.content_type,
                    tuple((f.name, f.type, f.value, f.required, f.disabled,
                           f.min_value, f.max_value, f.step) for f in contract.fields),
                    contract.session_id, contract.source_url,
                )
                if key in seen:
                    continue
                seen.add(key)
                contracts.append(contract)
        return cls(contracts)

    def select(
        self,
        *,
        path: str,
        method: str,
        parameter: str | None = None,
        session_id: str | None = None,
    ) -> EndpointContract | None:
        for contract in self.contracts:
            if contract.method != method.upper() or contract.path != path:
                continue
            if not contract.belongs_to(session_id):
                continue
            if parameter is not None and parameter not in contract.field_names():
                continue
            return contract
        return None

    def has_cross_session(
        self, *, path: str, method: str, parameter: str, session_id: str | None,
    ) -> bool:
        return any(
            contract.method == method.upper()
            and contract.path == path
            and parameter in contract.field_names()
            and not contract.belongs_to(session_id)
            for contract in self.contracts
        )

    def summaries(self) -> list[dict[str, Any]]:
        return [contract.summary() for contract in self.contracts]
