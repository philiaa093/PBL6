"""VERIFICATION_PLAN_V1: a declared, bounded verification plan.

A plan is inert data. Nothing in this module executes a command, opens a target
connection or writes evidence. Every plan must say what will run, why, what
effect is expected, and which benign control is paired with it; a plan without a
control is rejected rather than downgraded.
"""
from __future__ import annotations

import re

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from runtime.findings.lifecycle import EVIDENCE_ID, FINDING_ID, SESSION_ID


PLAN_SCHEMA = "VERIFICATION_PLAN_V1"
REQUIRED_FIELDS = ("command", "why", "expected_effect", "control")
MAX_COMMAND = 512
MAX_TEXT = 1000
_CONTROL_CHARS = re.compile(r"[\x00\r\n]")


class PlanError(ValueError):
    def __init__(self, code: str, status: int = 422):
        super().__init__(code)
        self.code, self.status = code, status


class ControlSpec(BaseModel):
    """The benign counterpart. Its output must be comparable to the action."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    command: str = Field(min_length=1, max_length=MAX_COMMAND)
    expected: str = Field(min_length=1, max_length=MAX_TEXT)

    @field_validator("command")
    @classmethod
    def single_line(cls, value: str) -> str:
        if not value.strip() or _CONTROL_CHARS.search(value):
            raise ValueError("control command must be one non-blank line")
        return value

    @field_validator("expected")
    @classmethod
    def non_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("control expectation must not be blank")
        return value


class VerificationPlan(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: str
    session_id: str
    finding_id: str
    command: str = Field(min_length=1, max_length=MAX_COMMAND)
    why: str = Field(min_length=1, max_length=MAX_TEXT)
    expected_effect: str = Field(min_length=1, max_length=MAX_TEXT)
    control: ControlSpec
    evidence_refs: list[str] = Field(default_factory=list, max_length=32)

    @field_validator("schema_version")
    @classmethod
    def known_schema(cls, value: str) -> str:
        if value != PLAN_SCHEMA:
            raise ValueError("unknown verification plan schema")
        return value

    @field_validator("session_id")
    @classmethod
    def known_session(cls, value: str) -> str:
        if not SESSION_ID.fullmatch(value):
            raise ValueError("invalid verification session")
        return value

    @field_validator("finding_id")
    @classmethod
    def known_finding(cls, value: str) -> str:
        if not FINDING_ID.fullmatch(value):
            raise ValueError("invalid finding identity")
        return value

    @field_validator("command")
    @classmethod
    def single_line(cls, value: str) -> str:
        if not value.strip() or _CONTROL_CHARS.search(value):
            raise ValueError("command must be one non-blank line")
        return value

    @field_validator("why", "expected_effect")
    @classmethod
    def non_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("plan narrative must not be blank")
        return value

    @field_validator("evidence_refs")
    @classmethod
    def known_evidence(cls, value: list[str]) -> list[str]:
        if any(not EVIDENCE_ID.fullmatch(item) for item in value):
            raise ValueError("invalid evidence reference")
        if len(set(value)) != len(value):
            raise ValueError("duplicate evidence reference")
        return value

    @model_validator(mode="after")
    def control_differs(self) -> "VerificationPlan":
        if self.control.command.strip() == self.command.strip():
            raise ValueError("control must differ from the action command")
        return self


def validate_plan(value: object, *, session_id: str, finding_id: str,
                  known_evidence: set[str] | None = None) -> dict:
    """Validate one plan against its session, finding and recorded evidence."""
    if not isinstance(value, dict):
        raise PlanError("Verification plan must be an object")
    try:
        plan = VerificationPlan.model_validate(value)
    except ValidationError:
        raise PlanError("Invalid verification plan") from None
    if plan.session_id != session_id or plan.finding_id != finding_id:
        raise PlanError("Verification plan identity mismatch")
    if known_evidence is not None and any(ref not in known_evidence for ref in plan.evidence_refs):
        raise PlanError("Verification plan cites unknown evidence")
    return plan.model_dump()
