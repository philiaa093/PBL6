"""Pydantic AI harness adapter for typed, schema-validated plan output.

The adapter owns only the planner layer: it builds a compact context, asks the
model for a typed plan, and lets the framework validate and retry. Gate,
executor and evidence remain outside and unchanged.
"""
from __future__ import annotations

import json
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator
from pydantic_ai import Agent

from runtime.analysis.app_model import build_app_model
from runtime.analysis.hypotheses import build_hypotheses
from runtime.analysis.hypothesis_tools import select_tools
from runtime.planners.tool_inventory import build_tool_inventory, rank_tool_inventory

SYSTEM_PROMPT = """You are the planning adapter for an isolated lab cyber range.
Return exactly one typed plan for the next action. Use only observed resources and parameters.
For ACTION-PROBE-001, copy resource_ref and parameter_name exactly from the observed parameter list.
ACTION-PROBE-001 requires arguments.payload (1..512 bytes, no URL or CR/LF); method is GET or POST;
intent_family is SQLI, XSS or PATH. To test several same-family shapes in one plan, add
arguments.variants: up to 9 extra payload strings under the same envelope; the platform runs the
payload and each variant once, each with its own control. Use a batch when a family needs several
shapes (for example UNION column counts) instead of spending one plan per shape.
Fill tool_assessment for the tools shown. If a hypothesis matches the observed state, cite its
hypothesis_id and state the expected observation and falsifier in reason_code.
A proposal conveys no approval: the safety gate decides whether it executes.
previous_attempts values are platform outcomes: AUTH_REQUIRED, INPUT_REJECTED, NOT_FOUND
and RATE_LIMITED mean the input was never evaluated; TESTED_NEGATIVE means it was
evaluated and showed no signal; SIGNAL means a verified signal. Do not replay a probe
unchanged unless its outcome was TESTED_NEGATIVE or SIGNAL. INPUT_REJECTED means the
request contract (encoding/field shape) was wrong, not merely the payload value.
endpoint_contracts lists observed field types, constraints and one example value;
choose values that satisfy them. CONTRACT_REJECTED means the platform refused the
value before dispatch. The platform renders the request body; never build it yourself.
services lists observed service facts; a non-empty services list means service_observed."""


class ToolAssessment(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action_id: str
    applicable: bool
    reason_code: str | None = None
    rationale: str | None = Field(default=None, max_length=200)


class Subgoal(BaseModel):
    model_config = ConfigDict(extra="forbid")

    subgoal_id: str
    statement: str
    success_predicate: str | None = None


class PlanStep(BaseModel):
    model_config = ConfigDict(extra="forbid")

    step: int
    action_id: str
    linked_subgoal_id: str | None = None


class Arguments(BaseModel):
    model_config = ConfigDict(extra="forbid")

    payload: str | None = Field(default=None, max_length=512)
    variants: list[str] | None = Field(default=None, max_length=9)
    method: Literal["GET", "POST"] | None = None
    intent_family: Literal["SQLI", "XSS", "PATH"] | None = None
    probe_family: str | None = None
    view: Literal["PAGE_POSTURE"] | None = None


class HarnessPlan(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"] = "1.0"
    plan_id: str
    objective_id: str
    action_id: str
    target_id: str
    reason_code: str
    confidence: float = Field(ge=0, le=1)
    hypothesis_id: str | None = None
    resource_ref: str | None = None
    parameter_name: str | None = None
    source_observation_id: str | None = None
    tool_assessment: list[ToolAssessment]
    subgoals: list[Subgoal] = Field(default_factory=list)
    steps: list[PlanStep] = Field(default_factory=list)
    arguments: Arguments | None = None

    @model_validator(mode="after")
    def probe_requires_payload(self) -> "HarnessPlan":
        if self.action_id == "ACTION-PROBE-001":
            if self.arguments is None or not self.arguments.payload:
                raise ValueError("ACTION-PROBE-001 requires arguments.payload")
        return self


def _previous_attempts(facts: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], str | None]:
    """Summarise observed probe outcomes so the model can see what already failed."""
    attempts: dict[str, dict[str, Any]] = {}
    feedback: str | None = None
    for fact in facts:
        fact_type = fact.get("fact_type")
        if fact_type == "PROBE_FEEDBACK":
            value = fact.get("value")
            if isinstance(value, str) and value:
                feedback = value[:512]
        elif fact_type == "ACTION_OUTCOME":
            subject = fact.get("subject")
            value = fact.get("value")
            if isinstance(subject, str) and isinstance(value, str):
                attempts.pop(subject, None)
                attempts[subject] = {"subject": subject, "classification": value}
    return list(attempts.values())[-5:], feedback


def build_harness_prompt(
    *,
    facts: list[dict[str, Any]] | None,
    effective_actions: set[str] | frozenset[str] | None,
    objective_id: str,
    target_id: str,
    inventory: list[dict[str, Any]] | None = None,
) -> str:
    """Build a compact context: observed surface, ranked tools, hypotheses."""
    facts = [fact for fact in (facts or []) if isinstance(fact, dict)]
    endpoints = sorted({
        str(fact.get("value")) for fact in facts
        if fact.get("fact_type") == "ENDPOINT" and fact.get("value")
    })
    parameters = sorted({
        f"{fact.get('subject')}|{fact.get('value')}" for fact in facts
        if fact.get("fact_type") == "PARAMETER" and fact.get("subject") and fact.get("value")
    })
    services = sorted({
        str(fact.get("value")) for fact in facts
        if fact.get("fact_type") == "SERVICE" and fact.get("value")
    })
    model = build_app_model(facts)
    hypotheses = build_hypotheses(model, facts)[:3]
    hypothesis_actions = {
        item.get("action", {}).get("action_id")
        for item in hypotheses
        if isinstance(item.get("action"), dict)
    }
    fact_types = {str(fact.get("fact_type")) for fact in facts if fact.get("fact_type")}
    inventory = inventory if inventory is not None else build_tool_inventory()
    allowed = set(effective_actions or ())
    if allowed:
        filtered = [entry for entry in inventory if entry.get("action_id") in allowed]
        if filtered:
            inventory = filtered
    ranked = rank_tool_inventory(inventory, hypothesis_actions, fact_types, limit=12)
    recommendations = select_tools(hypotheses, set(effective_actions or ()))
    previous_attempts, probe_feedback = _previous_attempts(facts)
    contracts: list[dict[str, Any]] = []
    for fact in facts:
        if fact.get("fact_type") != "CONTROL":
            continue
        if not str(fact.get("subject", "")).startswith("ENDPOINT_CONTRACT:"):
            continue
        value = fact.get("value")
        if not isinstance(value, str):
            continue
        try:
            parsed = json.loads(value)
        except (TypeError, ValueError):
            continue
        if isinstance(parsed, dict):
            contracts.append(parsed)
    contracts = contracts[-4:]
    return (
        f"objective_id={objective_id}\ntarget_id={target_id}\n"
        f"endpoints={endpoints}\nparameters={parameters}\nservices={services}\n"
        f"app_model_entities={[entity.get('kind') for entity in model.get('entities', [])]}\n"
        f"app_model_flows={[flow.get('name') for flow in model.get('flows', [])]}\n"
        f"unknowns={model.get('unknowns', [])}\n"
        f"endpoint_contracts={json.dumps(contracts, separators=(',', ':'))}\n"
        f"hypotheses={[item.get('hypothesis_id') for item in hypotheses]}\n"
        f"tool_recommendations={recommendations}\n"
        f"previous_attempts={json.dumps(previous_attempts, separators=(',', ':'))}\n"
        f"probe_feedback={json.dumps(probe_feedback, separators=(',', ':'))}\n"
        f"tool_inventory total={ranked['total_count']} omitted={ranked['omitted_count']} "
        f"omitted_tool_ids={ranked['omitted_tool_ids']}\n"
        f"tools={ranked['entries']}\n"
    )


class HarnessPlannerAdapter:
    """Typed planner adapter; the Pydantic AI agent validates and retries output."""

    def __init__(self, model: Any, *, system_prompt: str = SYSTEM_PROMPT, retries: int = 2) -> None:
        self.agent = Agent(model, output_type=HarnessPlan,
                           system_prompt=system_prompt, retries=retries)

    @classmethod
    def from_provider(
        cls,
        *,
        endpoint: str,
        api_key: str,
        model_name: str,
        timeout: float = 60.0,
    ) -> "HarnessPlannerAdapter":
        from pydantic_ai.models.openai import OpenAIChatModel
        from pydantic_ai.providers.openai import OpenAIProvider

        provider = OpenAIProvider(base_url=endpoint, api_key=api_key)
        model = OpenAIChatModel(model_name, provider=provider,
                                settings={"timeout": timeout})
        return cls(model)

    def propose(
        self,
        *,
        facts: list[dict[str, Any]] | None,
        effective_actions: set[str] | frozenset[str] | None,
        objective_id: str,
        target_id: str,
    ) -> dict[str, Any]:
        prompt = build_harness_prompt(
            facts=facts,
            effective_actions=effective_actions,
            objective_id=objective_id,
            target_id=target_id,
        )
        result = self.agent.run_sync(prompt)
        return result.output.model_dump(exclude_none=True)
