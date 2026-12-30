"""Two-mode assistant endpoints. ANALYST reads; OPERATOR may only propose.

Run is a lookup parameter, not part of the URL. Mode is fixed when the session
is created; a chat turn cannot switch it. Transcripts are local, append-only and
never enter a run's evidence package.
"""
from __future__ import annotations

from threading import BoundedSemaphore

from fastapi import APIRouter, HTTPException, Request, Response
from starlette.concurrency import run_in_threadpool

from dashboards.app.backend.request_guards import _body, _local
from dashboards.app.backend.models import (
    AssistantChatResponse,
    AssistantSessionResponse,
    AssistantTranscriptResponse,
    ExploitChatResponse,
    ExploitContextResponse,
    ExploitTranscriptResponse,
)
from runtime.analysis.analyst import AnalystError
from runtime.chat.assistant import AssistantService
from runtime.chat.finding_context import resolve_finding_context
from runtime.chat.guards import ChatError
from runtime.chat.opencode_agent import OpenCodeAgentService


def create_router(run_manager, run_index, service: AssistantService | None = None,
                  exploit_service: OpenCodeAgentService | None = None) -> APIRouter:
    service = service or AssistantService(run_manager, run_index)
    exploit_service = exploit_service or OpenCodeAgentService()
    router = APIRouter(prefix="/api/assistant", tags=["Assistant"])
    slots = BoundedSemaphore(2)

    async def invoke(function, *args):
        try:
            return await run_in_threadpool(function, *args)
        except AnalystError as error:
            raise HTTPException(error.status, error.code) from None

    @router.post("/sessions", response_model=AssistantSessionResponse)
    async def create_session(request: Request, response: Response):
        """Open a fixed-mode assistant session.

        ANALYST reads recorded runs. OPERATOR requires boolean `confirm: true`
        and adds only `propose_verification` for a recorded finding. This opens
        a pending verification session. Confirmation grants no plan approval,
        execution, credential release or gate override. Chat cannot change mode.
        """
        value = await _body(request)
        mode = value.get("mode", "ANALYST")
        if not set(value) <= {"mode", "confirm"} or not isinstance(mode, str):
            raise HTTPException(422, "Invalid assistant session request")
        if "confirm" in value and type(value["confirm"]) is not bool:
            raise HTTPException(422, "Invalid assistant session request")
        if mode == "OPERATOR" and value.get("confirm") is not True:
            raise HTTPException(403, "Operator session requires explicit confirmation")
        response.headers["Cache-Control"] = "no-store"
        return await invoke(service.create_session, mode)

    @router.post("/chat", response_model=AssistantChatResponse)
    async def chat(request: Request, response: Response):
        value = await _body(request, limit=8192)
        if (not set(value) <= {"session_id", "mode", "run_id", "question"}
                or not isinstance(value.get("question"), str)):
            raise HTTPException(422, "Invalid assistant chat request")
        for key in ("session_id", "mode", "run_id"):
            if value.get(key) is not None and not isinstance(value[key], str):
                raise HTTPException(422, "Invalid assistant chat request")
        response.headers["Cache-Control"] = "no-store"

        def answer() -> dict:
            if not slots.acquire(blocking=False):
                raise ChatError("Assistant is busy", 429)
            try:
                return service.chat(value.get("session_id"), value.get("mode"),
                                    value.get("run_id"), value["question"])
            finally:
                slots.release()

        return await invoke(answer)

    @router.get("/sessions/{session_id}", response_model=AssistantTranscriptResponse)
    async def transcript(session_id: str, request: Request, response: Response):
        _local(request, False)
        response.headers["Cache-Control"] = "no-store"
        session = await invoke(service.store.get, session_id)
        return {key: session[key] for key in ("session_id", "mode", "created_at_utc", "turns")}

    @router.post("/exploit", response_model=ExploitChatResponse)
    async def exploit_chat(request: Request, response: Response):
        """Run one question through OpenCode with the newest confirmed finding."""
        value = await _body(request, limit=8192)
        if (not set(value) <= {"session_id", "question", "run_id"}
                or not isinstance(value.get("question"), str)):
            raise HTTPException(422, "Invalid exploit chat request")
        for key in ("session_id", "run_id"):
            if value.get(key) is not None and not isinstance(value[key], str):
                raise HTTPException(422, "Invalid exploit chat request")
        context = await run_in_threadpool(resolve_finding_context, run_manager, run_index,
                                          value.get("run_id"))
        response.headers["Cache-Control"] = "no-store"
        result = await invoke(exploit_service.ask, value.get("session_id"),
                              value["question"], context)
        return {**result, "context": context}

    @router.get("/exploit/context", response_model=ExploitContextResponse)
    async def exploit_context(request: Request, response: Response, run_id: str | None = None):
        _local(request, False)
        response.headers["Cache-Control"] = "no-store"
        context = await run_in_threadpool(resolve_finding_context, run_manager, run_index, run_id)
        return {"context": context}

    @router.get("/exploit/sessions/{session_id}", response_model=ExploitTranscriptResponse)
    async def exploit_transcript(session_id: str, request: Request, response: Response):
        _local(request, False)
        response.headers["Cache-Control"] = "no-store"
        return await invoke(exploit_service.transcript, session_id)

    return router
