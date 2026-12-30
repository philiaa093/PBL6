"""Thread-safe event sink supporting synchronous publishing and asynchronous SSE streaming."""
from __future__ import annotations

import asyncio
from collections import deque
from datetime import datetime, timezone
import json
import re
import threading
from typing import Any, AsyncGenerator, Dict, List, Optional, Set, Tuple
import uuid

from dashboards.app.backend.models import AgentEvent
from runtime.evidence.discovery_recorder import (
    BODY_SNIPPET_OMITTED,
    bounded_snippet,
    _SENSITIVE_HEADER_NAMES,
    _SENSITIVE_PARAM_NAMES,
    redact_secrets,
)


_NUMERIC_USAGE_KEYS = frozenset({
    "prompt_tokens",
    "completion_tokens",
    "total_tokens",
    "input_tokens",
    "output_tokens",
    "max_tokens",
    "cached_tokens",
    "reasoning_tokens",
})
_AUTH_SCHEME_PATTERN = re.compile(r"(?i)\b(Authorization\s*:\s*(?:Bearer|Basic|Token|ApiKey)\s+)([^\s,;\"']+)")
_COOKIE_HEADER_PATTERN = re.compile(r"(?i)\b((?:Set-)?Cookie\s*:\s*)([^\r\n]+)")
_SK_TOKEN_PATTERN = re.compile(r"\bsk-[A-Za-z0-9_\-]{8,}\b")
_JWT_PATTERN = re.compile(r"\beyJ[A-Za-z0-9_\-=]{10,}\.[A-Za-z0-9_\-\.=]+")
_EXTRA_QUERY_SECRET_PATTERN = re.compile(
    r"(?i)([\?&](?:access_token|refresh_token|jwt|apikey|api_key|token|session|csrf_token|_csrf|authenticity_token|password|passwd|secret|key|auth|authorization|credentials?)=)([^&\s]+)"
)
_EXTRA_INLINE_SECRET_PATTERN = re.compile(
    r"(?i)\b(access_token|refresh_token|jwt|apikey|authenticity_token|authorization)=([^\s,;\"'&]+)"
)


def redact_event_payload(obj: Any) -> Any:
    """Redact secrets from event payloads while preserving numeric LLM token counters."""
    if isinstance(obj, dict):
        redacted: Dict[str, Any] = {}
        for k, v in obj.items():
            k_lower = str(k).lower().strip()
            if k_lower == "body_snippet":
                redacted[k] = bounded_snippet(v)["snippet"] if isinstance(v, str) else BODY_SNIPPET_OMITTED
            elif k_lower in _NUMERIC_USAGE_KEYS and type(v) in (int, float) and v >= 0:
                redacted[k] = v
            elif k_lower in _SENSITIVE_PARAM_NAMES or k_lower in _SENSITIVE_HEADER_NAMES:
                redacted[k] = "[REDACTED]"
            elif any(s in k_lower for s in (
                "password", "secret", "token", "session", "csrf",
                "credential", "passwd", "api_key", "apikey", "authorization",
                "cookie", "jwt",
            )):
                redacted[k] = "[REDACTED]"
            else:
                redacted[k] = redact_event_payload(v)
        return redacted
    if isinstance(obj, list):
        return [redact_event_payload(item) for item in obj]
    if isinstance(obj, tuple):
        return tuple(redact_event_payload(item) for item in obj)
    if isinstance(obj, set):
        return {redact_event_payload(item) for item in obj}
    if isinstance(obj, str):
        stripped = obj.lstrip()
        if stripped.startswith('{') or re.match(r'^\[\s*[\[{"]', stripped):
            try:
                structured = json.loads(obj)
                cleaned = redact_event_payload(structured)
                if cleaned != structured:
                    return json.dumps(cleaned, ensure_ascii=False)
            except (ValueError, RecursionError):
                return '[REDACTED]'
        s = _AUTH_SCHEME_PATTERN.sub(r"\1[REDACTED]", obj)
        s = _COOKIE_HEADER_PATTERN.sub(r"\1[REDACTED]", s)
        s = _SK_TOKEN_PATTERN.sub("[REDACTED]", s)
        s = _JWT_PATTERN.sub("[REDACTED]", s)
        s = _EXTRA_QUERY_SECRET_PATTERN.sub(r"\1[REDACTED]", s)
        s = _EXTRA_INLINE_SECRET_PATTERN.sub(r"\1=[REDACTED]", s)
        return redact_secrets(s)
    return obj


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class EventSink:
    """Thread-safe, non-blocking event bus connecting runtime agents to SSE consumers."""

    def __init__(self, max_history: int = 2000, max_run_history: int = 10000) -> None:
        self._lock = threading.Lock()
        self._history: deque[Dict[str, Any]] = deque(maxlen=max_history)
        self._run_histories: Dict[str, deque[Dict[str, Any]]] = {}
        self._run_seq: Dict[str, int] = {}
        self._max_run_history = max_run_history
        self._subscribers: Set[Tuple[asyncio.AbstractEventLoop, asyncio.Queue]] = set()

    def publish(self, event: AgentEvent | Dict[str, Any]) -> Dict[str, Any]:
        """Publish an event thread-safely from any worker thread."""
        if isinstance(event, AgentEvent):
            event_dict = event.model_dump()
        elif isinstance(event, dict):
            event_dict = dict(event)
        else:
            raise ValueError("Event must be an AgentEvent or a dictionary")

        if not event_dict.get("event_id"):
            event_dict["event_id"] = f"EVT-{uuid.uuid4().hex[:12]}"
        if not event_dict.get("timestamp_utc"):
            event_dict["timestamp_utc"] = _utc_now_iso()

        event_dict = redact_event_payload(event_dict)
        if not isinstance(event_dict.get("payload"), dict):
            event_dict["payload"] = {}

        with self._lock:
            run_id = event_dict.get("run_id") or "GLOBAL"
            current_seq = self._run_seq.get(run_id, 0)
            provided_seq = event_dict.get("seq")
            if type(provided_seq) is int and provided_seq > current_seq:
                seq = provided_seq
            else:
                seq = current_seq + 1
            self._run_seq[run_id] = seq
            event_dict["seq"] = seq

            stored = dict(event_dict)
            self._history.append(stored)
            run_deque = self._run_histories.get(run_id)
            if run_deque is None:
                run_deque = deque(maxlen=self._max_run_history)
                self._run_histories[run_id] = run_deque
            run_deque.append(dict(event_dict))
            subscribers_snapshot = list(self._subscribers)

        for loop, q in subscribers_snapshot:
            if not loop.is_closed():
                try:
                    loop.call_soon_threadsafe(self._safe_queue_put, q, dict(event_dict))
                except RuntimeError:
                    # Loop might have shut down concurrently
                    pass

        return dict(event_dict)

    @staticmethod
    def _safe_queue_put(q: asyncio.Queue, item: Dict[str, Any]) -> None:
        try:
            if q.full():
                # Discard oldest to keep queue bounded and prevent backpressure deadlocks
                try:
                    q.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            q.put_nowait(item)
        except Exception:
            pass

    def register_subscriber(self, maxsize: int = 2000) -> Tuple[asyncio.AbstractEventLoop, asyncio.Queue]:
        """Register an async subscriber queue under lock before reading history."""
        loop = asyncio.get_running_loop()
        q: asyncio.Queue = asyncio.Queue(maxsize=maxsize)
        sub_tuple = (loop, q)
        with self._lock:
            self._subscribers.add(sub_tuple)
        return sub_tuple

    def unregister_subscriber(self, sub_tuple: Tuple[asyncio.AbstractEventLoop, asyncio.Queue]) -> None:
        """Unregister an async subscriber queue."""
        with self._lock:
            self._subscribers.discard(sub_tuple)

    async def subscribe(self, run_id: Optional[str] = None) -> AsyncGenerator[Dict[str, Any], None]:
        """Async generator yielding events for SSE streaming."""
        sub_tuple = self.register_subscriber(maxsize=500)
        _, q = sub_tuple

        try:
            while True:
                event = await q.get()
                if run_id is None or event.get("run_id") == run_id:
                    yield event
        finally:
            self.unregister_subscriber(sub_tuple)

    def get_history(
        self,
        run_id: Optional[str] = None,
        limit: Optional[int] = 100,
        after_seq: Optional[int] = None,
    ) -> List[Dict[str, Any]]:
        """Return a snapshot list of recent events under lock."""
        with self._lock:
            if run_id is None:
                items = list(self._history)
            else:
                items = list(self._run_histories.get(run_id, ()))
            if after_seq is not None:
                items = [e for e in items if type(e.get("seq")) is int and e["seq"] > after_seq]
            if limit is not None and limit >= 0:
                items = items[-limit:] if limit > 0 else []
            return [dict(e) for e in items]

    def get_run_seq(self, run_id: str) -> int:
        """Return the highest assigned sequence number for run_id (0 if none)."""
        with self._lock:
            return self._run_seq.get(run_id, 0)

    def seed_run_seq(self, run_id: str, min_seq: int) -> int:
        """Seed per-run sequence watermark so resumed writes continue monotonically."""
        if not run_id or type(min_seq) is not int or min_seq < 0:
            return self.get_run_seq(run_id) if run_id else 0
        with self._lock:
            current = self._run_seq.get(run_id, 0)
            if min_seq > current:
                self._run_seq[run_id] = min_seq
            return self._run_seq.get(run_id, 0)

    def clear(self) -> None:
        """Clear event history (mainly for test cleanup)."""
        with self._lock:
            self._history.clear()
            self._run_histories.clear()
            self._run_seq.clear()
