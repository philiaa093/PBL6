"""Headless OpenCode agent behind the chatbox "Khai thác" mode.

Each chat session maps to one OC- session with a private scratch directory
outside the repo. The service spawns ``opencode run --format json`` with a
pinned model and a generated V2 primary agent whose edits outside scratch are
denied. It never touches the read-only AssistantService/store.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import threading
import time
from typing import Callable
import uuid

from runtime.chat.guards import ChatError, validate_question
from runtime.evidence.discovery_recorder import redact_secrets

MODE = "OPENCODE"
AGENT = "lab-exploit"
SESSION_ID = re.compile(r"^OC-[A-Za-z0-9]{4,64}$")
DEFAULT_MODEL = "cmc/deepseek/deepseek-v4.1-flash"
DEFAULT_TIMEOUT = 300
MAX_CONCURRENT = 2
MAX_ERROR_CHARS = 300
MAX_ANSWER_CHARS = 64 * 1024
TARGET_URL = "http://127.0.0.1:18089"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _default_scratch_root() -> Path:
    base = os.environ.get("LOCALAPPDATA")
    if base:
        return Path(base) / "PBL6" / "opencode-scratch"
    return Path.home() / ".local/share" / "PBL6" / "opencode-scratch"


def _shim_exe(path: str) -> list[str] | None:
    """Resolve the npm .cmd shim to the real OpenCode executable.

    Invoking a batch shim through cmd.exe truncates multi-line arguments at the
    first newline, which silently dropped the finding context and the prompt.
    """
    candidate_path = Path(path)
    if candidate_path.suffix.lower() not in (".cmd", ".bat"):
        return None
    exe = (candidate_path.resolve().parent / "node_modules" / "@opencode"
           / "cli" / "bin" / "opencode.exe")
    if exe.is_file():
        return [str(exe)]
    return None


def _wrap_binary(path: str) -> list[str]:
    sibling = _shim_exe(path)
    if sibling:
        return sibling
    suffix = Path(path).suffix.lower()
    if os.name == "nt":
        if suffix in (".cmd", ".bat"):
            return ["cmd.exe", "/c", path]
        if suffix == ".ps1":
            return ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", path]
    return [path]


def _resolve_binary() -> list[str]:
    configured = os.environ.get("OPENCODE_BIN")
    if configured:
        return _wrap_binary(configured.strip('"'))
    names = ("opencode.exe", "opencode.cmd", "opencode.bat", "opencode") if os.name == "nt" else ("opencode",)
    for name in names:
        found = shutil.which(name)
        if found:
            return _wrap_binary(found)
    return []


def _subprocess_runner(argv: list[str], cwd: Path, timeout: int) -> subprocess.CompletedProcess:
    kwargs = {
        "cwd": str(cwd), "timeout": timeout, "capture_output": True,
        "text": True, "encoding": "utf-8", "errors": "replace",
    }
    if os.name == "nt":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    return subprocess.run(argv, **kwargs)


def _agent_document() -> str:
    return (
        "---\n"
        "description: Isolated lab exploit operator for the local PBL6 lab\n"
        f"name: {AGENT}\n"
        "mode: primary\n"
        "steps: 24\n"
        "permissions:\n"
        "  - action: external_directory\n"
        '    resource: "*"\n'
        "    effect: deny\n"
        "  - action: edit\n"
        '    resource: "*"\n'
        "    effect: allow\n"
        "  - action: glob\n"
        '    resource: "*"\n'
        "    effect: deny\n"
        "  - action: grep\n"
        '    resource: "*"\n'
        "    effect: deny\n"
        "  - action: skill\n"
        '    resource: "*"\n'
        "    effect: deny\n"
        "  - action: webfetch\n"
        '    resource: "*"\n'
        "    effect: deny\n"
        "  - action: websearch\n"
        '    resource: "*"\n'
        "    effect: deny\n"
        "  - action: subagent\n"
        '    resource: "*"\n'
        "    effect: deny\n"
        "---\n\n"
        "You are an isolated exploit operator for a local lab. Work only inside the "
        "current scratch directory; never read, list, search or write any file or "
        "directory outside it. The target origin, vulnerability address, parameter and "
        "type are provided in the request; do not look for them elsewhere. Write PoC "
        "scripts in this directory and run curl/python only against the target named in "
        "the request. Do not do broad reconnaissance. Answer in Vietnamese with the "
        "commands you ran, the key output (status codes, errors, hashes) and the script "
        "file saved here.\n"
    )


def _question_prompt(question: str, context: dict | None = None) -> str:
    origin = ""
    if isinstance(context, dict) and isinstance(context.get("target_origin"), str):
        origin = context["target_origin"].strip().rstrip("/")
    target = origin or TARGET_URL
    lines = [
        "Bạn là tay khai thác trong phòng lab PBL6.",
        f"Target: {target}.",
        "Thư mục làm việc hiện tại là scratch cô lập của phiên: chỉ ghi file tại đây. "
        "Không đọc/ghi file hoặc thư mục nào ngoài thư mục này.",
        "Chỉ dùng thông tin lỗ hổng được cung cấp dưới đây; không tự tìm trong repo hay thư mục khác.",
        "Dùng curl/python đánh vào target. Xong thì trả lời bằng tiếng Việt: lệnh đã chạy, "
        "output chính (status code, lỗi, hash), file PoC đã lưu.",
    ]
    if context is not None:
        findings = context.get("findings") if isinstance(context, dict) else None
        findings = findings if isinstance(findings, list) else []
        run_id = context.get("run_id") if isinstance(context, dict) else None
        if findings:
            lines.append("")
            lines.append(f"Lỗ hổng vừa được hệ thống chứng minh (run {run_id}):")
            for finding in findings[:10]:
                if not isinstance(finding, dict):
                    continue
                family = finding.get("family") or "UNKNOWN"
                resource = finding.get("resource_ref") or ""
                parameter = finding.get("input_ref") or ""
                classification = finding.get("classification") or ""
                ids = finding.get("finding_ids") or []
                first_id = ids[0] if isinstance(ids, list) and ids else ""
                address = f"{target}{resource}" if resource.startswith("/") else f"{target}/{resource}"
                where = f"{address} (tham số {parameter})" if parameter else address
                line = f"- {family} tại {where} — {classification}"
                if first_id:
                    line += f" — {first_id}"
                lines.append(line)
                reason = finding.get("reason")
                if isinstance(reason, str) and reason:
                    lines.append(f"  Lý do: {reason}")
                limits = finding.get("limitations")
                if isinstance(limits, list) and limits:
                    lines.append("  Giới hạn: " + "; ".join(str(item) for item in limits[:3]))
            lines.append("Đây là địa chỉ + loại lỗ hổng cần khai thác: ưu tiên đúng finding này, "
                         "không khảo sát tổng quát lan man. Nếu câu hỏi yêu cầu khác thì làm theo câu hỏi.")
        elif run_id:
            lines.append("")
            lines.append(f"Run gần nhất ({run_id}) chưa có lỗ hổng nào được chứng minh "
                         "(IMPACT_PROVEN/VERIFIED_IN_LAB).")
    lines.append("")
    lines.append("Yêu cầu:")
    lines.append(question)
    return "\n".join(lines)


class OpenCodeAgentService:
    def __init__(self, scratch_root: Path | None = None,
                 runner: Callable[[list[str], Path, int], subprocess.CompletedProcess] | None = None,
                 model: str | None = None, timeout: int | None = None,
                 binary: list[str] | None = None):
        self.root = Path(scratch_root or os.environ.get("OPENCODE_SCRATCH_ROOT")
                         or _default_scratch_root()).absolute()
        self._runner = runner or _subprocess_runner
        env_model = os.environ.get("OPENCODE_CHAT_MODEL")
        self.model = model or env_model or DEFAULT_MODEL
        env_timeout = os.environ.get("OPENCODE_CHAT_TIMEOUT")
        self.timeout = int(timeout if timeout is not None else (env_timeout or DEFAULT_TIMEOUT))
        self._binary = list(binary) if binary is not None else None
        self._global = threading.BoundedSemaphore(MAX_CONCURRENT)
        self._locks: dict[str, threading.Lock] = {}
        self._locks_guard = threading.Lock()

    # -- sessions -------------------------------------------------------
    def _binary_argv(self) -> list[str]:
        if self._binary is None:
            self._binary = _resolve_binary()
        return list(self._binary)

    def _lock_for(self, session_id: str) -> threading.Lock:
        with self._locks_guard:
            lock = self._locks.get(session_id)
            if lock is None:
                lock = threading.Lock()
                self._locks[session_id] = lock
            return lock

    def _directory(self, session_id: str) -> Path:
        if not isinstance(session_id, str) or not SESSION_ID.fullmatch(session_id):
            raise ChatError("OpenCode session not found", 404)
        directory = self.root / session_id
        if not directory.is_dir():
            raise ChatError("OpenCode session not found", 404)
        return directory

    def start_session(self) -> dict:
        session_id = "OC-" + uuid.uuid4().hex[:16].upper()
        directory = self.root / session_id
        agent_path = directory / ".opencode" / "agents" / f"{AGENT}.md"
        now = _utc_now()
        try:
            agent_path.parent.mkdir(parents=True, exist_ok=False)
            agent_path.write_text(_agent_document(), encoding="utf-8")
            meta = {"session_id": session_id, "mode": MODE, "created_at_utc": now,
                    "opencode_session_id": None}
            self._write_meta(directory, meta)
        except OSError:
            raise ChatError("OpenCode session could not be created", 503) from None
        return {"session_id": session_id, "mode": MODE, "created_at_utc": now}

    @staticmethod
    def _write_meta(directory: Path, meta: dict) -> None:
        payload = json.dumps(meta, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        (directory / "meta.json").write_text(payload, encoding="utf-8")

    def _load_meta(self, session_id: str) -> tuple[Path, dict]:
        directory = self._directory(session_id)
        try:
            meta = json.loads((directory / "meta.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise ChatError("OpenCode session is corrupt", 503) from None
        if (not isinstance(meta, dict) or meta.get("session_id") != session_id
                or meta.get("mode") != MODE or not isinstance(meta.get("created_at_utc"), str)
                or not isinstance(meta.get("opencode_session_id"), (str, type(None)))):
            raise ChatError("OpenCode session is corrupt", 503)
        return directory, meta

    def transcript(self, session_id: str) -> dict:
        directory, meta = self._load_meta(session_id)
        turns: list[dict] = []
        path = directory / "turns.jsonl"
        if path.exists():
            try:
                lines = path.read_text(encoding="utf-8").splitlines()
            except OSError:
                raise ChatError("OpenCode transcript is corrupt", 503) from None
            for line in lines:
                if not line.strip():
                    continue
                try:
                    turn = json.loads(line)
                except ValueError:
                    raise ChatError("OpenCode transcript is corrupt", 503) from None
                if not isinstance(turn, dict) or not isinstance(turn.get("question"), str) \
                        or not isinstance(turn.get("answer"), str):
                    raise ChatError("OpenCode transcript is corrupt", 503)
                turns.append(turn)
        return {"session_id": session_id, "mode": MODE,
                "created_at_utc": meta["created_at_utc"], "turns": turns}

    @staticmethod
    def _append_turn(directory: Path, turn: dict) -> None:
        line = json.dumps(turn, sort_keys=True, ensure_ascii=False, separators=(",", ":")) + "\n"
        try:
            with (directory / "turns.jsonl").open("ab") as stream:
                stream.write(line.encode("utf-8"))
                stream.flush()
                os.fsync(stream.fileno())
        except OSError:
            raise ChatError("OpenCode transcript could not be preserved", 503) from None

    # -- events ---------------------------------------------------------
    @staticmethod
    def _parse(stdout: str) -> tuple[str | None, str]:
        session_id: str | None = None
        texts: list[str] = []
        error: str | None = None
        for raw in (stdout or "").splitlines():
            line = raw.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except ValueError:
                raise ChatError("OpenCode output is not JSON", 502) from None
            if not isinstance(event, dict):
                raise ChatError("OpenCode output is not JSON", 502)
            if session_id is None and isinstance(event.get("sessionID"), str) and event["sessionID"]:
                session_id = event["sessionID"]
            kind = event.get("type")
            if kind == "text":
                part = event.get("part")
                if isinstance(part, dict) and isinstance(part.get("text"), str):
                    texts.append(part["text"])
            elif kind == "error":
                detail = event.get("error")
                message = detail.get("message") if isinstance(detail, dict) else None
                error = message if isinstance(message, str) and message else "OpenCode error event"
        if error is not None:
            raise ChatError(f"OpenCode failed: {redact_secrets(error)[:MAX_ERROR_CHARS]}", 502)
        text = "\n".join(item for item in texts if item.strip()).strip()
        if not text:
            raise ChatError("OpenCode returned no text", 502)
        return session_id, text

    # -- ask ------------------------------------------------------------
    def ask(self, session_id: str | None, question: object,
            context: dict | None = None) -> dict:
        question = validate_question(question)
        binary = self._binary_argv()
        if not binary:
            raise ChatError("OpenCode CLI not found", 503)
        if session_id is None:
            session_id = self.start_session()["session_id"]
        elif not isinstance(session_id, str) or not SESSION_ID.fullmatch(session_id):
            raise ChatError("OpenCode session not found", 404)

        lock = self._lock_for(session_id)
        if not lock.acquire(blocking=False):
            raise ChatError("OpenCode agent is busy", 429)
        try:
            if not self._global.acquire(blocking=False):
                raise ChatError("OpenCode agent is busy", 429)
            try:
                directory, meta = self._load_meta(session_id)
                agent_path = directory / ".opencode" / "agents" / f"{AGENT}.md"
                try:
                    agent_path.parent.mkdir(parents=True, exist_ok=True)
                    agent_path.write_text(_agent_document(), encoding="utf-8")
                except OSError:
                    raise ChatError("OpenCode session could not be preserved", 503) from None
                argv = binary + ["run", "--format", "json", "-m", self.model,
                                 "--agent", AGENT, "--auto"]
                previous = meta.get("opencode_session_id")
                if previous:
                    argv += ["--session", previous]
                argv.append(_question_prompt(question, context))
                started = time.monotonic()
                try:
                    result = self._runner(argv, directory, self.timeout)
                except subprocess.TimeoutExpired:
                    raise ChatError("OpenCode timed out", 504) from None
                except OSError:
                    raise ChatError("OpenCode CLI could not be started", 503) from None
                elapsed_ms = max(0, int((time.monotonic() - started) * 1000))
                stdout = result.stdout if isinstance(result.stdout, str) else ""
                stderr = result.stderr if isinstance(result.stderr, str) else ""
                try:
                    opencode_session, text = self._parse(stdout)
                except ChatError:
                    if result.returncode != 0:
                        detail = redact_secrets((stderr or "").strip())[:MAX_ERROR_CHARS]
                        if detail:
                            raise ChatError(f"OpenCode failed: {detail}", 502) from None
                    raise
                if result.returncode != 0:
                    detail = redact_secrets((stderr or "").strip())[:MAX_ERROR_CHARS]
                    raise ChatError(f"OpenCode failed: {detail or f'exit {result.returncode}'}", 502)
                answer = str(redact_secrets(text)).strip()[:MAX_ANSWER_CHARS]
                if not answer:
                    raise ChatError("OpenCode returned no text", 502)
                if opencode_session and opencode_session != previous:
                    meta["opencode_session_id"] = opencode_session
                    try:
                        self._write_meta(directory, meta)
                    except OSError:
                        raise ChatError("OpenCode session could not be preserved", 503) from None
                turn = {"utc": _utc_now(), "question": question, "answer": answer,
                        "elapsed_ms": elapsed_ms, "model": self.model}
                self._append_turn(directory, turn)
                return {"session_id": session_id, "answer": answer,
                        "elapsed_ms": elapsed_ms, "model": self.model}
            finally:
                self._global.release()
        finally:
            lock.release()
