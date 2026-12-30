"""OpenCode agent service checks. Subprocess runner is injected; no real CLI runs."""
from __future__ import annotations

import json
import subprocess
import threading
from pathlib import Path

import pytest

from runtime.chat.guards import ChatError
from runtime.chat.opencode_agent import OpenCodeAgentService, SESSION_ID


def text_event(session_id: str, text: str) -> str:
    return json.dumps({"type": "text", "sessionID": session_id,
                       "part": {"type": "text", "text": text}}, ensure_ascii=False)


def start_event(session_id: str) -> str:
    return json.dumps({"type": "step_start", "sessionID": session_id, "part": {}})


def done(stdout: str = "", returncode: int = 0, stderr: str = "") -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(args=["opencode"], returncode=returncode,
                                       stdout=stdout, stderr=stderr)


class FakeRunner:
    def __init__(self, *outputs):
        self.outputs = list(outputs)
        self.calls: list[tuple[list[str], Path, int]] = []

    def __call__(self, argv, cwd, timeout):
        self.calls.append((list(argv), Path(cwd), timeout))
        result = self.outputs.pop(0) if self.outputs else done("")
        if isinstance(result, Exception):
            raise result
        return result


def make_service(tmp_path, runner, **kwargs):
    kwargs.setdefault("model", "stub-model")
    kwargs.setdefault("timeout", 30)
    kwargs.setdefault("binary", ["opencode"])
    return OpenCodeAgentService(scratch_root=tmp_path / "scratch", runner=runner, **kwargs)


def test_ask_creates_scratch_agent_file_and_continues_session(tmp_path):
    runner = FakeRunner(
        done(start_event("ses_first") + "\n" + text_event("ses_first", "pong")),
        done(start_event("ses_first") + "\n" + text_event("ses_first", "again")),
    )
    service = make_service(tmp_path, runner)

    first = service.ask(None, "hello there")
    assert first["answer"] == "pong"
    assert SESSION_ID.fullmatch(first["session_id"])
    assert first["model"] == "stub-model"
    assert first["elapsed_ms"] >= 0

    argv1, cwd1, timeout1 = runner.calls[0]
    assert cwd1.name == first["session_id"]
    assert tmp_path / "scratch" in cwd1.parents
    assert "E:\\PBL6_FINAL" not in str(cwd1)
    assert timeout1 == 30
    agent_file = cwd1 / ".opencode" / "agents" / "lab-exploit.md"
    body = agent_file.read_text(encoding="utf-8")
    assert "mode: primary" in body
    assert "steps: 24" in body
    assert "action: external_directory" in body
    assert "effect: deny" in body
    assert "lab-exploit" in body
    assert "E:/PBL6_FINAL" not in body
    assert "scripts/demo" not in body
    assert "action: skill" in body
    assert "action: glob" in body
    assert "action: grep" in body

    second = service.ask(first["session_id"], "second question")
    assert second["answer"] == "again"
    assert second["session_id"] == first["session_id"]
    argv2, cwd2, _ = runner.calls[1]
    assert cwd2 == cwd1
    assert "--session" in argv2 and "ses_first" in argv2

    turns = service.transcript(first["session_id"])["turns"]
    assert [turn["question"] for turn in turns] == ["hello there", "second question"]
    assert turns[0]["answer"] == "pong"


def test_argv_pins_model_agent_and_auto(tmp_path):
    runner = FakeRunner(done(text_event("ses_argv", "ok")))
    service = make_service(tmp_path, runner, model="cmc/deepseek/deepseek-v4.1-flash")
    service.ask(None, "khai thác thử SQLi")

    argv = runner.calls[0][0]
    assert argv[:2] == ["opencode", "run"]
    assert "--format" in argv and "json" in argv
    assert argv[argv.index("-m") + 1] == "cmc/deepseek/deepseek-v4.1-flash"
    assert argv[argv.index("--agent") + 1] == "lab-exploit"
    assert "--auto" in argv
    assert "--session" not in argv
    prompt = argv[-1]
    assert "http://127.0.0.1:18089" in prompt
    assert "khai thác thử SQLi" in prompt
    assert "E:/PBL6_FINAL" not in prompt
    assert "E:\\\\PBL6_FINAL" not in prompt
    assert "report.json" not in prompt


def test_timeout_returns_504_and_does_not_store_turn(tmp_path):
    runner = FakeRunner(subprocess.TimeoutExpired(cmd="opencode", timeout=30))
    service = make_service(tmp_path, runner)
    created = service.start_session()
    with pytest.raises(ChatError) as caught:
        service.ask(created["session_id"], "slow question")
    assert caught.value.status == 504
    assert service.transcript(created["session_id"])["turns"] == []


@pytest.mark.parametrize("stdout", [
    json.dumps({"type": "error", "error": {"message": "boom"}}),
    "",
    "plain text not json",
    start_event("ses_x"),
])
def test_error_event_empty_or_non_json_is_502(tmp_path, stdout):
    runner = FakeRunner(done(stdout))
    service = make_service(tmp_path, runner)
    with pytest.raises(ChatError) as caught:
        service.ask(None, "question here")
    assert caught.value.status == 502


def test_cmd_shim_resolves_to_sibling_opencode_exe(tmp_path):
    from runtime.chat.opencode_agent import _shim_exe

    npm = tmp_path / "npm"
    exe = npm / "node_modules" / "@opencode" / "cli" / "bin" / "opencode.exe"
    exe.parent.mkdir(parents=True)
    exe.write_bytes(b"")
    shim = npm / "opencode.cmd"
    shim.write_text("@echo off\r\n", encoding="utf-8")
    assert _shim_exe(str(shim)) == [str(exe)]
    assert _shim_exe(str(npm / "opencode")) is None


def test_missing_binary_is_503(tmp_path):
    runner = FakeRunner(done(text_event("ses_x", "should not run")))
    service = make_service(tmp_path, runner, binary=[])
    with pytest.raises(ChatError) as caught:
        service.ask(None, "question here")
    assert caught.value.status == 503
    assert runner.calls == []


def test_redacts_secrets_in_answer(tmp_path):
    secret = "Bearer supersecrettoken1234567890"
    runner = FakeRunner(done(text_event("ses_redact", f"leaked {secret}")))
    service = make_service(tmp_path, runner)
    result = service.ask(None, "show request header")
    assert "supersecrettoken1234567890" not in result["answer"]
    assert "Bearer [REDACTED]" in result["answer"]
    turns = service.transcript(result["session_id"])["turns"]
    assert "supersecrettoken1234567890" not in turns[0]["answer"]


def test_unknown_or_corrupt_session_is_404_or_503(tmp_path):
    runner = FakeRunner()
    service = make_service(tmp_path, runner)
    with pytest.raises(ChatError) as missing:
        service.ask("OC-DOESNOTEXIST", "hello there")
    assert missing.value.status == 404
    with pytest.raises(ChatError) as invalid:
        service.ask("bad id!", "hello there")
    assert invalid.value.status == 404

    corrupt = tmp_path / "scratch" / "OC-CORRUPTED"
    corrupt.mkdir(parents=True)
    (corrupt / "meta.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(ChatError) as bad:
        service.transcript("OC-CORRUPTED")
    assert bad.value.status == 503


def test_prompt_includes_confirmed_finding_context(tmp_path):
    runner = FakeRunner(done(text_event("ses_ctx", "ok")))
    service = make_service(tmp_path, runner)
    context = {"run_id": "RUN-1", "target": "lab-juice-shop",
               "target_origin": "http://26.96.48.95:18189", "findings": [{
        "family": "SQL_INJECTION", "resource_ref": "/rest/products/search",
        "input_ref": "q", "classification": "IMPACT_PROVEN",
        "finding_ids": ["FIND-PROBE-abc12345"],
        "reason": "Differential impact observed",
        "limitations": ["bounded payload"]}]}
    service.ask(None, "khai thác đi", context=context)
    prompt = runner.calls[0][0][-1]
    assert "RUN-1" in prompt
    assert "SQL_INJECTION" in prompt
    assert "http://26.96.48.95:18189/rest/products/search" in prompt
    assert "tham số q" in prompt
    assert "FIND-PROBE-abc12345" in prompt
    assert "Differential impact observed" in prompt
    assert "bounded payload" in prompt
    assert "khai thác đi" in prompt
    assert "E:/PBL6_FINAL" not in prompt
    assert "report.json" not in prompt


def test_prompt_notes_when_run_has_no_confirmed_finding(tmp_path):
    runner = FakeRunner(done(text_event("ses_none", "ok")))
    service = make_service(tmp_path, runner)
    service.ask(None, "khai thác đi", context={"run_id": "RUN-EMPTY", "findings": []})
    prompt = runner.calls[0][0][-1]
    assert "RUN-EMPTY" in prompt
    assert "chưa có lỗ hổng" in prompt


def test_question_validation_is_422(tmp_path):
    runner = FakeRunner()
    service = make_service(tmp_path, runner)
    with pytest.raises(ChatError) as caught:
        service.ask(None, "x")
    assert caught.value.status == 422
    assert runner.calls == []


def test_ask_rewrites_agent_file_for_existing_session(tmp_path):
    runner = FakeRunner(done(text_event("ses_refresh", "ok")))
    service = make_service(tmp_path, runner)
    created = service.start_session()
    agent = (tmp_path / "scratch" / created["session_id"] / ".opencode"
             / "agents" / "lab-exploit.md")
    agent.write_text("OLD CONFIG", encoding="utf-8")
    service.ask(created["session_id"], "hello there")
    body = agent.read_text(encoding="utf-8")
    assert "OLD CONFIG" not in body
    assert "action: external_directory" in body


def test_busy_session_or_global_is_429(tmp_path):
    started = []
    release = threading.Event()
    gate = threading.Lock()

    def blocking_runner(argv, cwd, timeout):
        with gate:
            started.append(Path(cwd).name)
        release.wait(5)
        return done(text_event("ses_busy", "done"))

    service = make_service(tmp_path, blocking_runner)
    session_a = service.start_session()["session_id"]
    session_b = service.start_session()["session_id"]
    session_c = service.start_session()["session_id"]
    errors: list[Exception] = []

    def work(session_id):
        try:
            service.ask(session_id, "blocking question")
        except Exception as error:  # pragma: no cover - surfaced via errors
            errors.append(error)

    threads = [threading.Thread(target=work, args=(session_a,)),
               threading.Thread(target=work, args=(session_b,))]
    try:
        threads[0].start()
        for _ in range(200):
            if len(started) >= 1:
                break
            threading.Event().wait(0.01)
        with pytest.raises(ChatError) as same:
            service.ask(session_a, "same session while busy")
        assert same.value.status == 429
        threads[1].start()
        for _ in range(200):
            if len(started) >= 2:
                break
            threading.Event().wait(0.01)
        with pytest.raises(ChatError) as full:
            service.ask(session_c, "third concurrent session")
        assert full.value.status == 429
    finally:
        release.set()
        for thread in threads:
            thread.join(timeout=10)
    assert errors == []
