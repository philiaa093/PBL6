"""Assistant endpoints. Stub archive, scripted provider, temporary transcript root."""
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest

from fastapi import FastAPI
from fastapi.testclient import TestClient

from dashboards.app.backend.assistant_api import create_router
from runtime.chat.assistant import AssistantService, AssistantStore

RUN = "RUN-DASH-45fa03fb89d44c4ca191d3e3f36a9170"
FINDING = "FIND-PROBE-4db45402"
EVIDENCE = "EV-ACTION_PROBE_001_VERIFICATION-13da04ac1803"


class StubIndex:
    def get_run(self, run_id):
        if run_id != RUN:
            return None
        return SimpleNamespace(run_id=run_id, target_id="lab-juice-shop", state="COMPLETED",
                               scenario="cold_start", planner_requested="LLM",
                               planner_actual="LLM", provider="openai-compatible",
                               model="stub-model", stop_reason="COVERAGE_EXHAUSTED",
                               findings_count=1, evidence_count=1,
                               evidence_integrity="VERIFIED", data_origin=None)

    def list_runs(self, limit=None):
        return SimpleNamespace(runs=[self.get_run(RUN)])

    def get_run_timeline(self, run_id):
        return SimpleNamespace(events=[SimpleNamespace(
            iteration=1, action_id="ACTION-PROBE-001", type="VERIFICATION_COMPLETED",
            title="verify", payload={"classification": "IMPACT_PROVEN"})])


class StubManager:
    def __init__(self, root):
        self.output_root = root

    def get_run_findings(self, run_id):
        if run_id != RUN:
            return None
        return SimpleNamespace(items=[SimpleNamespace(
            finding_id=FINDING, classification="IMPACT_PROVEN", severity="HIGH",
            title="Differential auth bypass", resource_ref="/rest/user/login",
            input_ref="email", detail="payload 200, control 401",
            evidence_ids=[EVIDENCE], limitations=[])])

    def get_run_evidence(self, run_id):
        return SimpleNamespace(integrity_status="VERIFIED", items=[SimpleNamespace(
            evidence_id=EVIDENCE, artifact_type="action_probe_001_verification",
            sha256="a" * 64, size_bytes=100, observed_state="PHASE_RECORDED")])

    def get_run_evidence_detail(self, run_id, evidence_id):
        return SimpleNamespace(evidence_id=evidence_id,
                               artifact_type="action_probe_001_verification",
                               sha256="a" * 64, record={}, content={"classification": "IMPACT_PROVEN"})

    def get_run_summary(self, run_id):
        return SimpleNamespace(run_id=run_id, status="COMPLETED", mode="autonomous",
                               planner="LLM", target="lab-juice-shop", scenario="cold_start",
                               stop_reason="COVERAGE_EXHAUSTED", decisions_count=1,
                               approved_actions=1, denied_actions=0, network_dispatches=1,
                               evidence_count=1, verified_count=1, integrity_status="VERIFIED",
                               findings_count=1)


class ScriptedProvider:
    def __init__(self, answers):
        self.answers = list(answers)

    def __call__(self, prompt):
        payload = self.answers.pop(0)
        return {"answer": payload, "model": "stub-model", "requested_model": "stub-model",
                "usage": {"input_tokens": 5, "output_tokens": 5}}


def answer(citations=(FINDING,)):
    return {"action": "answer", "answer": "Finding này đã được chứng minh.",
            "citations": list(citations), "grounded": True}


class AssistantApiTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.service = AssistantService(StubManager(self.root), StubIndex(),
                                        store=AssistantStore(self.root / "assistant"),
                                        provider=ScriptedProvider([
                                            {"action": "tool", "tool": "get_findings",
                                             "arguments": {"run_id": RUN}},
                                            answer(), answer(),
                                        ]))
        app = FastAPI()
        app.include_router(create_router(StubManager(self.root), StubIndex(), service=self.service))
        self.client = TestClient(app, base_url="http://127.0.0.1:8000",
                                 client=("127.0.0.1", 50000))
        self.headers = {"Origin": "http://127.0.0.1:5173"}

    def post(self, path, data):
        return self.client.post(path, json=data, headers=self.headers)

    def test_default_session_is_analyst(self):
        response = self.post("/api/assistant/sessions", {})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["mode"], "ANALYST")
        self.assertTrue(response.json()["session_id"].startswith("ASST-"))

    def test_operator_session_requires_confirmation(self):
        response = self.post("/api/assistant/sessions", {"mode": "OPERATOR"})
        self.assertEqual(response.status_code, 403)
        confirmed = self.post("/api/assistant/sessions", {"mode": "OPERATOR", "confirm": True})
        self.assertEqual(confirmed.status_code, 200)
        self.assertEqual(confirmed.json()["mode"], "OPERATOR")

    def test_operator_confirmation_must_be_literal_true(self):
        for confirm, status in ((False, 403), (1, 422), ("true", 422)):
            with self.subTest(confirm=confirm):
                response = self.post("/api/assistant/sessions",
                                     {"mode": "OPERATOR", "confirm": confirm})
                self.assertEqual(response.status_code, status)

    def test_confirmed_operator_cannot_approve_or_execute(self):
        session = self.post("/api/assistant/sessions", {"mode": "OPERATOR", "confirm": True})
        self.assertEqual(set(self.service.tools_for("OPERATOR")), {
            "list_runs", "get_run", "get_findings", "get_evidence", "get_state",
            "get_timeline", "get_lifecycle", "propose_verification",
        })
        for tool in ("approve_verification", "execute_verification"):
            with self.subTest(tool=tool):
                self.service._provider = ScriptedProvider([
                    {"action": "tool", "tool": tool, "arguments": {"run_id": RUN}},
                ])
                response = self.post("/api/assistant/chat", {
                    "session_id": session.json()["session_id"], "run_id": RUN,
                    "question": "Review this finding.",
                })
                self.assertEqual(response.status_code, 403, response.text)
                self.assertEqual(response.json()["detail"], "Unknown tool for this mode")
                self.assertFalse((self.root / RUN).exists())

    def test_chat_cites_tool_results_and_records_session(self):
        session = self.post("/api/assistant/sessions", {}).json()["session_id"]
        response = self.post("/api/assistant/chat",
                             {"session_id": session, "run_id": RUN,
                              "question": "Finding nào đã được chứng minh?"})
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["mode"], "ANALYST")
        self.assertEqual(body["citations"], [FINDING])
        self.assertEqual(body["tool_calls"][0]["tool"], "get_findings")
        self.assertTrue(body["session_id"].startswith("ASST-"))

    def test_chat_rejects_extra_fields(self):
        response = self.post("/api/assistant/chat",
                             {"question": "Tóm tắt", "action": "ACTION-PROBE-001"})
        self.assertEqual(response.status_code, 422)

    def test_chat_requires_a_question(self):
        self.assertEqual(self.post("/api/assistant/chat", {"run_id": RUN}).status_code, 422)

    def test_operator_chat_needs_a_confirmed_session(self):
        response = self.post("/api/assistant/chat",
                             {"mode": "OPERATOR", "run_id": RUN, "question": "Mở verify"})
        self.assertEqual(response.status_code, 403)

    def test_transcript_returns_turns(self):
        session = self.post("/api/assistant/sessions", {}).json()["session_id"]
        self.post("/api/assistant/chat",
                  {"session_id": session, "run_id": RUN, "question": "Finding nào?"})
        response = self.client.get(f"/api/assistant/sessions/{session}", headers=self.headers)
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["mode"], "ANALYST")
        self.assertEqual(len(body["turns"]), 1)
        self.assertEqual(body["turns"][0]["citations"], [FINDING])

    def test_unknown_session_is_not_found(self):
        response = self.client.get("/api/assistant/sessions/ASST-DEADBEEF", headers=self.headers)
        self.assertEqual(response.status_code, 404)


if __name__ == "__main__":
    unittest.main()
