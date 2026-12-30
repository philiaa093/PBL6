"""Two-mode assistant checks. Synthetic records and scripted providers only."""
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest

from runtime.chat.assistant import AssistantService, AssistantStore
from runtime.chat.guards import ChatError
from runtime.findings.lifecycle import FindingLedger

RUN = "RUN-DASH-45fa03fb89d44c4ca191d3e3f36a9170"
OTHER = "RUN-DASH-03b0561ebd4b4869922e3212cc579dbb"
FINDING = "FIND-PROBE-4db45402"
EVIDENCE = "EV-ACTION_PROBE_001_VERIFICATION-13da04ac1803"
JWT = ("eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9."
       "eyJkYXRhIjp7ImlkIjoxLCJlbWFpbCI6ImFkbWluQGp1aWNlLXNoLm9wIi")


class StubIndex:
    def __init__(self, root):
        self.root = root

    def get_run(self, run_id):
        if run_id not in (RUN, OTHER):
            return None
        return SimpleNamespace(run_id=run_id, target_id="lab-juice-shop", state="COMPLETED",
                               scenario="cold_start", planner_requested="LLM",
                               planner_actual="LLM", provider="openai-compatible",
                               model="stub-model", stop_reason="COVERAGE_EXHAUSTED",
                               findings_count=1, evidence_count=2,
                               evidence_integrity="VERIFIED", data_origin=None)

    def list_runs(self, limit=None):
        return SimpleNamespace(runs=[self.get_run(RUN), self.get_run(OTHER)][:limit or 20])

    def get_run_timeline(self, run_id):
        if run_id not in (RUN, OTHER):
            return None
        return SimpleNamespace(events=[SimpleNamespace(
            iteration=1, action_id="ACTION-AUTH-002", type="PLANNER_PROPOSED",
            title="propose", payload={})])


class StubManager:
    def __init__(self, root):
        self.output_root = root

    def get_run_findings(self, run_id):
        if run_id not in (RUN, OTHER):
            return None
        return SimpleNamespace(items=[SimpleNamespace(
            finding_id=FINDING, classification="IMPACT_PROVEN", severity="HIGH",
            title="Differential auth bypass", resource_ref="/rest/user/login",
            input_ref="email", detail="payload 200, control 401",
            evidence_ids=[EVIDENCE], limitations=["bounded payload"])])

    def get_run_evidence(self, run_id):
        if run_id not in (RUN, OTHER):
            return None
        return SimpleNamespace(integrity_status="VERIFIED", items=[SimpleNamespace(
            evidence_id=EVIDENCE, artifact_type="action_probe_001_verification",
            sha256="a" * 64, size_bytes=100, observed_state="PHASE_RECORDED")])

    def get_run_evidence_detail(self, run_id, evidence_id):
        if run_id not in (RUN, OTHER) or evidence_id != EVIDENCE:
            return None
        return SimpleNamespace(evidence_id=evidence_id,
                               artifact_type="action_probe_001_verification",
                               sha256="a" * 64, record={"observed_state": "PHASE_RECORDED"},
                               content={"response_snippet": '{"authentication":{"token":"%s"}' % JWT})

    def get_run_summary(self, run_id):
        if run_id not in (RUN, OTHER):
            return None
        return SimpleNamespace(run_id=run_id, status="COMPLETED", mode="autonomous",
                               planner="LLM", target="lab-juice-shop", scenario="cold_start",
                               stop_reason="COVERAGE_EXHAUSTED", decisions_count=3,
                               approved_actions=3, denied_actions=0, network_dispatches=1,
                               evidence_count=2, verified_count=2, integrity_status="VERIFIED",
                               findings_count=1)


class ScriptedProvider:
    def __init__(self, answers):
        self.answers = list(answers)
        self.prompts = []

    def __call__(self, prompt):
        self.prompts.append(prompt)
        payload = self.answers.pop(0)
        return {"answer": payload, "model": "stub-model", "requested_model": "stub-model",
                "usage": {"input_tokens": 5, "output_tokens": 5}}


def tool(name, **arguments):
    return {"action": "tool", "tool": name, "arguments": arguments}


def answer(text="Kết quả đã được ghi.", citations=(FINDING,), grounded=True):
    return {"action": "answer", "answer": text, "citations": list(citations),
            "grounded": grounded}


class AssistantTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.manager = StubManager(self.root)
        self.index = StubIndex(self.root)
        self.store = AssistantStore(self.root / "assistant")

    def service(self, *answers):
        self.provider = ScriptedProvider(answers)
        return AssistantService(self.manager, self.index, store=self.store, provider=self.provider)

    def test_tool_then_answer_cites_returned_finding(self):
        service = self.service(tool("get_findings", run_id=RUN), answer())
        result = service.chat(None, None, RUN, "Finding nào đã được chứng minh?")
        self.assertEqual(result["mode"], "ANALYST")
        self.assertEqual(result["citations"], [FINDING])
        self.assertEqual([call["tool"] for call in result["tool_calls"]], ["get_findings"])
        self.assertTrue(result["session_id"].startswith("ASST-"))
        transcript = Path(self.root / "assistant" / result["session_id"] / "transcript.jsonl")
        self.assertTrue(transcript.is_file())

    def test_answer_may_cite_evidence_ids_returned_in_a_list(self):
        service = self.service(tool("get_findings", run_id=RUN),
                               answer(citations=(EVIDENCE,)))
        result = service.chat(None, None, RUN, "Bằng chứng nào?")
        self.assertEqual(result["citations"], [EVIDENCE])

    def test_unknown_tool_for_mode_is_rejected(self):
        service = self.service({"action": "tool", "tool": "propose_verification",
                                "arguments": {"run_id": RUN, "finding_id": FINDING}})
        with self.assertRaises(ChatError) as caught:
            service.chat(None, None, RUN, "Mở verify cho finding này")
        self.assertEqual(caught.exception.status, 403)
        self.assertEqual(caught.exception.code, "Unknown tool for this mode")

    def test_operator_can_only_propose_and_waits_for_approval(self):
        service = self.service(
            tool("propose_verification", run_id=RUN, finding_id=FINDING),
            answer("Đã tạo proposal, chờ duyệt."))
        session = service.create_session("OPERATOR")
        result = service.chat(session["session_id"], None, RUN, "Mở verify")
        self.assertEqual(result["mode"], "OPERATOR")
        tools = [call["tool"] for call in result["tool_calls"]]
        self.assertEqual(tools[0], "get_findings")
        self.assertIn("propose_verification", tools)
        ledger = FindingLedger(self.root / RUN, RUN)
        self.assertEqual(ledger.state_of(FINDING), "VERIFYING")
        self.assertIn("VERIFY-", self.provider.prompts[1])
        self.assertNotIn("[REDACTED]", self.provider.prompts[1])

    def test_mode_cannot_be_switched_by_a_chat_turn(self):
        service = self.service()
        session = service.create_session("ANALYST")
        with self.assertRaises(ChatError) as caught:
            service.chat(session["session_id"], "OPERATOR", RUN, "Đổi mode")
        self.assertEqual(caught.exception.status, 403)

    def test_operator_without_confirmed_session_is_refused(self):
        service = self.service()
        with self.assertRaises(ChatError) as caught:
            service.chat(None, "OPERATOR", RUN, "Mở verify")
        self.assertEqual(caught.exception.status, 403)

    def test_invented_citation_is_rejected(self):
        bad = answer(citations=("FIND-NOPE-00000000",))
        service = self.service(bad, bad, bad)
        with self.assertRaises(ChatError) as caught:
            service.chat(None, None, RUN, "Có gì?")
        self.assertEqual(caught.exception.status, 502)

    def test_uncited_answer_with_known_ids_must_admit_gaps(self):
        bad = answer(text="Chắc chắn có lỗ hổng XSS.", citations=(), grounded=False)
        service = self.service(tool("get_findings", run_id=RUN), bad, bad, bad)
        with self.assertRaises(ChatError):
            service.chat(None, None, RUN, "Có lỗi gì?")

    def test_classification_without_citation_is_rejected(self):
        bad = answer(text="Có một finding IMPACT_PROVEN, nhưng chưa chứng minh chi tiết.",
                     citations=(), grounded=False)
        service = self.service(tool("get_findings", run_id=RUN), bad, bad, bad)
        with self.assertRaises(ChatError):
            service.chat(None, None, RUN, "Có gì?")

    def test_one_repair_turn_can_add_the_missing_citation(self):
        service = self.service(
            tool("get_findings", run_id=RUN),
            answer(text="Có một finding IMPACT_PROVEN.", citations=(), grounded=False),
            answer())
        result = service.chat(None, None, RUN, "Có gì?")
        self.assertEqual(result["citations"], [FINDING])

    def test_uncited_metadata_answer_is_allowed(self):
        service = self.service(tool("get_state", run_id=RUN),
                               answer(text="Run chạy 14 quyết định, dừng vì hết coverage.",
                                      citations=(), grounded=False))
        result = service.chat(None, None, RUN, "Run chạy bao lâu?")
        self.assertEqual(result["citations"], [])
        self.assertFalse(result["withheld"])

    def test_secret_shaped_answer_is_withheld(self):
        service = self.service(answer(text=f"Token là {JWT}", citations=(), grounded=False))
        result = service.chat(None, None, RUN, "Đọc token")
        self.assertTrue(result["withheld"])
        self.assertNotIn(JWT, result["answer"])

    def test_truncated_jwt_never_reaches_the_provider_prompt(self):
        service = self.service(tool("get_evidence", run_id=RUN, evidence_id=EVIDENCE),
                               answer(citations=(EVIDENCE,)))
        service.chat(None, None, RUN, "Snippet nói gì?")
        self.assertNotIn("eyJ", self.provider.prompts[1])

    def test_pinned_run_cannot_be_overridden_by_a_tool(self):
        service = self.service(tool("get_findings", run_id=OTHER), answer())
        result = service.chat(None, None, RUN, "Tóm tắt")
        self.assertEqual(result["tool_calls"][0]["arguments"]["run_id"], RUN)

    def test_missing_run_is_not_found(self):
        service = self.service()
        with self.assertRaises(ChatError) as caught:
            service.chat(None, None, "RUN-DASH-missing", "Tóm tắt")
        self.assertEqual(caught.exception.status, 404)

    def test_verification_session_id_can_be_cited_after_propose(self):
        import re

        class DynamicProvider:
            def __init__(self):
                self.calls = 0
                self.prompts = []

            def __call__(self, prompt):
                self.prompts.append(prompt)
                self.calls += 1
                if self.calls == 1:
                    payload = tool("propose_verification", run_id=RUN, finding_id=FINDING)
                else:
                    session = re.search(r"VERIFY-[A-Z0-9]+", prompt).group(0)
                    payload = answer(citations=(FINDING, session))
                return {"answer": payload, "model": "stub-model", "requested_model": "stub-model",
                        "usage": {}}

        provider = DynamicProvider()
        service = AssistantService(self.manager, self.index, store=self.store, provider=provider)
        session = service.create_session("OPERATOR")
        result = service.chat(session["session_id"], None, RUN, "Mở verify")
        self.assertTrue(any(item.startswith("VERIFY-") for item in result["citations"]))
        self.assertTrue(result["grounded"])

    def test_transcript_round_trips_after_cache_reset(self):
        service = self.service(answer(text="Chưa chứng minh được điều gì.",
                                      citations=(), grounded=False))
        result = service.chat(None, None, RUN, "Tóm tắt")
        fresh = AssistantStore(self.root / "assistant").get(result["session_id"])
        self.assertEqual(fresh["mode"], "ANALYST")
        self.assertEqual(fresh["turns"][0]["answer"], result["answer"])


if __name__ == "__main__":
    unittest.main()
