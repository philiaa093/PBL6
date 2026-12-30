"""Finding context handoff checks. Synthetic runs/findings only."""
from __future__ import annotations

from types import SimpleNamespace

from runtime.chat.finding_context import confirmed_roots, resolve_finding_context


def finding(finding_id, classification="IMPACT_PROVEN", category="SQL_INJECTION",
            resource="/rest/products/search", param="q", detail="Differential impact observed",
            limitations=("bounded payload",), evidence=("EV-1",)):
    return SimpleNamespace(finding_id=finding_id, classification=classification,
                           category=category, resource_ref=resource, input_ref=param,
                           detail=detail, limitations=list(limitations),
                           evidence_ids=list(evidence))


class StubManager:
    def __init__(self, findings):
        self.findings = findings
        self.calls = []

    def get_run_findings(self, run_id):
        self.calls.append(run_id)
        if run_id not in self.findings:
            return None
        return SimpleNamespace(items=self.findings[run_id])


class StubIndex:
    def __init__(self, runs):
        self.runs = runs

    def list_runs(self, limit=None):
        return SimpleNamespace(runs=self.runs[:limit or 20])


def run(run_id, findings_count=1, target_id="lab-juice-shop"):
    return SimpleNamespace(run_id=run_id, target_id=target_id,
                           findings_count=findings_count)


def test_confirmed_roots_dedupes_and_ignores_unproven():
    roots = confirmed_roots([
        finding("FIND-1"),
        finding("FIND-2", detail="second reason", evidence=("EV-2",)),
        finding("FIND-NEG", classification="NEGATIVE"),
        finding("FIND-XSS", category="XSS", resource="/rest/feedback", param="comment"),
    ])
    assert len(roots) == 2
    sqli = roots[0]
    assert sqli["family"] == "SQL_INJECTION"
    assert sqli["resource_ref"] == "/rest/products/search"
    assert sqli["input_ref"] == "q"
    assert sqli["classification"] == "IMPACT_PROVEN"
    assert sqli["finding_ids"] == ["FIND-1", "FIND-2"]
    assert sqli["evidence_ids"] == ["EV-1", "EV-2"]
    assert sqli["reason"] == "Differential impact observed"
    assert sqli["limitations"] == ["bounded payload"]


def test_resolve_skips_newer_runs_without_confirmed_findings():
    manager = StubManager({
        "RUN-NEW": [],
        "RUN-NEG": [finding("FIND-NEG", classification="NEGATIVE")],
        "RUN-SQLI": [finding("FIND-1"), finding("FIND-2")],
        "RUN-OLD": [finding("FIND-OLD", category="XSS")],
    })
    index = StubIndex([run("RUN-NEW", 0), run("RUN-NEG", 1),
                       run("RUN-SQLI", 2), run("RUN-OLD", 1)])
    context = resolve_finding_context(manager, index)
    assert context["run_id"] == "RUN-SQLI"
    assert context["target"] == "lab-juice-shop"
    assert len(context["findings"]) == 1
    assert context["findings"][0]["finding_ids"] == ["FIND-1", "FIND-2"]
    assert context["findings"][0]["resource_ref"] == "/rest/products/search"
    assert context["findings"][0]["input_ref"] == "q"
    assert "RUN-OLD" not in manager.calls


def test_explicit_run_id_is_honoured_and_unknown_falls_back():
    manager = StubManager({
        "RUN-NEG": [finding("FIND-NEG", classification="NEGATIVE")],
        "RUN-SQLI": [finding("FIND-1")],
    })
    index = StubIndex([run("RUN-SQLI", 1), run("RUN-NEG", 1)])
    chosen = resolve_finding_context(manager, index, "RUN-NEG")
    assert chosen["run_id"] == "RUN-NEG"
    assert chosen["findings"] == []

    fallback = resolve_finding_context(manager, index, "RUN-MISSING")
    assert fallback["run_id"] == "RUN-SQLI"
    assert fallback["findings"][0]["finding_ids"] == ["FIND-1"]


def test_invalid_explicit_run_id_is_ignored():
    manager = StubManager({"RUN-SQLI": [finding("FIND-1")]})
    index = StubIndex([run("RUN-SQLI", 1)])
    context = resolve_finding_context(manager, index, "../etc/passwd")
    assert context["run_id"] == "RUN-SQLI"
    assert "../etc/passwd" not in manager.calls


def test_no_runs_returns_none():
    assert resolve_finding_context(StubManager({}), StubIndex([])) is None


def test_only_unconfirmed_runs_return_newest_with_empty_findings():
    manager = StubManager({
        "RUN-NEW": [],
        "RUN-NEG": [finding("FIND-NEG", classification="NEGATIVE")],
    })
    index = StubIndex([run("RUN-NEW", 0), run("RUN-NEG", 1)])
    context = resolve_finding_context(manager, index)
    assert context["run_id"] == "RUN-NEG"
    assert context["findings"] == []


def test_filesystem_scan_picks_newest_confirmed_without_list_runs(tmp_path):
    import json
    import os

    class FastIndex:
        roots = [tmp_path]

        def list_runs(self, limit=None):
            raise AssertionError("list_runs must not be called for the filesystem fast path")

        def find_run_dir(self, run_id):
            return None

    newer = tmp_path / "RUN-NEWER"
    newer.mkdir()
    (newer / "report.json").write_text(json.dumps({
        "target_id": "lab-new", "target_origin": "http://127.0.0.1:18089",
        "findings": [{"finding_id": "FIND-NEG", "classification": "NEGATIVE",
                      "family": "IMPACT_PROBE", "resource_ref": "/x", "input_ref": "a"}],
    }), encoding="utf-8")
    older = tmp_path / "RUN-OLDER"
    older.mkdir()
    (older / "report.json").write_text(json.dumps({
        "target_id": "lab-live", "target_origin": "http://26.96.48.95:18189",
        "findings": [{"finding_id": "FIND-SQLI-9", "classification": "IMPACT_PROVEN",
                      "family": "SQL_INJECTION", "resource_ref": "/rest/products/search",
                      "input_ref": "q", "reason": "diff", "limitations": []}],
    }), encoding="utf-8")
    os.utime(newer / "report.json", (2000, 2000))
    os.utime(older / "report.json", (1000, 1000))
    context = resolve_finding_context(None, FastIndex())
    assert context["run_id"] == "RUN-OLDER"
    assert context["target"] == "lab-live"
    assert context["target_origin"] == "http://26.96.48.95:18189"
    assert context["findings"][0]["finding_ids"] == ["FIND-SQLI-9"]


def test_report_json_fast_path_carries_origin_and_skips_verified_manager(tmp_path):
    import json

    class ReportIndex(StubIndex):
        def find_run_dir(self, run_id):
            directory = tmp_path / run_id
            return directory if directory.is_dir() else None

    class ExplodingManager:
        def get_run_findings(self, run_id):
            raise AssertionError("manager should not be called when report.json exists")

    live = tmp_path / "RUN-LIVE"
    live.mkdir()
    (live / "report.json").write_text(json.dumps({
        "target_origin": "http://26.96.48.95:18189",
        "findings": [
            {"finding_id": "FIND-SQLI-1", "classification": "VERIFIED_IN_LAB",
             "family": "SQL_INJECTION", "resource_ref": "/rest/products/search",
             "input_ref": "q", "reason": "Differential SQL syntax error",
             "limitations": ["syntax-error differential"], "result_evidence_refs": ["EV-A"]},
            {"finding_id": "FIND-NEG", "classification": "NEGATIVE",
             "family": "IMPACT_PROBE", "resource_ref": "/rest/products/search",
             "input_ref": "q", "reason": "negative", "limitations": [], "result_evidence_refs": []},
        ],
    }), encoding="utf-8")
    index = ReportIndex([run("RUN-LIVE", 1, target_id="lab-live-261")])
    context = resolve_finding_context(ExplodingManager(), index)
    assert context["run_id"] == "RUN-LIVE"
    assert context["target"] == "lab-live-261"
    assert context["target_origin"] == "http://26.96.48.95:18189"
    assert len(context["findings"]) == 1
    root = context["findings"][0]
    assert root["finding_ids"] == ["FIND-SQLI-1"]
    assert root["evidence_ids"] == ["EV-A"]
    assert root["classification"] == "VERIFIED_IN_LAB"
