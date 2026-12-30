"""Pick the confirmed vulnerability context handed to the OpenCode exploit agent.

The chatbox should not make Slender retype the target. The newest run with a
confirmed finding wins; an explicit run id is honoured; the result carries the
target origin and the deduplicated root causes (address + parameter + family +
finding ids). Production runs are scanned straight from ``report.json`` files
(ordered by mtime) so the drawer banner answers in milliseconds instead of
re-hashing every evidence package; the verified run-manager path stays as a
fallback.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
from types import SimpleNamespace

CONFIRMED_CLASSIFICATIONS = frozenset({"IMPACT_PROVEN", "VERIFIED_IN_LAB"})
MAX_ROOTS = 10
MAX_CANDIDATES = 20
RUN_ID = re.compile(r"^[A-Za-z0-9_\-]{1,128}$")


def _text(value: object) -> str:
    return str(value or "").strip()


def _values(value: object) -> list:
    return list(value) if isinstance(value, (list, tuple)) else []


def confirmed_roots(findings: list) -> list[dict]:
    roots: dict[tuple[str, str, str], dict] = {}
    for item in findings or []:
        classification = _text(getattr(item, "classification", ""))
        if classification not in CONFIRMED_CLASSIFICATIONS:
            continue
        category = _text(getattr(item, "category", "")) or "UNKNOWN"
        resource = _text(getattr(item, "resource_ref", ""))
        parameter = _text(getattr(item, "input_ref", ""))
        key = (category, resource, parameter)
        entry = roots.get(key)
        if entry is None:
            if len(roots) >= MAX_ROOTS:
                continue
            entry = {"family": category, "resource_ref": resource, "input_ref": parameter,
                     "classification": classification, "finding_ids": [],
                     "evidence_ids": [], "reason": _text(getattr(item, "detail", "")),
                     "limitations": []}
            roots[key] = entry
        finding_id = _text(getattr(item, "finding_id", ""))
        if finding_id and finding_id not in entry["finding_ids"]:
            entry["finding_ids"].append(finding_id)
        for evidence_id in _values(getattr(item, "evidence_ids", [])):
            evidence_id = _text(evidence_id)
            if evidence_id and evidence_id not in entry["evidence_ids"]:
                entry["evidence_ids"].append(evidence_id)
        for limitation in _values(getattr(item, "limitations", [])):
            limitation = _text(limitation)
            if limitation and limitation not in entry["limitations"]:
                entry["limitations"].append(limitation)
    return list(roots.values())


def _report_from_dir(directory: Path) -> tuple[list, str, str] | None:
    try:
        report = json.loads((Path(directory) / "report.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(report, dict):
        return None
    origin = _text(report.get("target_origin"))
    target = _text(report.get("target_id"))
    items = []
    raw_findings = report.get("findings")
    if isinstance(raw_findings, list):
        for finding in raw_findings:
            if not isinstance(finding, dict):
                continue
            items.append(SimpleNamespace(
                finding_id=finding.get("finding_id"),
                classification=finding.get("classification"),
                category=finding.get("family") or finding.get("category") or "",
                resource_ref=finding.get("resource_ref") or "",
                input_ref=finding.get("input_ref") or "",
                detail=finding.get("reason") or finding.get("detail") or "",
                limitations=finding.get("limitations") or [],
                evidence_ids=finding.get("result_evidence_refs")
                or finding.get("evidence_ids") or [],
            ))
    return items, origin, target


def _roots_of(run_index) -> list[str]:
    roots = []
    for value in _values(getattr(run_index, "roots", [])):
        roots.append(str(value))
    return roots


def _report_data(run_manager, run_index, run_id: str) -> tuple[list, str, str] | None:
    finder = getattr(run_index, "find_run_dir", None)
    if callable(finder):
        try:
            directory = finder(run_id)
        except Exception:
            directory = None
        if directory:
            data = _report_from_dir(directory)
            if data is not None:
                return data
    roots = _roots_of(run_index)
    output_root = getattr(run_manager, "output_root", None)
    if output_root is not None:
        roots.append(str(output_root))
    for root in roots:
        candidate = Path(root) / run_id
        if candidate.is_dir():
            data = _report_from_dir(candidate)
            if data is not None:
                return data
    return None


def _filesystem_candidates(run_manager, run_index) -> list[tuple[float, str, Path]] | None:
    roots = _roots_of(run_index)
    output_root = getattr(run_manager, "output_root", None)
    if output_root is not None:
        roots.append(str(output_root))
    if not roots:
        return None
    found: dict[str, tuple[float, str, Path]] = {}
    for root in roots:
        try:
            entries = list(os.scandir(root))
        except OSError:
            continue
        for entry in entries:
            try:
                if not entry.is_dir():
                    continue
                report = os.path.join(entry.path, "report.json")
                if not os.path.isfile(report):
                    continue
                mtime = os.path.getmtime(report)
            except OSError:
                continue
            previous = found.get(entry.name)
            if previous is None or mtime > previous[0]:
                found[entry.name] = (mtime, entry.name, Path(entry.path))
    if not found:
        return None
    return sorted(found.values(), key=lambda item: (item[0], item[1]), reverse=True)


def _manager_data(run_manager, run_id: str) -> list | None:
    if run_manager is None:
        return None
    try:
        result = run_manager.get_run_findings(run_id)
    except Exception:
        return None
    if result is None:
        return None
    return list(getattr(result, "items", []) or [])


def _run_data(run_manager, run_index, run_id: str) -> tuple[list, str, str] | None:
    report = _report_data(run_manager, run_index, run_id)
    if report is not None:
        return report
    items = _manager_data(run_manager, run_id)
    if items is None:
        return None
    return items, "", ""


def _candidates(run_index) -> list:
    try:
        return list(run_index.list_runs(limit=MAX_CANDIDATES).runs or [])
    except Exception:
        return []


def _target_of(run_index, run_id: str) -> str:
    for candidate in _candidates(run_index):
        if _text(getattr(candidate, "run_id", "")) == run_id:
            return _text(getattr(candidate, "target_id", ""))
    return ""


def _context(run_id: str, target: str, origin: str, items: list) -> dict:
    return {"run_id": run_id, "target": target, "target_origin": origin,
            "findings": confirmed_roots(items)}


def resolve_finding_context(run_manager, run_index, run_id: str | None = None) -> dict | None:
    if run_id and isinstance(run_id, str) and RUN_ID.fullmatch(run_id):
        data = _run_data(run_manager, run_index, run_id)
        if data is not None:
            items, origin, target = data
            return _context(run_id, target or _target_of(run_index, run_id), origin, items)

    report_candidates = _filesystem_candidates(run_manager, run_index)
    if report_candidates:
        newest: tuple[str, str, str, list] | None = None
        for _, candidate_id, directory in report_candidates:
            data = _report_from_dir(directory)
            if data is None:
                continue
            items, origin, target = data
            roots = confirmed_roots(items)
            if roots:
                return {"run_id": candidate_id, "target": target, "target_origin": origin,
                        "findings": roots}
            if newest is None:
                newest = (candidate_id, target, origin, roots)
        if newest is not None:
            candidate_id, target, origin, roots = newest
            return {"run_id": candidate_id, "target": target, "target_origin": origin,
                    "findings": roots}

    candidates = _candidates(run_index)
    if not candidates:
        return None
    first_with_findings = None
    for candidate in candidates:
        candidate_id = _text(getattr(candidate, "run_id", ""))
        if not candidate_id:
            continue
        try:
            count = int(getattr(candidate, "findings_count", 0) or 0)
        except (TypeError, ValueError):
            count = 0
        if count <= 0:
            continue
        if first_with_findings is None:
            first_with_findings = candidate
        data = _run_data(run_manager, run_index, candidate_id)
        if data is None:
            continue
        items, origin, _ = data
        roots = confirmed_roots(items)
        if roots:
            return {"run_id": candidate_id,
                    "target": _text(getattr(candidate, "target_id", "")),
                    "target_origin": origin, "findings": roots}

    chosen = first_with_findings or candidates[0]
    chosen_id = _text(getattr(chosen, "run_id", ""))
    data = _run_data(run_manager, run_index, chosen_id)
    if data is None:
        return None
    items, origin, _ = data
    return {"run_id": chosen_id, "target": _text(getattr(chosen, "target_id", "")),
            "target_origin": origin, "findings": confirmed_roots(items)}
