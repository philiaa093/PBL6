"""Deterministic discard guard for two bounded passive page-posture checks."""
import re


CHECKS = ("FRAME_EMBEDDING", "MIME_SNIFFING")
PASSES = ("P1", "P2")
_HEADERS = {"content-security-policy", "content-security-policy-report-only",
            "x-frame-options", "x-content-type-options"}
_FACT_FIELDS = {"pass_id", "status", "headers", "limitations", "capture_valid", "capture_source", "view", "direct_loaded"}
_MESSAGES = {
    "MODEL_UNAVAILABLE_OR_INVALID": "Phản hồi model thiếu hoặc không hợp lệ.",
    "MISSING_MODEL_CANDIDATE": "Model chưa đưa ra nghi vấn cho nhóm kiểm tra này.",
    "INDEPENDENT_CITATIONS_MISSING": "Chưa dẫn đủ bằng chứng riêng của cả hai lượt.",
    "FRAME_ALLOWED_WITHOUT_ENFORCEMENT": "Khung được phép tải khi chưa có chính sách chặn được xác nhận.",
    "NO_RESTRICTIVE_FRAME_HEADER": "Phản hồi HTTP thiếu chính sách hạn chế nhúng chéo nguồn. Hành vi nhúng chưa được đo.",
    "FRAME_POLICY_VIEW_CONFLICT": "Kết quả khung mâu thuẫn với chính sách được ghi nhận.",
    "MIME_HEADER_MISSING_OR_INVALID": "Ít nhất một phản hồi hợp lệ thiếu giá trị nosniff hợp lệ.",
    "COVERAGE_INCOMPLETE": "Chưa đủ hai lượt hợp lệ và nhất quán để bác bỏ nghi vấn.",
    "MODEL_KEEPS_OPEN": "Giữ nhận định cần được người phân tích xem xét.",
    "MODEL_UNCERTAIN": "Model chưa đủ căn cứ để bác bỏ nghi vấn.",
    "DISMISS_SUPPORTED": "Bằng chứng hai lượt hỗ trợ bác bỏ riêng nghi vấn tư thế thụ động này.",
}


def _text(value, maximum=2000):
    return (isinstance(value, str) and 0 < len(value) <= maximum and bool(value.strip())
            and not any(ord(char) < 32 for char in value))


def _frame_policy(headers):
    """Only the normalizer's bounded grammar is supported; enforcing CSP takes precedence."""
    if "content-security-policy" in headers:
        policy = " ".join(headers["content-security-policy"].lower().split())
        if policy in ("frame-ancestors 'self'", "frame-ancestors 'none'"):
            return "BLOCK", ("CSP", policy)
        if policy == "frame-ancestors *":
            return "ALLOW", ("CSP", policy)
        return "UNKNOWN", None
    if "x-frame-options" in headers:
        policy = headers["x-frame-options"].strip().upper()
        if policy in ("DENY", "SAMEORIGIN"):
            return "BLOCK", ("XFO", policy)
        return "UNKNOWN", None
    return "ALLOW", ("NONE", "")


def _coverage(facts):
    reasons, records = [], []
    if not isinstance(facts, list) or len(facts) != 2:
        reasons.append("PASS_COUNT_INVALID")
    items = facts if isinstance(facts, list) and len(facts) <= 8 else []
    ids = [item.get("pass_id") for item in items if isinstance(item, dict)]
    identities_valid = len(ids) == 2 and set(item for item in ids if isinstance(item, str)) == set(PASSES)
    if not identities_valid:
        reasons.append("PASS_ID_MISSING_OR_REUSED")
    for item in items:
        if (not isinstance(item, dict) or set(item) != _FACT_FIELDS
                or item.get("pass_id") not in PASSES
                or type(item.get("status")) is not int
                or type(item.get("capture_valid")) is not bool or type(item.get("direct_loaded")) is not bool
                or item.get("view") not in ("BLOCKED", "ALLOWED", "UNOBSERVED", "SKIPPED")
                or not isinstance(item.get("limitations"), list)
                or any(not _text(value) for value in item["limitations"])
                or not isinstance(item.get("headers"), dict)
                or item["capture_source"] not in ("SIMULATED_FIXTURE", "LAB_GATE_GET")
                or any(name not in _HEADERS or not _text(value, 2048) for name, value in item["headers"].items())):
            reasons.append("FACT_SCHEMA_INVALID")
            continue
        eligible = item["capture_valid"] and item["status"] == 200 and not item["limitations"]
        if not eligible:
            reasons.append("CAPTURE_INELIGIBLE")
        records.append({**item, "eligible": eligible})
    if not identities_valid:
        records = [{**item, "eligible": False} for item in records]
    if len({item["capture_source"] for item in records}) > 1:
        reasons.append("CAPTURE_SOURCES_DIFFER")
    header_passes = [item for item in records if item["eligible"]]
    header_ids = [item["pass_id"] + "-H1" for item in header_passes]
    complete = len(header_passes) == 2 and not reasons
    mime_risk = any(item["headers"].get("x-content-type-options", "").strip().lower() != "nosniff"
                    for item in header_passes)
    mime_reasons = list(reasons)
    if mime_risk:
        mime_reasons.append("MIME_HEADER_MISSING_OR_INVALID")
    mime = {"state": "RISK" if mime_risk else "CLEAR" if complete else "UNKNOWN",
            "required_passes": 2, "eligible_passes": [item["pass_id"] for item in header_passes],
            "evidence_ids": header_ids, "reasons": mime_reasons}
    frame_passes, signatures, frame_risks, frame_evidence = [], [], [], []
    frame_reasons = list(reasons)
    for item in header_passes:
        policy, signature = _frame_policy(item["headers"])
        if policy == "UNKNOWN":
            frame_reasons.append("FRAME_POLICY_UNSUPPORTED")
        if not item["direct_loaded"] or item["view"] in ("UNOBSERVED", "SKIPPED"):
            frame_reasons.append("FRAME_VIEW_UNOBSERVED")
            if policy == "ALLOW":
                frame_risks.append("NO_RESTRICTIVE_FRAME_HEADER")
                frame_evidence.append(item["pass_id"] + "-H1")
            continue
        frame_passes.append(item)
        frame_evidence.extend(item["pass_id"] + suffix for suffix in ("-H1", "-V2"))
        signatures.append(signature)
        if item["view"] == "ALLOWED":
            if policy != "BLOCK":
                frame_risks.append("FRAME_ALLOWED_WITHOUT_ENFORCEMENT")
            elif policy == "BLOCK":
                frame_risks.append("FRAME_POLICY_VIEW_CONFLICT")
        elif policy != "BLOCK":
            frame_reasons.append("FRAME_BLOCK_UNATTRIBUTED")
    if len(signatures) == 2 and signatures[0] != signatures[1]:
        frame_reasons.append("FRAME_POLICY_CHANGED")
    frame_reasons.extend(frame_risks)
    frame_clear = complete and len(frame_passes) == 2 and not frame_reasons
    frame = {"state": "RISK" if frame_risks else "CLEAR" if frame_clear else "UNKNOWN",
             "required_passes": 2, "eligible_passes": [item["pass_id"] for item in frame_passes],
             "evidence_ids": frame_evidence,
             "reasons": list(dict.fromkeys(frame_reasons))}
    return {"FRAME_EMBEDDING": frame, "MIME_SNIFFING": mime}


def _proposals(parsed, available):
    proposals = {}
    if (not isinstance(parsed, dict) or set(parsed) != {"candidates", "decisions"}
            or not isinstance(parsed["candidates"], list) or not isinstance(parsed["decisions"], list)
            or len(parsed["candidates"]) > 4 or len(parsed["decisions"]) > 4):
        return proposals, False

    def citations(value):
        return (isinstance(value, list) and 1 <= len(value) <= 12
                and all(isinstance(item, str) and item in available for item in value)
                and len(value) == len(set(value)))

    valid, seen_ids, seen_checks, seen_decisions = True, set(), set(), set()
    for candidate in parsed["candidates"]:
        if (not isinstance(candidate, dict) or set(candidate) != {"id", "check", "evidence_ids"}
                or not isinstance(candidate.get("id"), str) or not re.fullmatch(r"C[1-4]", candidate["id"])
                or candidate.get("check") not in CHECKS):
            valid = False
            continue
        if candidate["id"] in seen_ids or candidate["check"] in seen_checks:
            valid = False
        seen_ids.add(candidate["id"])
        seen_checks.add(candidate["check"])
        decisions = [item for item in parsed["decisions"] if isinstance(item, dict)
                     and item.get("candidate_id") == candidate["id"]]
        if len(decisions) != 1:
            valid = False
        if not decisions:
            continue
        decision = decisions[0]
        if (set(decision) != {"candidate_id", "disposition", "reason", "evidence_ids"}
                or decision.get("disposition") not in ("KEEP", "DISMISS", "INCONCLUSIVE")
                or not _text(decision.get("reason"))):
            valid = False
            continue
        if not citations(candidate["evidence_ids"]) or not citations(decision["evidence_ids"]):
            valid = False
        if any(citation not in available for citation in re.findall(r"\bP[0-9]+-[HV][0-9]+\b", decision["reason"])):
            valid = False
        if candidate["check"] not in proposals:
            proposals[candidate["check"]] = {"candidate_id": candidate["id"],
                "disposition": decision["disposition"], "reason": decision["reason"],
                "evidence_ids": decision["evidence_ids"] if citations(decision["evidence_ids"]) else []}
        seen_decisions.add(candidate["id"])
    if (len(parsed["decisions"]) != len(parsed["candidates"]) or seen_decisions != seen_ids
            or any(not isinstance(item, dict) or not isinstance(item.get("candidate_id"), str)
                   or item["candidate_id"] not in seen_ids for item in parsed["decisions"])):
        valid = False
    return proposals, valid


def guard_decisions(parsed_or_none, facts) -> dict:
    """Return both checks, retaining proposals while independently guarding every discard."""
    coverage = _coverage(facts)
    available = {pass_id + suffix for pass_id in PASSES for suffix in ("-H1", "-V1", "-V2")}
    proposals, model_valid = _proposals(parsed_or_none, available)
    decisions = []
    for check in CHECKS:
        observed, proposal = coverage[check], proposals.get(check)
        codes = []
        if not model_valid:
            codes.append("MODEL_UNAVAILABLE_OR_INVALID")
        if proposal is None:
            codes.append("MISSING_MODEL_CANDIDATE")
        proposed = proposal["disposition"] if proposal else None
        if observed["state"] == "RISK":
            effective = "OPEN"
            codes.extend(code for code in observed["reasons"] if code in _MESSAGES)
        elif proposed == "KEEP":
            effective = "OPEN"
            codes.append("MODEL_KEEPS_OPEN")
        elif proposed == "DISMISS" and model_valid and observed["state"] == "CLEAR":
            required = {pass_id + "-H1" for pass_id in PASSES}
            if check == "FRAME_EMBEDDING":
                required.update(pass_id + "-V2" for pass_id in PASSES)
            if required.issubset(proposal["evidence_ids"]):
                effective = "DISMISS"
                codes.append("DISMISS_SUPPORTED")
            else:
                effective = "INCONCLUSIVE"
                codes.append("INDEPENDENT_CITATIONS_MISSING")
        else:
            effective = "INCONCLUSIVE"
            codes.append("COVERAGE_INCOMPLETE" if observed["state"] != "CLEAR" else "MODEL_UNCERTAIN")
        decisions.append({"check_id": check, "candidate_id": proposal["candidate_id"] if proposal else None,
            "proposed_disposition": proposed, "proposed_reason": proposal["reason"] if proposal else None,
            "effective_disposition": effective, "guard_reason": " ".join(_MESSAGES[code] for code in dict.fromkeys(codes)),
            "evidence_ids": observed["evidence_ids"], "provenance": "SYSTEM_GUARD", "coverage": observed})
    return {"decisions": decisions, "coverage": coverage}
