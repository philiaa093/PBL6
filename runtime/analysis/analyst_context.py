"""Cost gate and compact, observed-only context for the two HTTP posture checks."""
from runtime.analysis.analyst import AnalystError, canonical_bytes


CONTEXT_BYTE_LIMIT = 4096


def chromium_plan(captures):
    """Start one browser with two fresh contexts only if its result can resolve the question."""
    run, reason = False, "INCOMPLETE_CAPTURE"
    if (len(captures) == 2 and {p.get("pass_id") for p in captures} == {"P1", "P2"}
            and all(p.get("capture_valid") is True and p.get("status") == 200 for p in captures)):
        headers = [p["headers"] for p in captures]
        def controls(h):
            return tuple(h.get(name) for name in ("content-security-policy", "content-security-policy-report-only", "x-frame-options"))
        if any(p.get("limitations") for p in captures):
            reason = "UNSUPPORTED_POLICY"
        elif controls(headers[0]) != controls(headers[1]):
            reason = "INCONSISTENT_FRAMING_POLICY"
        else:
            csp, report_only, xfo = controls(headers[0])
            if xfo and not csp:
                reason = "EXPLICIT_FRAME_HEADER"
            elif csp in ("frame-ancestors 'self'", "frame-ancestors 'none'") and not xfo:
                run, reason = True, "VERIFY_COMPENSATING_OR_OVERLAPPING_POLICY"
            elif csp == "frame-ancestors *" and xfo:
                run, reason = True, "VERIFY_CONFLICTING_POLICIES"
            elif csp and xfo:
                reason = "EXPLICIT_FRAME_PROTECTION"
            elif report_only and not csp and not xfo:
                reason = "REPORT_ONLY_DOES_NOT_ENFORCE"
            else:
                reason = "NO_RESTRICTIVE_FRAME_POLICY"
    return {"run": run, "reason": reason, "pass_ids": ["P1", "P2"] if run else []}


def model_context(facts, plan, mode, system_prompt):
    """Reference repeated normalized observations by index, preserving unique evidence IDs per pass."""
    if mode not in ("sandbox", "lab") or len(facts) != 2:
        raise AnalystError("Invalid browser context", 422)
    expected_source = "LAB_GATE_GET" if mode == "lab" else "SIMULATED_FIXTURE"
    patterns, rows = [], []
    for index, fact in enumerate(facts, 1):
        pid, h = f"P{index}", fact["headers"]
        if (fact["pass_id"] != pid or fact.get("capture_source") != expected_source
                or fact["view"] not in ("ALLOWED", "BLOCKED", "SKIPPED", "UNOBSERVED")
                or type(fact["status"]) is not int or not 0 <= fact["status"] <= 599):
            raise AnalystError("Invalid browser context", 422)
        csp_values = {"frame-ancestors 'self'": "SELF", "frame-ancestors 'none'": "NONE", "frame-ancestors *": "ANY"}
        def enum(key, values):
            return values.get(h[key], "UNKNOWN") if key in h else "ABSENT"
        pattern = {"http": fact["status"], "usable": fact["capture_valid"] is True, "incomplete": bool(fact["limitations"]),
                   "frame_ancestors": enum("content-security-policy", csp_values),
                   "frame_report_only": enum("content-security-policy-report-only", csp_values),
                   "x_frame_options": enum("x-frame-options", {"SAMEORIGIN": "SAMEORIGIN", "DENY": "DENY"}),
                   "content_type_options": enum("x-content-type-options", {"nosniff": "NOSNIFF"}),
                   "direct_loaded": fact["direct_loaded"] is True, "cross_origin_frame": fact["view"]}
        if pattern not in patterns:
            patterns.append(pattern)
        rows.append({"id": pid, "source": fact["capture_source"], "pattern": patterns.index(pattern),
                     "http_ref": pid + "-H1", "direct_view_ref": pid + "-V1", "frame_view_ref": pid + "-V2"})
    context = {"schema": "page-posture-v1", "mode": mode, "browser_decision": plan["reason"],
               "passes": rows, "patterns": patterns}
    prompt = canonical_bytes(context)
    text_bytes = len(prompt) + len(system_prompt.encode("utf-8"))
    if text_bytes > CONTEXT_BYTE_LIMIT:
        raise AnalystError("Browser context budget exceeded", 413)
    return prompt.decode("utf-8"), {"input_text_bytes": text_bytes, "user_text_bytes": len(prompt),
                                   "input_byte_limit": CONTEXT_BYTE_LIMIT, "patterns": len(patterns),
                                   "pass_count": len(rows)}
