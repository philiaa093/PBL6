"""Unit tests for the bounded impact detector (TRANCHE-IMPACT-01, Task 6)."""
from __future__ import annotations

from runtime.lab.impact_detector import detect_impact, select_family


def test_sentinel_only_in_payload_is_impact() -> None:
    assert detect_impact("SQLI", "PBL6_SQLI_OK", "clean", "PBL6_SQLI_OK") == (True, True)


def test_sentinel_in_control_is_not_impact() -> None:
    assert detect_impact(
        "SQLI", "PBL6_SQLI_OK", "PBL6_SQLI_OK", "PBL6_SQLI_OK"
    ) == (False, False)


def test_sentinel_only_in_control_is_not_impact() -> None:
    assert detect_impact("SQLI", "clean", "PBL6_SQLI_OK", "PBL6_SQLI_OK") == (False, False)


def test_unknown_family_is_not_impact() -> None:
    assert detect_impact("UNKNOWN", "PBL6_SQLI_OK", "clean", "PBL6_SQLI_OK") == (False, False)


def test_path_sentinel_only_in_payload_is_impact() -> None:
    body = "file contents outside the web root\nPBL6_PATH_OK"
    assert detect_impact("PATH", body, "not found", "PBL6_PATH_OK") == (True, True)


def test_clean_payload_and_control_are_not_impact() -> None:
    assert detect_impact("SQLI", "welcome", "welcome", "PBL6_SQLI_OK") == (False, False)
    assert detect_impact("PATH", "welcome", "welcome", "PBL6_PATH_OK") == (False, False)


def test_missing_sentinel_in_payload_is_not_impact() -> None:
    assert detect_impact("SQLI", "welcome", "clean", "PBL6_SQLI_OK") == (False, False)


def test_xss_http_only_is_never_impact() -> None:
    assert detect_impact("XSS", "PBL6_XSS_OK", "clean", "PBL6_XSS_OK") == (False, False)


def test_empty_sentinel_fails_closed() -> None:
    assert detect_impact("SQLI", "anything", "clean", "") == (False, False)


def test_reflection_only_is_not_impact() -> None:
    literal = "<script>alert(1)</script>"
    body = f"<p>{literal}</p>"
    assert detect_impact("SQLI", body, "<p></p>", "", payload_literal=literal) == (False, False)


def test_sql_error_in_payload_only_is_impact_without_sentinel() -> None:
    assert detect_impact(
        "SQLI", 'sqlite3.OperationalError: near "\'"', "clean page", ""
    ) == (True, False)


def test_sql_error_in_both_responses_is_not_impact() -> None:
    body = "sqlite3.OperationalError: near"
    assert detect_impact("SQLI", body, body, "") == (False, False)


def test_row_differential_is_impact_without_sentinel() -> None:
    payload = '{"rows": [{"a": 1}, {"a": 2}]}'
    control = '{"rows": []}'
    assert detect_impact("SQLI", payload, control, "") == (True, False)


def test_path_requires_evaluator_side_sentinel() -> None:
    assert detect_impact("PATH", "root:x:0:0", "not found", "") == (False, False)


def test_malformed_bodies_fail_closed() -> None:
    assert detect_impact("SQLI", None, "clean", "PBL6_SQLI_OK") == (False, False)
    assert detect_impact("SQLI", "PBL6_SQLI_OK", None, "PBL6_SQLI_OK") == (False, False)


def test_select_family_prefers_matching_intent() -> None:
    assert select_family("SQLI", "sqlite3.OperationalError: near '1'") == "SQLI"
    assert select_family("sqli", "PBL6_SQLI_OK") == "SQLI"
    assert select_family("PATH", "PBL6_PATH_OK") == "PATH"
    assert select_family("XSS", "<title>PBL6_XSS_OK</title>") == "XSS"


def test_select_family_falls_back_without_matching_intent() -> None:
    assert select_family(None, "SQL syntax error near FROM") == "SQLI"
    assert select_family(None, "PBL6_PATH_OK") == "PATH"
    assert select_family(None, "PBL6_SQLI_OK") == "SQLI"
    assert select_family(None, "clean page") == "UNKNOWN"
    assert select_family("XSS", "clean page") == "UNKNOWN"
    assert select_family(None, "PBL6_XSS_OK") == "UNKNOWN"


def test_select_family_rejects_malformed_body() -> None:
    assert select_family("SQLI", None) == "UNKNOWN"


def test_sql_row_differential_resolves_family() -> None:
    payload = '{"rows": [{"name": "alice"}, {"name": "bob"}]}'
    control = '{"rows": []}'
    assert select_family("SQLI", payload, control) == "SQLI"


def test_sql_row_differential_requires_an_increase() -> None:
    assert select_family("SQLI", '{"rows": []}', '{"rows": []}') == "UNKNOWN"


def test_sqlite_error_page_title_is_impact() -> None:
    page = (
        "<title>Error: SQLITE_ERROR: SELECTs to the left and right of UNION "
        "do not have the same number of result columns</title>"
    )
    assert detect_impact("SQLI", page, '{"status":"success","data":[]}', "") == (True, False)


def test_false_predicate_cannot_prove_impact_from_an_error() -> None:
    error = 'sqlite3.OperationalError: near "1=2--"'
    assert detect_impact(
        "SQLI", error, "clean page", "", payload_literal="' AND 1=2--"
    ) == (False, False)


def test_false_predicate_cannot_prove_impact_from_a_row_difference() -> None:
    payload = '{"rows": [{"a": 1}, {"a": 2}]}'
    control = '{"rows": []}'
    assert detect_impact(
        "SQLI", payload, control, "", payload_literal="' AND 1=2--"
    ) == (False, False)


def test_quoted_false_predicate_cannot_prove_impact() -> None:
    error = "syntax error at or near 'a'"
    assert detect_impact(
        "SQLI", error, "clean page", "", payload_literal="' AND 'a'='b'--"
    ) == (False, False)


def test_true_predicate_still_proves_impact_by_row_difference() -> None:
    payload = '{"rows": [{"a": 1}, {"a": 2}]}'
    control = '{"rows": []}'
    assert detect_impact(
        "SQLI", payload, control, "", payload_literal="' AND 1=1--"
    ) == (True, False)

