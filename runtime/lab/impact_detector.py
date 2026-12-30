"""Pure bounded impact detection for free-form probes.

The detector never dispatches or persists anything. It compares one payload
response body against the matching control response body. SQL injection and
path traversal are proven only by a sentinel that appears in the payload
response and is absent from the control response. An XSS marker lives in the
browser DOM, so HTTP-only detection can never prove XSS impact here.
"""
from __future__ import annotations

import html
import json
import re
import urllib.parse

SQLI = "SQLI"
PATH = "PATH"
XSS = "XSS"
UNKNOWN = "UNKNOWN"

IMPACT_FAMILIES = frozenset({SQLI, PATH})
SUPPORTED_FAMILIES = frozenset({SQLI, PATH, XSS})

# Mirrors the bounded SQL syntax signatures used by SafeInputVerificationExecutor
# plus the common error strings exposed by the disposable lab stack.
SQLI_ERROR_PATTERNS = (
    re.compile(r"syntax error", re.IGNORECASE),
    re.compile(r"sqlite3\.operationalerror", re.IGNORECASE),
    re.compile(r"\bSQLITE_[A-Z][A-Z_]+\b"),
    re.compile(r"unterminated quoted string", re.IGNORECASE),
    re.compile(r"unrecognized token", re.IGNORECASE),
    re.compile(r"sql logic error", re.IGNORECASE),
    re.compile(r"database error", re.IGNORECASE),
    re.compile(r"you have an error in your sql syntax", re.IGNORECASE),
    re.compile(r"\bSQLSTATE\[[0-9A-Z]{5}\]", re.IGNORECASE),
    re.compile(r"\bORA-[0-9]{4,5}\b"),
)

SQLI_SENTINEL = "PBL6_SQLI_OK"
PATH_SENTINEL = "PBL6_PATH_OK"
XSS_SENTINEL = "PBL6_XSS_OK"

PATH_MARKERS = (re.compile(re.escape(PATH_SENTINEL)),)

# A predicate that is false by construction cannot extract rows, so a response
# difference caused by it is syntax noise rather than proven impact.
_FALSE_PREDICATE = re.compile(
    r"(?i)(?:\b1\s*=\s*2\b|\b2\s*=\s*1\b|\b1\s*=\s*0\b|'[^']*'\s*=\s*'[^']*')"
)


def _is_false_predicate(payload_literal: str | None) -> bool:
    if not isinstance(payload_literal, str):
        return False
    for left, right in re.findall(r"'([^']*)'\s*=\s*'([^']*)'", payload_literal):
        if left != right:
            return True
    return bool(_FALSE_PREDICATE.search(payload_literal) and not re.search(r"\b1\s*=\s*1\b", payload_literal))


def _family_evidence(family: str, body: str) -> bool:
    """Return True when the body carries a recognisable marker for the family."""
    if family == SQLI:
        return SQLI_SENTINEL in body or any(
            pattern.search(body) for pattern in SQLI_ERROR_PATTERNS
        )
    if family == PATH:
        return any(pattern.search(body) for pattern in PATH_MARKERS)
    if family == XSS:
        return XSS_SENTINEL in body
    return False


def _strip_reflection(body: str, literal: str | None) -> str:
    """Remove the request literal from a response body.

    Echoing the payload back is not impact. Stripping the literal (and its
    common encodings) leaves only the content the server produced, so a
    reflection-only response collapses to the control.
    """
    if not literal:
        return body
    variants = {
        literal,
        html.escape(literal),
        urllib.parse.quote(literal, safe=""),
        urllib.parse.quote_plus(literal, safe=""),
        json.dumps(literal)[1:-1],
    }
    stripped = body
    for variant in variants:
        if variant:
            stripped = stripped.replace(variant, "")
    return stripped


def detect_impact(
    family: str,
    payload_body: str,
    control_body: str,
    sentinel: str = "",
    payload_literal: str | None = None,
    control_literal: str | None = None,
) -> tuple[bool, bool]:
    """Compare the payload response against the control response.

    Returns ``(impact_observed, sentinel_match)``.

    Impact is proven by a differential that cannot be explained by reflection:

    - SQLI: a SQL error signature, or a larger JSON row count, appears in the
      payload response and not in the control response.
    - PATH: the evaluator-side disclosure sentinel appears in the payload
      response and not in the control response.

    The request literal is stripped from both bodies before comparison, so a
    page that simply echoes the payload cannot be mistaken for impact. The
    sentinel is never required to be known by the planner; it lives in the
    evaluated environment.
    """
    if not isinstance(family, str):
        return False, False
    normalized = family.strip().upper()
    if normalized not in IMPACT_FAMILIES:
        return False, False
    if not isinstance(payload_body, str) or not isinstance(control_body, str):
        return False, False

    sentinel = sentinel if isinstance(sentinel, str) else ""
    payload_cmp = _strip_reflection(payload_body, payload_literal)
    control_cmp = _strip_reflection(control_body, control_literal)
    sentinel_match = bool(sentinel) and sentinel in payload_cmp and sentinel not in control_cmp

    if normalized == SQLI:
        if _is_false_predicate(payload_literal):
            # The predicate is false by construction; any difference is syntax noise.
            return False, sentinel_match
        payload_error = any(pattern.search(payload_cmp) for pattern in SQLI_ERROR_PATTERNS)
        control_error = any(pattern.search(control_cmp) for pattern in SQLI_ERROR_PATTERNS)
        rows_differ = sql_data_differential(payload_cmp, control_cmp)
        impact = sentinel_match or (payload_error and not control_error) or rows_differ
        return impact, sentinel_match

    if normalized == PATH:
        # Path disclosure is only attributed when the evaluator-side sentinel
        # is disclosed by the payload request and not by the control.
        return sentinel_match, sentinel_match

    return False, False


def _json_row_count(body: str) -> int | None:
    try:
        data = json.loads(body)
    except (TypeError, ValueError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("rows"), list):
        return None
    return len(data["rows"])


def sql_data_differential(payload_body: str, control_body: str) -> bool:
    """True when the payload returns more JSON rows than the control.

    A tautology such as ``' OR 1=1--`` returns the full table while the inert
    control returns none. That is a genuine SQLi signal; it is not sentinel
    impact, because the payload did not make the lab marker appear.
    """
    payload_rows = _json_row_count(payload_body)
    control_rows = _json_row_count(control_body)
    return payload_rows is not None and control_rows is not None and payload_rows > control_rows


def select_family(
    intent_family: str | None,
    payload_body: str,
    control_body: str | None = None,
) -> str:
    """Resolve the check family from the planner hint and the response body.

    The planner hint is accepted only when the response supports it. Otherwise
    fall back to SQL evidence, then the path marker, then ``UNKNOWN``. XSS is
    never inferred without its marker because HTTP reflection alone is not
    impact.
    """
    if not isinstance(payload_body, str):
        return UNKNOWN

    intent = intent_family.strip().upper() if isinstance(intent_family, str) else None
    if intent in SUPPORTED_FAMILIES and _family_evidence(intent, payload_body):
        return intent
    if (intent == SQLI and isinstance(control_body, str)
            and sql_data_differential(payload_body, control_body)):
        return SQLI
    if _family_evidence(SQLI, payload_body):
        return SQLI
    if _family_evidence(PATH, payload_body):
        return PATH
    return UNKNOWN
