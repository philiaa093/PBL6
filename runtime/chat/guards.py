"""Shared guards for read-only assistant answers: citations and secrets."""
from __future__ import annotations

import re

from runtime.analysis.analyst import AnalystError
from runtime.evidence.discovery_recorder import redact_secrets


MAX_QUESTION_CHARS = 2000
MAX_ANSWER_CHARS = 2000
MAX_CITATIONS = 20
UNPROVEN = "chưa chứng minh"
WITHHELD_ANSWER = (
    "Không hiển thị câu trả lời: nội dung chứa chuỗi giống bí mật (token, mật khẩu, hash "
    "hoặc email) nên bị chặn. Bằng chứng liên quan vẫn được giữ trong danh sách trích dẫn. "
    "Muốn dùng bí mật phải qua hành động release_credential có phê duyệt riêng."
)
_ID_IN_TEXT = re.compile(r"\b(?:FIND|EV)-[A-Za-z0-9_]+-[0-9a-f]{4,}\b")
_SECURITY_TERMS = ("impact_proven", "verified_in_lab", "signal", "negative", "inconclusive",
                   "refused", "lỗ hổng", "khai thác", "bypass", "injection", "xss", "sqli",
                   "finding", "phát hiện", "bằng chứng", "evidence", "credential")
_CLASSIFICATIONS = ("impact_proven", "verified_in_lab", "signal", "negative",
                    "inconclusive", "refused")


class ChatError(AnalystError):
    """Fail-closed assistant error carrying an HTTP status."""


def validate_question(value: object) -> str:
    if type(value) is not str:
        raise ChatError("Chat question is required", 422)
    question = value.strip()
    if not 3 <= len(question) <= MAX_QUESTION_CHARS:
        raise ChatError("Chat question length is invalid", 422)
    if any(ord(character) < 32 and character not in "\n\t" for character in question):
        raise ChatError("Chat question contains control characters", 422)
    return question


def validate_chat_answer(value: object, known_ids: frozenset[str]) -> dict:
    """A grounded answer cites only identities the tools actually returned."""
    if (not isinstance(value, dict)
            or set(value) != {"action", "answer", "citations", "grounded"}
            or value["action"] != "answer"
            or type(value["grounded"]) is not bool
            or not isinstance(value["answer"], str)):
        raise ChatError("Provider answer schema invalid", 502)
    answer = value["answer"].strip()
    if not 0 < len(answer) <= MAX_ANSWER_CHARS or any(
            ord(character) < 32 and character not in "\n\t" for character in answer):
        raise ChatError("Provider answer schema invalid", 502)
    citations = value["citations"]
    if (not isinstance(citations, list) or len(citations) > MAX_CITATIONS
            or any(not isinstance(item, str) or item not in known_ids for item in citations)
            or len(set(citations)) != len(citations)):
        raise ChatError("Provider citation invalid", 502)
    if value["grounded"] and not citations:
        raise ChatError("Grounded answer needs evidence", 502)
    if not citations and known_ids:
        lowered = answer.lower()
        if any(term in lowered for term in _CLASSIFICATIONS):
            raise ChatError("Answer that states a classification must cite it", 502)
        if UNPROVEN not in lowered and any(term in lowered for term in _SECURITY_TERMS):
            raise ChatError("Uncited security claim must be marked unproven", 502)
    if any(identifier not in known_ids for identifier in _ID_IN_TEXT.findall(answer)):
        raise ChatError("Provider citation invalid", 502)
    return {"answer": answer, "citations": list(citations), "grounded": value["grounded"]}


def withheld_replacement(answer: str) -> str | None:
    """Return a fixed safe notice when the answer contains secret-shaped text."""
    return WITHHELD_ANSWER if redact_secrets(answer) != answer else None
