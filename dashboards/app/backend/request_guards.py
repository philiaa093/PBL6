"""Local-only request guards shared by the assistant API.

Extracted from the removed standalone Analyst API so the Workbench assistant
endpoints (Hỏi bằng chứng / Khai thác PoC) stay self-contained.
"""
from __future__ import annotations

import ipaddress
import json
from urllib.parse import urlsplit

from fastapi import HTTPException, Request


def _local(request: Request, mutation: bool) -> None:
    try:
        peer = request.client.host if request.client else ""
        local = peer == "testclient" or ipaddress.ip_address(peer).is_loopback
    except ValueError:
        local = False
    host = urlsplit(str(request.url)).hostname
    if not local or host not in ("localhost", "127.0.0.1", "::1", "testserver"):
        raise HTTPException(403, "Assistant requires a local connection")
    origin = request.headers.get("origin")
    if origin:
        try:
            parsed = urlsplit(origin)
            trusted = (parsed.scheme == "http" and parsed.hostname in ("localhost", "127.0.0.1", "::1", "testserver")
                       and not parsed.username and not parsed.password and not parsed.path and not parsed.query
                       and not parsed.fragment and parsed.port in (8000, 8012, 5173))
        except ValueError:
            trusted = False
        if not trusted:
            raise HTTPException(403, "Assistant requires a trusted local origin")
    elif mutation:
        raise HTTPException(403, "Assistant requires a trusted local origin")
    if request.headers.get("sec-fetch-site") == "cross-site":
        raise HTTPException(403, "Cross-site assistant request refused")


async def _body(request: Request, *, empty: bool = False, limit: int = 1024) -> dict:
    _local(request, True)
    content_type = request.headers.get("content-type", "").split(";", 1)[0].lower()
    raw = bytearray()
    async for chunk in request.stream():
        raw.extend(chunk)
        if len(raw) > limit:
            raise HTTPException(413, "Assistant request too large")
    if not raw and empty:
        return {}
    if content_type != "application/json":
        raise HTTPException(415, "Expected application/json")
    try:
        value = json.loads(raw)
        if not isinstance(value, dict) or (empty and value):
            raise ValueError("invalid body")
        return value
    except (ValueError, UnicodeError):
        raise HTTPException(422, "Invalid assistant request") from None
