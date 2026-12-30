# Python | dashboard backend | FastAPI | engine N/A
import hashlib
import json
from types import SimpleNamespace

from fastapi.testclient import TestClient

from dashboards.app.backend import control_api


def test_viewer_redacts_without_rewriting_artifact(tmp_path, monkeypatch, caplog):
    jwt = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ0ZXN0In0."
    keys = ["access_token", "JWT", "Authorization", "set-Cookie", "clientSecret"]
    payload = {"nested": [{key: jwt for key in keys}], "text": f"Bearer {jwt}", "safe": 7}
    raw = json.dumps(payload, indent=2).encode()
    artifact = tmp_path / "payload.json"
    artifact.write_bytes(raw)
    record = {"evidence_id": "EV-test-abcd", "path": str(artifact),
              "sha256": hashlib.sha256(raw).hexdigest(), "created_at_utc": "2026-12-15T00:00:00Z",
              "metadata": [{"secret": "private-marker"}]}
    monkeypatch.setattr(control_api.run_manager, "_verified_evidence", lambda _: (
        tmp_path, SimpleNamespace(state="VERIFIED"), [(tmp_path / "record-test.json", record)]))
    response = TestClient(control_api.app).get("/api/runs/RUN-test/evidence/EV-test-abcd")
    assert response.status_code == 200
    assert jwt not in response.text and "private-marker" not in response.text
    body = response.json()
    assert body["content"] == {"nested": [dict.fromkeys(keys, "[REDACTED]")],
                               "text": "Bearer [REDACTED]", "safe": 7}
    assert body["record"]["metadata"] == [{"secret": "[REDACTED]"}]
    assert record["metadata"][0]["secret"] == "private-marker"
    assert body["sha256"] == record["sha256"] and artifact.read_bytes() == raw
    assert "evidence_redacted" in caplog.text
    assert jwt not in caplog.text and "private-marker" not in caplog.text
