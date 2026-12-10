import hashlib
import hmac
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from connectors.bolna import sync_calls
from core.database import get_all_calls
from main import app

TEST_BOLNA_SECRET = "bolna_webhook_secret_123"
TEST_BOLNA_API_KEY = "bolna_api_key_456"


def sign_bolna(raw_body: bytes, secret: str, prefix: str = "") -> str:
    return prefix + hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()


@pytest.fixture(autouse=True)
def set_bolna_env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("BOLNA_WEBHOOK_SECRET", TEST_BOLNA_SECRET)
    monkeypatch.setenv("BOLNA_API_KEY", TEST_BOLNA_API_KEY)
    monkeypatch.setenv("BOLNA_AGENT_ID", "bolna_ag_1")
    monkeypatch.setenv("BOLNA_BASE_URL", "https://api.bolna.ai")


def test_bolna_security_and_auth():
    payload = {"id": "exec_auth_1", "status": "completed"}
    raw = json.dumps(payload).encode("utf-8")
    sig = sign_bolna(raw, TEST_BOLNA_SECRET, prefix="sha256=")

    with TestClient(app) as client:
        assert client.post("/webhooks/bolna", content=raw).status_code == 401
        assert client.post("/webhooks/bolna", content=raw + b" ", headers={"X-Bolna-Signature": sig}).status_code == 401
        assert client.post("/webhooks/bolna", content=raw, headers={"X-Bolna-Signature": sign_bolna(raw, "wrong")}).status_code == 401
        assert client.post("/webhooks/bolna", content=raw, headers={"X-Bolna-Signature": sig}).status_code == 204
        assert client.post("/webhooks/bolna", content=raw, headers={"X-Webhook-Secret": TEST_BOLNA_SECRET}).status_code == 204


def test_bolna_invalid_json_and_sparse_payload():
    bad = b"{bad-json"
    with TestClient(app) as client:
        assert client.post("/webhooks/bolna", content=bad, headers={"X-Bolna-Signature": sign_bolna(bad, TEST_BOLNA_SECRET)}).status_code == 400

        sparse = {"id": "exec_sparse_1", "telephony_data": None, "extracted_data": None}
        raw = json.dumps(sparse).encode("utf-8")
        assert client.post("/webhooks/bolna", content=raw, headers={"X-Bolna-Signature": sign_bolna(raw, TEST_BOLNA_SECRET)}).status_code == 204

    rows = [c for c in get_all_calls() if c["external_id"] == "exec_sparse_1"]
    assert len(rows) == 1
    assert rows[0]["platform"] == "bolna"
    assert rows[0]["recording_url"] is None


def test_bolna_nested_telephony_and_extracted_data():
    payload = {
        "id": "exec_full_1",
        "agent_id": "bolna_ag_1",
        "status": "completed",
        "conversation_duration": 72.5,
        "created_at": "2026-12-10T10:00:00Z",
        "updated_at": "2026-12-10T10:01:12Z",
        "transcript": "assistant: Namaste\nuser: Hello",
        "telephony_data": {
            "recording_url": "https://cdn.bolna.ai/rec/exec_full_1.mp3",
            "duration": 72.5,
        },
        "extracted_data": {"summary": "User greeted the agent."},
        "total_cost": 0.12,
        "provider": "plivo",
    }
    raw = json.dumps(payload).encode("utf-8")
    with TestClient(app) as client:
        assert client.post("/webhooks/bolna", content=raw, headers={"X-Bolna-Signature": sign_bolna(raw, TEST_BOLNA_SECRET)}).status_code == 204

    rows = [c for c in get_all_calls() if c["external_id"] == "exec_full_1"]
    assert len(rows) == 1
    row = rows[0]
    assert row["recording_url"] == "https://cdn.bolna.ai/rec/exec_full_1.mp3"
    assert row["summary"] == "User greeted the agent."
    assert row["duration_seconds"] == 72.5
    assert row["raw_metadata"]["provider"] == "plivo"


@pytest.mark.anyio
async def test_bolna_rest_sync_executions_mocked(monkeypatch: pytest.MonkeyPatch):
    mock_resp = {
        "data": [
            {
                "id": "exec_api_1",
                "agent_id": "bolna_ag_1",
                "status": "completed",
                "conversation_duration": 30,
                "transcript": "assistant: Hi",
            }
        ],
        "has_more": False,
    }

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/agent/bolna_ag_1/executions"
        assert request.headers["Authorization"] == f"Bearer {TEST_BOLNA_API_KEY}"
        return httpx.Response(200, json=mock_resp)

    transport = httpx.MockTransport(handler)
    orig = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda *a, **kw: orig(*a, transport=transport, **kw))

    synced = await sync_calls()
    assert len(synced) == 1
    assert synced[0].external_id == "exec_api_1"


def test_bolna_dedup_and_merge():
    with TestClient(app) as client:
        dup = {"id": "exec_dup_1", "status": "completed", "transcript": "Hi"}
        dup_b = json.dumps(dup).encode("utf-8")
        hdr = {"X-Bolna-Signature": sign_bolna(dup_b, TEST_BOLNA_SECRET)}
        assert client.post("/webhooks/bolna", content=dup_b, headers=hdr).status_code == 204
        assert client.post("/webhooks/bolna", content=dup_b, headers=hdr).status_code == 204
        assert len([c for c in get_all_calls() if c["external_id"] == "exec_dup_1"]) == 1

        p1 = {"id": "exec_m_1", "status": "in-progress", "transcript": "Initial", "provider": "twilio"}
        p2 = {"id": "exec_m_1", "status": "completed", "transcript": None, "summary": "Completed call", "telephony_data": {"recording_url": "https://cdn.bolna.ai/rec/m1.mp3"}}
        for p in (p1, p2):
            rb = json.dumps(p).encode("utf-8")
            assert client.post("/webhooks/bolna", content=rb, headers={"X-Bolna-Signature": sign_bolna(rb, TEST_BOLNA_SECRET)}).status_code == 204

        rows = [c for c in get_all_calls() if c["external_id"] == "exec_m_1"]
        assert len(rows) == 1
        assert rows[0]["status"] == "completed"
        assert rows[0]["transcript"] == "Initial"
        assert rows[0]["summary"] == "Completed call"
        assert rows[0]["recording_url"] == "https://cdn.bolna.ai/rec/m1.mp3"
        assert rows[0]["raw_metadata"]["provider"] == "twilio"
