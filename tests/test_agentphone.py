import hashlib
import hmac
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from connectors.agentphone import sync_calls
from connectors.agentphone.normalizer import normalize_agentphone_call
from core.database import get_all_calls
from main import app

TEST_AP_SECRET = "agentphone_secret_123"
TEST_AP_API_KEY = "agentphone_api_key_456"


def sign_ap(raw_body: bytes, secret: str, prefix: str = "") -> str:
    return prefix + hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()


@pytest.fixture(autouse=True)
def set_ap_env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("AGENTPHONE_WEBHOOK_SECRET", TEST_AP_SECRET)
    monkeypatch.setenv("AGENTPHONE_API_KEY", TEST_AP_API_KEY)
    monkeypatch.setenv("AGENTPHONE_BASE_URL", "https://api.agentphone.ai/v1")


def test_agentphone_security_and_auth():
    payload = {"call_id": "ap_auth_1", "status": "completed"}
    raw = json.dumps(payload).encode("utf-8")
    sig = sign_ap(raw, TEST_AP_SECRET, prefix="sha256=")

    with TestClient(app) as client:
        assert client.post("/webhooks/agentphone", content=raw).status_code == 401
        assert client.post("/webhooks/agentphone", content=raw + b" ", headers={"X-AgentPhone-Signature": sig}).status_code == 401
        assert client.post("/webhooks/agentphone", content=raw, headers={"X-AgentPhone-Signature": sign_ap(raw, "wrong")}).status_code == 401
        assert client.post("/webhooks/agentphone", content=raw, headers={"X-AgentPhone-Signature": sig}).status_code == 204
        assert client.post("/webhooks/agentphone", content=raw, headers={"Authorization": f"Bearer {TEST_AP_SECRET}"}).status_code == 204


def test_agentphone_invalid_json_and_sparse_payload():
    bad = b"{bad-json"
    with TestClient(app) as client:
        assert client.post("/webhooks/agentphone", content=bad, headers={"X-AgentPhone-Signature": sign_ap(bad, TEST_AP_SECRET)}).status_code == 400

        sparse = {"call_id": "ap_sparse_1", "summary": None, "recording_url": None, "duration": None}
        raw = json.dumps(sparse).encode("utf-8")
        assert client.post("/webhooks/agentphone", content=raw, headers={"X-AgentPhone-Signature": sign_ap(raw, TEST_AP_SECRET)}).status_code == 204

    rows = [c for c in get_all_calls() if c["external_id"] == "ap_sparse_1"]
    assert len(rows) == 1
    assert rows[0]["platform"] == "agentphone"


def test_agentphone_full_webhook_and_turns_fallback():
    payload = {
        "event": "call.ended",
        "data": {
            "call_id": "ap_full_1",
            "assistant_id": "ap_asst_1",
            "turns": [
                {"speaker": "agent", "text": "Hello!"},
                {"speaker": "caller", "text": "Checking status."},
            ],
            "analysis": {"summary": "Status inquiry."},
            "recording": {"url": "https://cdn.agentphone.ai/ap_full_1.mp3"},
            "duration_seconds": 40.0,
            "started_at": "2026-12-10T10:00:00Z",
            "ended_at": "2026-12-10T10:00:40Z",
            "direction": "inbound",
            "cost": 0.05,
        },
    }
    raw = json.dumps(payload).encode("utf-8")
    with TestClient(app) as client:
        assert client.post("/webhooks/agentphone", content=raw, headers={"X-AgentPhone-Signature": sign_ap(raw, TEST_AP_SECRET)}).status_code == 204

    rows = [c for c in get_all_calls() if c["external_id"] == "ap_full_1"]
    assert len(rows) == 1
    row = rows[0]
    assert row["agent_id"] == "ap_asst_1"
    assert row["transcript"] == "agent: Hello!\ncaller: Checking status."
    assert row["summary"] == "Status inquiry."
    assert row["recording_url"] == "https://cdn.agentphone.ai/ap_full_1.mp3"
    assert row["duration_seconds"] == 40.0
    assert row["raw_metadata"]["cost"] == 0.05

    std = normalize_agentphone_call({"call_sid": "sid_1", "phone_number_id": "pn_1", "duration_ms": 2500})
    assert std.external_id == "sid_1"
    assert std.agent_id == "pn_1"
    assert std.duration_seconds == 2.5


@pytest.mark.anyio
async def test_agentphone_rest_sync_mocked(monkeypatch: pytest.MonkeyPatch):
    mock_resp = {
        "calls": [
            {"call_id": "ap_api_1", "agent_id": "ag_1", "transcript": "Hi", "duration": 10, "status": "completed"}
        ],
        "has_more": False,
    }

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/v1/calls"
        assert request.headers["Authorization"] == f"Bearer {TEST_AP_API_KEY}"
        return httpx.Response(200, json=mock_resp)

    transport = httpx.MockTransport(handler)
    orig = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda *a, **kw: orig(*a, transport=transport, **kw))

    synced = await sync_calls()
    assert len(synced) == 1
    assert synced[0].external_id == "ap_api_1"


def test_agentphone_dedup_and_merge():
    with TestClient(app) as client:
        dup = {"event": "call.ended", "data": {"call_id": "ap_dup_1", "transcript": "Hi"}}
        dup_b = json.dumps(dup).encode("utf-8")
        hdr = {"X-AgentPhone-Signature": sign_ap(dup_b, TEST_AP_SECRET)}
        assert client.post("/webhooks/agentphone", content=dup_b, headers=hdr).status_code == 204
        assert client.post("/webhooks/agentphone", content=dup_b, headers=hdr).status_code == 204
        assert len([c for c in get_all_calls() if c["external_id"] == "ap_dup_1"]) == 1

        p1 = {"event": "call.answered", "data": {"call_id": "ap_m_1", "transcript": "Start", "direction": "outbound"}}
        p2 = {"event": "call.ended", "data": {"call_id": "ap_m_1", "transcript": None, "summary": "Finished"}}
        for p in (p1, p2):
            rb = json.dumps(p).encode("utf-8")
            assert client.post("/webhooks/agentphone", content=rb, headers={"X-AgentPhone-Signature": sign_ap(rb, TEST_AP_SECRET)}).status_code == 204

        rows = [c for c in get_all_calls() if c["external_id"] == "ap_m_1"]
        assert len(rows) == 1
        assert rows[0]["transcript"] == "Start"
        assert rows[0]["summary"] == "Finished"
        assert rows[0]["status"] == "completed"
        assert rows[0]["raw_metadata"]["direction"] == "outbound"
