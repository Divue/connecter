import hashlib
import hmac
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from connectors.botpress import sync_calls
from core.database import get_all_calls
from main import app

TEST_BP_SECRET = "botpress_secret_123"
TEST_BP_API_KEY = "botpress_api_key_456"
TEST_BP_BOT_ID = "bot_bp_99"


def sign_bp(raw_body: bytes, secret: str, prefix: str = "") -> str:
    return prefix + hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()


@pytest.fixture(autouse=True)
def set_bp_env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("BOTPRESS_WEBHOOK_SECRET", TEST_BP_SECRET)
    monkeypatch.setenv("BOTPRESS_API_KEY", TEST_BP_API_KEY)
    monkeypatch.setenv("BOTPRESS_BOT_ID", TEST_BP_BOT_ID)
    monkeypatch.setenv("BOTPRESS_BASE_URL", "https://api.botpress.cloud")


def test_botpress_security_and_auth():
    payload = {"type": "conversation.ended", "data": {"conversationId": "bp_auth_1"}}
    raw = json.dumps(payload).encode("utf-8")
    sig = sign_bp(raw, TEST_BP_SECRET, prefix="sha256=")

    with TestClient(app) as client:
        assert client.post("/webhooks/botpress", content=raw).status_code == 401
        assert client.post("/webhooks/botpress", content=raw + b" ", headers={"X-Botpress-Signature": sig}).status_code == 401
        assert client.post("/webhooks/botpress", content=raw, headers={"X-Botpress-Signature": sign_bp(raw, "wrong")}).status_code == 401
        assert client.post("/webhooks/botpress", content=raw, headers={"X-Botpress-Signature": sig}).status_code == 204
        assert client.post("/webhooks/botpress", content=raw, headers={"X-Webhook-Secret": TEST_BP_SECRET}).status_code == 204


def test_botpress_invalid_json_and_sparse_payload():
    bad = b"{bad-json"
    with TestClient(app) as client:
        assert client.post("/webhooks/botpress", content=bad, headers={"X-Botpress-Signature": sign_bp(bad, TEST_BP_SECRET)}).status_code == 400

        sparse = {"type": "conversation.started", "data": {"conversationId": "bp_sparse_1", "tags": None, "messages": None}}
        raw = json.dumps(sparse).encode("utf-8")
        assert client.post("/webhooks/botpress", content=raw, headers={"X-Botpress-Signature": sign_bp(raw, TEST_BP_SECRET)}).status_code == 204

    rows = [c for c in get_all_calls() if c["external_id"] == "bp_sparse_1"]
    assert len(rows) == 1
    assert rows[0]["platform"] == "botpress"
    assert rows[0]["status"] == "in_progress"


def test_botpress_nested_payload_text_messages():
    payload = {
        "type": "conversation.ended",
        "data": {
            "conversationId": "bp_full_1",
            "botId": TEST_BP_BOT_ID,
            "channel": "webchat",
            "createdAt": "2026-12-10T10:00:00Z",
            "endedAt": "2026-12-10T10:00:50Z",
            "messages": [
                {"direction": "outgoing", "payload": {"text": "Hello!"}},
                {"direction": "incoming", "payload": {"text": "I need help."}},
            ],
            "tags": {"summary": "Webchat help request", "recording_url": "https://cdn.botpress.cloud/bp_full_1.mp3"},
        },
    }
    raw = json.dumps(payload).encode("utf-8")
    with TestClient(app) as client:
        assert client.post("/webhooks/botpress", content=raw, headers={"X-Botpress-Signature": sign_bp(raw, TEST_BP_SECRET)}).status_code == 204

    rows = [c for c in get_all_calls() if c["external_id"] == "bp_full_1"]
    assert len(rows) == 1
    row = rows[0]
    assert row["agent_id"] == TEST_BP_BOT_ID
    assert row["transcript"] == "outgoing: Hello!\nincoming: I need help."
    assert row["summary"] == "Webchat help request"
    assert row["recording_url"] == "https://cdn.botpress.cloud/bp_full_1.mp3"
    assert row["duration_seconds"] == 50.0


@pytest.mark.anyio
async def test_botpress_rest_sync_cursor_pagination(monkeypatch: pytest.MonkeyPatch):
    page_1 = {
        "conversations": [{"id": "bp_api_1", "botId": TEST_BP_BOT_ID, "status": "closed"}],
        "meta": {"nextToken": "tok_2"},
    }
    page_2 = {
        "conversations": [{"id": "bp_api_2", "botId": TEST_BP_BOT_ID, "status": "closed"}],
        "meta": {},
    }

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == f"Bearer {TEST_BP_API_KEY}"
        assert request.headers["x-bot-id"] == TEST_BP_BOT_ID
        if request.url.path == "/v1/chat/conversations":
            if request.url.params.get("nextToken") == "tok_2":
                return httpx.Response(200, json=page_2)
            return httpx.Response(200, json=page_1)
        if request.url.path == "/v1/chat/messages":
            cid = request.url.params.get("conversationId")
            return httpx.Response(200, json={"messages": [{"direction": "incoming", "payload": {"text": f"msg for {cid}"}}]})
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    orig = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda *a, **kw: orig(*a, transport=transport, **kw))

    synced = await sync_calls(include_messages=True)
    assert len(synced) == 2
    assert {c.external_id for c in synced} == {"bp_api_1", "bp_api_2"}
    assert "msg for bp_api_1" in (synced[0].transcript or "")


def test_botpress_dedup_and_merge():
    with TestClient(app) as client:
        dup = {"type": "conversation.ended", "data": {"conversationId": "bp_dup_1", "transcript": "Hi"}}
        dup_b = json.dumps(dup).encode("utf-8")
        hdr = {"X-Botpress-Signature": sign_bp(dup_b, TEST_BP_SECRET)}
        assert client.post("/webhooks/botpress", content=dup_b, headers=hdr).status_code == 204
        assert client.post("/webhooks/botpress", content=dup_b, headers=hdr).status_code == 204
        assert len([c for c in get_all_calls() if c["external_id"] == "bp_dup_1"]) == 1

        p1 = {"type": "conversation.started", "data": {"conversationId": "bp_m_1", "transcript": "Hello", "channel": "whatsapp"}}
        p2 = {"type": "conversation.ended", "data": {"conversationId": "bp_m_1", "transcript": None, "summary": "Closed"}}
        for p in (p1, p2):
            rb = json.dumps(p).encode("utf-8")
            assert client.post("/webhooks/botpress", content=rb, headers={"X-Botpress-Signature": sign_bp(rb, TEST_BP_SECRET)}).status_code == 204

        rows = [c for c in get_all_calls() if c["external_id"] == "bp_m_1"]
        assert len(rows) == 1
        assert rows[0]["transcript"] == "Hello"
        assert rows[0]["summary"] == "Closed"
        assert rows[0]["status"] == "completed"
        assert rows[0]["raw_metadata"]["channel"] == "whatsapp"
