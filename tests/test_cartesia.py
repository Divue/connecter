import hashlib
import hmac
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from connectors.cartesia import sync_calls
from core.database import get_all_calls
from main import app

TEST_CARTESIA_SECRET = "cartesia_secret_123"
TEST_CARTESIA_API_KEY = "cartesia_api_key_456"


def sign_cartesia(raw_body: bytes, secret: str, prefix: str = "") -> str:
    return prefix + hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()


@pytest.fixture(autouse=True)
def set_cartesia_env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("CARTESIA_WEBHOOK_SECRET", TEST_CARTESIA_SECRET)
    monkeypatch.setenv("CARTESIA_API_KEY", TEST_CARTESIA_API_KEY)
    monkeypatch.setenv("CARTESIA_BASE_URL", "https://api.cartesia.ai")


def test_cartesia_security_and_auth():
    payload = {"event": "call.ended", "data": {"call_id": "cart_auth_1"}}
    raw = json.dumps(payload).encode("utf-8")
    sig = sign_cartesia(raw, TEST_CARTESIA_SECRET, prefix="sha256=")

    with TestClient(app) as client:
        assert client.post("/webhooks/cartesia", content=raw).status_code == 401
        assert client.post("/webhooks/cartesia", content=raw + b" ", headers={"X-Cartesia-Signature": sig}).status_code == 401
        assert client.post("/webhooks/cartesia", content=raw, headers={"X-Cartesia-Signature": sign_cartesia(raw, "wrong")}).status_code == 401
        assert client.post("/webhooks/cartesia", content=raw, headers={"X-Cartesia-Signature": sig}).status_code == 204
        assert client.post("/webhooks/cartesia", content=raw, headers={"X-API-Key": TEST_CARTESIA_SECRET}).status_code == 204
        assert client.post("/webhooks/cartesia", content=raw, headers={"Authorization": f"Bearer {TEST_CARTESIA_SECRET}"}).status_code == 204


def test_cartesia_invalid_json_and_sparse_payload():
    bad = b"{bad-json"
    with TestClient(app) as client:
        assert client.post("/webhooks/cartesia", content=bad, headers={"X-Cartesia-Signature": sign_cartesia(bad, TEST_CARTESIA_SECRET)}).status_code == 400

        sparse = {"event": "call.started", "data": {"call_id": "cart_sparse_1", "summary": None, "recording_url": None}}
        raw = json.dumps(sparse).encode("utf-8")
        assert client.post("/webhooks/cartesia", content=raw, headers={"X-Cartesia-Signature": sign_cartesia(raw, TEST_CARTESIA_SECRET)}).status_code == 204

    rows = [c for c in get_all_calls() if c["external_id"] == "cart_sparse_1"]
    assert len(rows) == 1
    assert rows[0]["platform"] == "cartesia"
    assert rows[0]["status"] == "in_progress"


def test_cartesia_lifecycle_events_and_rest_sync(monkeypatch: pytest.MonkeyPatch):
    events = [
        {"event": "call.started", "data": {"call_id": "cart_life_1", "agent_id": "cart_ag_1", "start_time": "2026-12-10T10:00:00Z", "voice_id": "sonic-2"}},
        {"event": "call.ended", "data": {"call_id": "cart_life_1", "start_time": "2026-12-10T10:00:00Z", "end_time": "2026-12-10T10:00:35Z", "turns": [{"role": "assistant", "text": "Hi"}, {"role": "user", "text": "Bye"}], "audio_url": "https://cdn.cartesia.ai/cart_life_1.wav"}},
        {"event": "call.analyzed", "data": {"call_id": "cart_life_1", "analysis": {"summary": "Quick greeting"}, "latency": {"p50": 180}}},
    ]
    with TestClient(app) as client:
        for evt in events:
            rb = json.dumps(evt).encode("utf-8")
            assert client.post("/webhooks/cartesia", content=rb, headers={"X-Cartesia-Signature": sign_cartesia(rb, TEST_CARTESIA_SECRET)}).status_code == 204

    rows = [c for c in get_all_calls() if c["external_id"] == "cart_life_1"]
    assert len(rows) == 1
    row = rows[0]
    assert row["status"] == "completed"
    assert row["duration_seconds"] == 35.0
    assert row["transcript"] == "assistant: Hi\nuser: Bye"
    assert row["summary"] == "Quick greeting"
    assert row["recording_url"] == "https://cdn.cartesia.ai/cart_life_1.wav"
    assert row["raw_metadata"]["voice_id"] == "sonic-2"
    assert row["raw_metadata"]["latency"] == {"p50": 180}


@pytest.mark.anyio
async def test_cartesia_rest_sync_cursor_pagination(monkeypatch: pytest.MonkeyPatch):
    page_1 = {"data": [{"id": "cart_api_1", "agent_id": "ag_1", "status": "completed", "duration": 20}], "has_more": True, "next_page": "cur_2"}
    page_2 = {"data": [{"id": "cart_api_2", "agent_id": "ag_1", "status": "completed", "duration": 25}], "has_more": False}

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/agents/calls"
        assert request.headers["X-API-Key"] == TEST_CARTESIA_API_KEY
        assert request.headers["Cartesia-Version"] == "2025-04-16"
        if request.url.params.get("starting_after") == "cur_2":
            return httpx.Response(200, json=page_2)
        return httpx.Response(200, json=page_1)

    transport = httpx.MockTransport(handler)
    orig = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda *a, **kw: orig(*a, transport=transport, **kw))

    synced = await sync_calls()
    assert len(synced) == 2
    assert {c.external_id for c in synced} == {"cart_api_1", "cart_api_2"}


def test_cartesia_dedup_and_merge():
    with TestClient(app) as client:
        dup = {"event": "call.ended", "data": {"call_id": "cart_dup_1", "transcript": "Hi"}}
        dup_b = json.dumps(dup).encode("utf-8")
        hdr = {"X-Cartesia-Signature": sign_cartesia(dup_b, TEST_CARTESIA_SECRET)}
        assert client.post("/webhooks/cartesia", content=dup_b, headers=hdr).status_code == 204
        assert client.post("/webhooks/cartesia", content=dup_b, headers=hdr).status_code == 204
        assert len([c for c in get_all_calls() if c["external_id"] == "cart_dup_1"]) == 1

        p1 = {"event": "call.ended", "data": {"call_id": "cart_m_1", "transcript": "Saved transcript", "language": "en"}}
        p2 = {"event": "call.analyzed", "data": {"call_id": "cart_m_1", "transcript": None, "summary": "Analyzed summary"}}
        for p in (p1, p2):
            rb = json.dumps(p).encode("utf-8")
            assert client.post("/webhooks/cartesia", content=rb, headers={"X-Cartesia-Signature": sign_cartesia(rb, TEST_CARTESIA_SECRET)}).status_code == 204

        rows = [c for c in get_all_calls() if c["external_id"] == "cart_m_1"]
        assert len(rows) == 1
        assert rows[0]["transcript"] == "Saved transcript"
        assert rows[0]["summary"] == "Analyzed summary"
        assert rows[0]["raw_metadata"]["language"] == "en"
