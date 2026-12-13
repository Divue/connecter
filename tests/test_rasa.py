import hashlib
import hmac
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from connectors.rasa import sync_calls
from connectors.rasa.normalizer import normalize_rasa_call
from core.database import get_all_calls
from main import app

TEST_RASA_SECRET = "rasa_webhook_secret_123"
TEST_RASA_TOKEN = "rasa_api_token_456"


def _hmac_sig(raw: bytes, sec: str = TEST_RASA_SECRET, prefix: str = "") -> str:
    return prefix + hmac.new(sec.encode("utf-8"), raw, hashlib.sha256).hexdigest()


@pytest.fixture(autouse=True)
def set_rasa_env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("RASA_WEBHOOK_SECRET", TEST_RASA_SECRET)
    monkeypatch.setenv("RASA_API_TOKEN", TEST_RASA_TOKEN)
    monkeypatch.setenv("RASA_BASE_URL", "http://localhost:5005")
    monkeypatch.delenv("RASA_USER_ID", raising=False)
    monkeypatch.delenv("RASA_CONVERSATION_IDS", raising=False)


# 1. Security: HMAC, X-Rasa-Token, Bearer, ?token=, 401 rejections
def test_rasa_security_and_auth(monkeypatch: pytest.MonkeyPatch):
    payload = {"sender_id": "rasa_auth_1", "event": "user", "text": "Hi"}
    rb = json.dumps(payload).encode("utf-8")

    with TestClient(app) as client:
        # Missing auth -> 401
        assert client.post("/webhooks/rasa", content=rb).status_code == 401
        # Tampered -> 401
        assert (
            client.post(
                "/webhooks/rasa",
                content=rb + b" ",
                headers={"X-Rasa-Signature": _hmac_sig(rb)},
            ).status_code
            == 401
        )
        # Wrong ?token= -> 401
        assert client.post("/webhooks/rasa?token=wrong", content=rb).status_code == 401

        # Valid HMAC -> 204
        assert (
            client.post(
                "/webhooks/rasa",
                content=rb,
                headers={"X-Rasa-Signature": _hmac_sig(rb, prefix="sha256=")},
            ).status_code
            == 204
        )
        # Valid X-Rasa-Token -> 204
        assert (
            client.post(
                "/webhooks/rasa",
                content=rb,
                headers={"X-Rasa-Token": TEST_RASA_SECRET},
            ).status_code
            == 204
        )
        # Valid Bearer -> 204
        assert (
            client.post(
                "/webhooks/rasa",
                content=rb,
                headers={"Authorization": f"Bearer {TEST_RASA_SECRET}"},
            ).status_code
            == 204
        )
        # Valid ?token= -> 204
        assert (
            client.post(f"/webhooks/rasa?token={TEST_RASA_SECRET}", content=rb).status_code
            == 204
        )

        # Whitespace secret -> 401 fail-closed
        monkeypatch.setenv("RASA_WEBHOOK_SECRET", "   ")
        assert (
            client.post(
                "/webhooks/rasa",
                content=rb,
                headers={"X-Rasa-Token": TEST_RASA_SECRET},
            ).status_code
            == 401
        )


# 2. Incremental event broker turn accumulation + Mantle tool_calls
def test_rasa_incremental_broker_accumulation_and_tools():
    events = [
        {"event": "session_started", "sender_id": "rasa_inc_1", "timestamp": 1765380000.0},
        {
            "event": "user",
            "sender_id": "rasa_inc_1",
            "text": "Check order 42",
            "timestamp": 1765380005.0,
            "parse_data": {"intent": {"name": "check_order", "confidence": 0.95}},
        },
        {
            "event": "tool_call",
            "sender_id": "rasa_inc_1",
            "name": "lookup_order",
            "error": False,
            "latency_ms": 110,
            "timestamp": 1765380005.5,
        },
        {
            "event": "tool_call",
            "sender_id": "rasa_inc_1",
            "name": "notify_sms",
            "error": True,
            "timestamp": 1765380006.0,
        },
        {
            "event": "bot",
            "sender_id": "rasa_inc_1",
            "text": "Order 42 is out for delivery.",
            "timestamp": 1765380006.5,
        },
        {
            "event": "session_ended",
            "sender_id": "rasa_inc_1",
            "timestamp": 1765380030.0,
            "summary": "Checked order 42.",
        },
    ]

    with TestClient(app) as client:
        for evt in events:
            rb = json.dumps(evt).encode("utf-8")
            resp = client.post(
                "/webhooks/rasa?agent_name=Order%20Bot",
                content=rb,
                headers={"X-Rasa-Signature": _hmac_sig(rb)},
            )
            assert resp.status_code == 204

    rows = [c for c in get_all_calls() if c["external_id"] == "rasa_inc_1"]
    assert len(rows) == 1
    row = rows[0]
    assert row["status"] == "completed"
    assert row["agent_id"] == "Order Bot"
    assert row["transcript"] == "user: Check order 42\nassistant: Order 42 is out for delivery."
    assert row["summary"] == "Checked order 42."
    assert row["duration_seconds"] == 30.0
    assert len(row["raw_metadata"]["tool_calls"]) == 2
    assert row["raw_metadata"]["tool_calls"][0]["error"] is False
    assert row["raw_metadata"]["tool_calls"][1]["error"] is True


# 3. Full tracker snapshot + turn latencies + duration=0 preservation
def test_rasa_full_tracker_snapshot_and_zero_duration():
    tracker = {
        "sender_id": "rasa_tr_1",
        "current_session_id": None,
        "events": [
            {"event": "session_started", "timestamp": 1765380000.0},
            {"event": "user", "text": "Hi", "timestamp": 1765380001.0},
            {"event": "action", "name": "utter_greet", "timestamp": 1765380001.2},
            {"event": "bot", "text": "Hello!", "timestamp": 1765380001.5},
            {"event": "action", "name": "action_listen", "timestamp": 1765380001.6},
            {"event": "conversation_inactive", "timestamp": 1765380011.0},
        ],
    }
    std = normalize_rasa_call(tracker)
    assert std.external_id == "rasa_tr_1"
    assert std.status == "completed"
    assert std.transcript == "user: Hi\nassistant: Hello!"
    assert std.duration_seconds == 11.0
    assert std.raw_metadata["turn_latencies_ms"] == [500.0]
    assert std.raw_metadata["actions"] == ["utter_greet"]

    zero = normalize_rasa_call({"sender_id": "rasa_zero", "duration_seconds": 0})
    assert zero.duration_seconds == 0.0
    assert zero.duration_ms == 0


# 4. REST client.py: /conversations/{id}/tracker, /users/{user_id}/trackers, guards
@pytest.mark.anyio
async def test_rasa_rest_client_sync_and_guards(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("RASA_API_TOKEN", "  ")
    with pytest.raises(ValueError):
        await sync_calls(conversation_ids=["c1"])
    monkeypatch.setenv("RASA_API_TOKEN", TEST_RASA_TOKEN)

    with pytest.raises(ValueError):
        await sync_calls()

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == f"Bearer {TEST_RASA_TOKEN}"
        if request.url.path == "/conversations/c_1/tracker":
            return httpx.Response(200, json={"sender_id": "c_1", "events": [{"event": "user", "text": "Hey"}]})
        if request.url.path == "/users/u_1/trackers":
            return httpx.Response(200, json=[{"sender_id": "c_user_1", "events": [{"event": "bot", "text": "Yo"}]}])
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    orig = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda *a, **kw: orig(*a, transport=transport, **kw))

    res1 = await sync_calls(conversation_ids=["c_1", "c_1"])
    assert len(res1) == 1
    assert res1[0].external_id == "c_1"

    res2 = await sync_calls(user_id="u_1", max_pages=5)
    assert len(res2) == 1
    assert res2[0].external_id == "c_user_1"
