import base64
import hashlib
import hmac
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from connectors.deepgram import sync_calls
from connectors.deepgram.normalizer import normalize_deepgram_call
from core.database import get_all_calls
from main import app

TEST_DG_USER = "dg_cb_user"
TEST_DG_PASS = "dg_cb_pass_secret"
TEST_DG_KEY_ID = "dg_key_id_999"
TEST_DG_SECRET = "dg_webhook_secret_123"
TEST_DG_API_KEY = "dg_api_key_456"
TEST_DG_PROJECT = "dg_proj_789"


def _basic_auth(user: str = TEST_DG_USER, pwd: str = TEST_DG_PASS) -> str:
    tok = base64.b64encode(f"{user}:{pwd}".encode("utf-8")).decode("utf-8")
    return f"Basic {tok}"


def _hmac_sig(raw: bytes, sec: str = TEST_DG_SECRET, prefix: str = "") -> str:
    return prefix + hmac.new(sec.encode("utf-8"), raw, hashlib.sha256).hexdigest()


@pytest.fixture(autouse=True)
def set_deepgram_env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("DEEPGRAM_CALLBACK_USERNAME", TEST_DG_USER)
    monkeypatch.setenv("DEEPGRAM_CALLBACK_PASSWORD", TEST_DG_PASS)
    monkeypatch.setenv("DEEPGRAM_API_KEY_ID", TEST_DG_KEY_ID)
    monkeypatch.setenv("DEEPGRAM_WEBHOOK_SECRET", TEST_DG_SECRET)
    monkeypatch.setenv("DEEPGRAM_API_KEY", TEST_DG_API_KEY)
    monkeypatch.setenv("DEEPGRAM_PROJECT_ID", TEST_DG_PROJECT)
    monkeypatch.setenv("DEEPGRAM_BASE_URL", "https://api.deepgram.com/v1")


# 1. Security: Basic Auth + dg-token + HMAC + Bearer + PUT/POST
def test_deepgram_security_and_methods(monkeypatch: pytest.MonkeyPatch):
    payload = {"request_id": "dg_auth_1", "status": "completed"}
    rb = json.dumps(payload).encode("utf-8")

    with TestClient(app) as client:
        # Missing auth -> 401
        assert client.post("/webhooks/deepgram", content=rb).status_code == 401

        # Valid Basic Auth (POST & PUT) without dg-token -> 204
        assert (
            client.post(
                "/webhooks/deepgram",
                content=rb,
                headers={"Authorization": _basic_auth()},
            ).status_code
            == 204
        )
        assert (
            client.put(
                "/webhooks/deepgram",
                content=rb,
                headers={"Authorization": _basic_auth()},
            ).status_code
            == 204
        )

        # Basic Auth + matching dg-token -> 204
        assert (
            client.post(
                "/webhooks/deepgram",
                content=rb,
                headers={"Authorization": _basic_auth(), "dg-token": TEST_DG_KEY_ID},
            ).status_code
            == 204
        )

        # Basic Auth + mismatched dg-token -> 401
        assert (
            client.post(
                "/webhooks/deepgram",
                content=rb,
                headers={"Authorization": _basic_auth(), "dg-token": "wrong_key_id"},
            ).status_code
            == 401
        )

        # Malformed Basic Auth -> 401
        for bad_auth in (
            "Basic !!!not_base64!!!",
            f"Basic {base64.b64encode(b'no_colon').decode()}",
            "Basic ",
        ):
            assert (
                client.post(
                    "/webhooks/deepgram",
                    content=rb,
                    headers={"Authorization": bad_auth},
                ).status_code
                == 401
            )

        # HMAC & Bearer fallback -> 204
        assert (
            client.post(
                "/webhooks/deepgram",
                content=rb,
                headers={"X-Deepgram-Signature": _hmac_sig(rb, prefix="sha256=")},
            ).status_code
            == 204
        )
        assert (
            client.post(
                "/webhooks/deepgram",
                content=rb,
                headers={"Authorization": f"Bearer {TEST_DG_SECRET}"},
            ).status_code
            == 204
        )

        # Whitespace secret fail-closed -> 401
        monkeypatch.setenv("DEEPGRAM_WEBHOOK_SECRET", "   ")
        assert (
            client.post(
                "/webhooks/deepgram",
                content=rb,
                headers={"X-Deepgram-Signature": _hmac_sig(rb)},
            ).status_code
            == 401
        )


# 2. Shape A: Voice Agent events (tool calls, latency, Error -> failed)
def test_deepgram_voice_agent_events_and_error():
    agent_evt = {
        "event_type": "session.ended",
        "events": [
            {"type": "Welcome", "request_id": "dg_va_1"},
            {"type": "ConversationText", "role": "assistant", "content": "Hello!"},
            {"type": "ConversationText", "role": "user", "content": "Check flight."},
            {"type": "FunctionCallRequest", "name": "get_flight", "arguments": {"num": "123"}},
            {"type": "FunctionCallResponse", "name": "get_flight", "output": {"on_time": True}},
            {"type": "AgentThinking", "content": "Summarizing flight status."},
            {"type": "LatencyReport", "stt_latency": 0.1, "tts_latency": 0.12, "total_latency": 0.35},
            {"type": "Error", "description": "TTS stream interrupted"},
        ],
    }
    rb = json.dumps(agent_evt).encode("utf-8")
    with TestClient(app) as client:
        resp = client.post(
            "/webhooks/deepgram?agent_name=Flight%20Bot",
            content=rb,
            headers={"X-Deepgram-Signature": _hmac_sig(rb)},
        )
        assert resp.status_code == 204

    rows = [c for c in get_all_calls() if c["external_id"] == "dg_va_1"]
    assert len(rows) == 1
    row = rows[0]
    assert row["status"] == "failed"
    assert row["agent_id"] == "Flight Bot"
    assert row["transcript"] == "assistant: Hello!\nuser: Check flight."
    assert len(row["raw_metadata"]["tool_calls"]) == 2
    assert len(row["raw_metadata"]["latency_reports"]) == 1
    assert len(row["raw_metadata"]["agent_thinking"]) == 1
    assert len(row["raw_metadata"]["errors"]) == 1


# 3. Shape B: Async Callback (/v1/listen) via PUT with utterances + summary.short + duration=0
def test_deepgram_async_callback_put_zero_duration():
    cb_payload = {
        "metadata": {
            "request_id": "dg_cb_0",
            "created": "2026-12-13T12:00:00Z",
            "duration": 0,
            "channels": 1,
            "extra": {"call_id": "custom_cid_0"},
        },
        "results": {
            "utterances": [
                {"speaker": 0, "transcript": "Good morning."},
                {"speaker": 1, "transcript": "Hello!"},
            ],
            "summary": {"short": "Brief greeting."},
            "sentiments": {"average": {"sentiment": "positive"}},
        },
    }
    rb = json.dumps(cb_payload).encode("utf-8")
    with TestClient(app) as client:
        resp = client.put(
            "/webhooks/deepgram",
            content=rb,
            headers={"Authorization": _basic_auth()},
        )
        assert resp.status_code == 204

    rows = [c for c in get_all_calls() if c["external_id"] == "dg_cb_0"]
    assert len(rows) == 1
    row = rows[0]
    assert row["status"] == "completed"
    assert row["duration_seconds"] == 0.0
    assert row["duration_ms"] == 0
    assert row["transcript"] == "speaker_0: Good morning.\nspeaker_1: Hello!"
    assert row["summary"] == "Brief greeting."
    assert row["raw_metadata"]["sentiments"]["average"]["sentiment"] == "positive"


# 4. Shape C: Management API REST pull (include_details=True, validation, cycle guard)
@pytest.mark.anyio
async def test_deepgram_rest_sync_and_guards(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("DEEPGRAM_API_KEY", "  ")
    with pytest.raises(ValueError):
        await sync_calls()
    monkeypatch.setenv("DEEPGRAM_API_KEY", TEST_DG_API_KEY)

    monkeypatch.setenv("DEEPGRAM_PROJECT_ID", "  ")
    with pytest.raises(ValueError):
        await sync_calls()
    monkeypatch.setenv("DEEPGRAM_PROJECT_ID", TEST_DG_PROJECT)

    page_1 = {
        "requests": [
            {
                "request_id": "dg_mgmt_1",
                "created": "2026-12-13T10:00:00Z",
                "ended": "2026-12-13T10:00:30Z",
                "code": 200,
                "path": "/v1/listen",
            }
        ]
    }
    detail_1 = {
        "request_id": "dg_mgmt_1",
        "response": {"details": {"duration": 30.0, "usd": 0.0043}},
    }

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == f"Token {TEST_DG_API_KEY}"
        if request.url.path == f"/v1/projects/{TEST_DG_PROJECT}/requests":
            return httpx.Response(200, json=page_1)
        if request.url.path == f"/v1/projects/{TEST_DG_PROJECT}/requests/dg_mgmt_1":
            return httpx.Response(200, json=detail_1)
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    orig = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda *a, **kw: orig(*a, transport=transport, **kw))

    synced = await sync_calls(include_details=True, limit=1, max_pages=5)
    assert len(synced) == 1
    assert synced[0].external_id == "dg_mgmt_1"
    assert synced[0].duration_seconds == 30.0
    assert synced[0].raw_metadata["usd"] == 0.0043

    # Cycle guard: repeating same request_id across pages stops cleanly
    call_count = 0

    def repeat_handler(request: httpx.Request) -> httpx.Response:
        nonlocal call_count
        call_count += 1
        return httpx.Response(200, json=page_1)

    rep_transport = httpx.MockTransport(repeat_handler)
    monkeypatch.setattr(httpx, "AsyncClient", lambda *a, **kw: orig(*a, transport=rep_transport, **kw))
    rep_res = await sync_calls(limit=1, max_pages=10)
    assert len(rep_res) == 1
    assert call_count == 2


def test_deepgram_empty_payload_never_invents_id():
    std = normalize_deepgram_call({})
    assert std.external_id == ""
    assert std.transcript is None
    assert std.started_at is None
