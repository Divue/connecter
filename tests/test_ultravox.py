import hashlib
import hmac
import json
import time

import httpx
import pytest
from fastapi.testclient import TestClient

from connectors.ultravox import sync_calls
from core.database import get_all_calls
from main import app

TEST_ULTRAVOX_SECRET = "ultravox_secret_primary,ultravox_secret_rotation"
TEST_ULTRAVOX_API_KEY = "ultravox_api_key_test_789"


def sign_ultravox_payload(
    raw_body: bytes,
    secret: str,
    prefix: str = "",
    timestamp: str | None = None,
) -> str:
    signed = raw_body + timestamp.encode("utf-8") if timestamp is not None else raw_body
    digest = hmac.new(
        secret.encode("utf-8"),
        signed,
        hashlib.sha256,
    ).hexdigest()
    return f"{prefix}{digest}"


@pytest.fixture(autouse=True)
def set_ultravox_env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("ULTRAVOX_WEBHOOK_SECRET", TEST_ULTRAVOX_SECRET)
    monkeypatch.setenv("ULTRAVOX_API_KEY", TEST_ULTRAVOX_API_KEY)
    monkeypatch.setenv("ULTRAVOX_BASE_URL", "https://api.ultravox.ai/api")


# 1. Security & Auth
def test_ultravox_security_and_auth():
    payload = {
        "event": "call.started",
        "call": {"callId": "uv_auth_1"},
    }
    raw_body = json.dumps(payload).encode("utf-8")
    valid_sig_primary = sign_ultravox_payload(raw_body, "ultravox_secret_primary")
    valid_sig_rotation = sign_ultravox_payload(
        raw_body, "ultravox_secret_rotation", prefix="sha256="
    )

    with TestClient(app) as client:
        # Missing signature -> 401
        resp_missing = client.post("/webhooks/ultravox", content=raw_body)
        assert resp_missing.status_code == 401

        # Tampered body -> 401
        resp_tampered = client.post(
            "/webhooks/ultravox",
            content=raw_body + b" ",
            headers={"X-Ultravox-Webhook-Signature": valid_sig_primary},
        )
        assert resp_tampered.status_code == 401

        # Wrong secret -> 401
        wrong_sig = sign_ultravox_payload(raw_body, "wrong_ultravox_secret")
        resp_wrong = client.post(
            "/webhooks/ultravox",
            content=raw_body,
            headers={"X-Ultravox-Webhook-Signature": wrong_sig},
        )
        assert resp_wrong.status_code == 401

        # Valid X-Ultravox-Webhook-Signature with X-Ultravox-Webhook-Timestamp -> 204
        ts_now = str(int(time.time()))
        ts_sig = sign_ultravox_payload(
            raw_body, "ultravox_secret_primary", timestamp=ts_now
        )
        resp_ts = client.post(
            "/webhooks/ultravox",
            content=raw_body,
            headers={
                "X-Ultravox-Webhook-Signature": ts_sig,
                "X-Ultravox-Webhook-Timestamp": ts_now,
            },
        )
        assert resp_ts.status_code == 204

        # Comma-separated rotated signatures in X-Ultravox-Webhook-Signature -> 204
        rotated_sig = (
            "deadbeef0000,"
            + sign_ultravox_payload(raw_body, "ultravox_secret_rotation", timestamp=ts_now)
        )
        resp_rot = client.post(
            "/webhooks/ultravox",
            content=raw_body,
            headers={
                "X-Ultravox-Webhook-Signature": rotated_sig,
                "X-Ultravox-Webhook-Timestamp": ts_now,
            },
        )
        assert resp_rot.status_code == 204

        # Expired timestamp (10 min old) -> 401
        ts_old = str(int(time.time()) - 600)
        old_sig = sign_ultravox_payload(
            raw_body, "ultravox_secret_primary", timestamp=ts_old
        )
        resp_exp = client.post(
            "/webhooks/ultravox",
            content=raw_body,
            headers={
                "X-Ultravox-Webhook-Signature": old_sig,
                "X-Ultravox-Webhook-Timestamp": ts_old,
            },
        )
        assert resp_exp.status_code == 401

        # Valid X-Ultravox-Webhook-Signature (primary & rotation, raw fallback) -> 204
        resp_valid_1 = client.post(
            "/webhooks/ultravox",
            content=raw_body,
            headers={"X-Ultravox-Webhook-Signature": valid_sig_primary},
        )
        assert resp_valid_1.status_code == 204

        resp_valid_2 = client.post(
            "/webhooks/ultravox",
            content=raw_body,
            headers={"X-Ultravox-Webhook-Signature": valid_sig_rotation},
        )
        assert resp_valid_2.status_code == 204


# 2. Malformed & Sparse Payloads
def test_ultravox_invalid_json_returns_400():
    bad_body = b"{invalid-json"
    sig = sign_ultravox_payload(bad_body, "ultravox_secret_primary")

    with TestClient(app) as client:
        resp = client.post(
            "/webhooks/ultravox",
            content=bad_body,
            headers={"X-Ultravox-Webhook-Signature": sig},
        )
        assert resp.status_code == 400


def test_ultravox_sparse_call_started_no_crash():
    sparse_payload = {
        "event": "call.started",
        "call": {
            "callId": "uv_sparse_1",
            "shortSummary": None,
            "recordingUrl": None,
            "ended": None,
        },
    }
    raw_body = json.dumps(sparse_payload).encode("utf-8")
    sig = sign_ultravox_payload(raw_body, "ultravox_secret_primary")

    with TestClient(app) as client:
        resp = client.post(
            "/webhooks/ultravox",
            content=raw_body,
            headers={"X-Ultravox-Webhook-Signature": sig},
        )
        assert resp.status_code == 204

    rows = [c for c in get_all_calls() if c["external_id"] == "uv_sparse_1"]
    assert len(rows) == 1
    row = rows[0]
    assert row["platform"] == "ultravox"
    assert row["status"] == "in_progress"
    assert row["summary"] is None
    assert row["recording_url"] is None
    assert row["ended_at"] is None


# 3. Lifecycle Events & REST Pull
def test_ultravox_lifecycle_events_webhook():
    call_id = "uv_life_1"
    events = [
        {
            "event": "call.started",
            "call": {
                "callId": call_id,
                "agentId": "uv_agent_1",
                "created": "2026-12-10T10:00:00Z",
                "model": "fixie-ai/ultravox",
                "voice": "Mark",
            },
        },
        {
            "event": "call.ended",
            "call": {
                "callId": call_id,
                "ended": "2026-12-10T10:00:45Z",
                "endReason": "hangup",
                "shortSummary": "User asked about hours.",
                "recordingUrl": "https://cdn.ultravox.ai/rec/uv_life_1.wav",
            },
        },
        {
            "event": "call.billed",
            "call": {
                "callId": call_id,
                "billedDuration": "45s",
                "metadata": {"tier": "pro"},
            },
        },
    ]

    with TestClient(app) as client:
        for evt in events:
            raw = json.dumps(evt).encode("utf-8")
            sig = sign_ultravox_payload(raw, "ultravox_secret_primary")
            resp = client.post(
                "/webhooks/ultravox",
                content=raw,
                headers={"X-Ultravox-Webhook-Signature": sig},
            )
            assert resp.status_code == 204

    rows = [c for c in get_all_calls() if c["external_id"] == call_id]
    assert len(rows) == 1
    row = rows[0]
    assert row["platform"] == "ultravox"
    assert row["agent_id"] == "uv_agent_1"
    assert row["status"] == "completed"
    assert row["summary"] == "User asked about hours."
    assert row["recording_url"] == "https://cdn.ultravox.ai/rec/uv_life_1.wav"
    assert row["duration_seconds"] == 45.0
    assert row["duration_ms"] == 45000
    assert row["started_at"] == "2026-12-10T10:00:00Z"
    assert row["ended_at"] == "2026-12-10T10:00:45Z"
    assert row["raw_metadata"]["voice"] == "Mark"
    assert row["raw_metadata"]["endReason"] == "hangup"
    assert row["raw_metadata"]["metadata"] == {"tier": "pro"}


@pytest.mark.anyio
async def test_ultravox_rest_sync_calls_with_messages_and_pagination(
    monkeypatch: pytest.MonkeyPatch,
):
    page_1 = {
        "results": [
            {
                "callId": "uv_api_1",
                "agentId": "uv_agent_api",
                "created": "2026-12-10T11:00:00Z",
                "ended": "2026-12-10T11:00:30Z",
                "billedDuration": "30s",
                "shortSummary": "First call",
            }
        ],
        "next": "https://api.ultravox.ai/api/calls?cursor=page2",
    }
    page_2 = {
        "results": [
            {
                "callId": "uv_api_2",
                "agentId": "uv_agent_api",
                "created": "2026-12-10T11:05:00Z",
                "ended": "2026-12-10T11:05:20Z",
                "shortSummary": "Second call",
            }
        ],
        "next": None,
    }
    messages_1 = {
        "results": [
            {"role": "MESSAGE_ROLE_AGENT", "text": "Hello!"},
            {"role": "MESSAGE_ROLE_USER", "text": "Hi there!"},
        ]
    }
    messages_2 = {
        "results": [
            {"role": "MESSAGE_ROLE_AGENT", "text": "Good morning!"},
        ]
    }

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["X-API-Key"] == TEST_ULTRAVOX_API_KEY
        path = request.url.path
        if path == "/api/calls" and request.url.params.get("cursor") == "page2":
            return httpx.Response(200, json=page_2)
        if path == "/api/calls":
            return httpx.Response(200, json=page_1)
        if path == "/api/calls/uv_api_1/messages":
            return httpx.Response(200, json=messages_1)
        if path == "/api/calls/uv_api_2/messages":
            return httpx.Response(200, json=messages_2)
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    original_async_client = httpx.AsyncClient

    def mocked_client(*args, **kwargs):
        kwargs["transport"] = transport
        return original_async_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", mocked_client)

    synced = await sync_calls(include_messages=True)
    assert len(synced) == 2
    by_id = {c.external_id: c for c in synced}
    assert by_id["uv_api_1"].duration_seconds == 30.0
    assert "MESSAGE_ROLE_AGENT: Hello!" in (by_id["uv_api_1"].transcript or "")
    assert by_id["uv_api_2"].duration_seconds == 20.0
    assert by_id["uv_api_2"].transcript == "MESSAGE_ROLE_AGENT: Good morning!"

    saved = [c for c in get_all_calls() if c["external_id"] in ("uv_api_1", "uv_api_2")]
    assert len(saved) == 2


# 4. Deduplication & Non-Destructive Merge
def test_ultravox_deduplication_and_non_destructive_merge():
    with TestClient(app) as client:
        # 4a. Duplicate call.ended webhook skipped cleanly
        dup_payload = {
            "event": "call.ended",
            "call": {
                "callId": "uv_dup_1",
                "shortSummary": "Original summary",
            },
        }
        dup_bytes = json.dumps(dup_payload).encode("utf-8")
        dup_sig = sign_ultravox_payload(dup_bytes, "ultravox_secret_primary")

        r1 = client.post(
            "/webhooks/ultravox",
            content=dup_bytes,
            headers={"X-Ultravox-Webhook-Signature": dup_sig},
        )
        r2 = client.post(
            "/webhooks/ultravox",
            content=dup_bytes,
            headers={"X-Ultravox-Webhook-Signature": dup_sig},
        )
        assert r1.status_code == 204
        assert r2.status_code == 204
        dup_rows = [c for c in get_all_calls() if c["external_id"] == "uv_dup_1"]
        assert len(dup_rows) == 1

        # 4b. call.ended (with shortSummary) followed by call.billed -> merges without wiping earlier fields
        call_id = "uv_merge_1"
        ended_payload = {
            "event": "call.ended",
            "call": {
                "callId": call_id,
                "agentId": "uv_agent_m",
                "shortSummary": "Resolved customer billing question.",
                "recordingUrl": "https://cdn.ultravox.ai/rec/uv_merge_1.wav",
                "created": "2026-12-10T13:00:00Z",
                "ended": "2026-12-10T13:01:00Z",
                "endReason": "hangup",
            },
        }
        billed_payload = {
            "event": "call.billed",
            "call": {
                "callId": call_id,
                "shortSummary": None,  # must NOT wipe earlier summary
                "billedDuration": "60s",
            },
        }

        for p in (ended_payload, billed_payload):
            raw = json.dumps(p).encode("utf-8")
            sig = sign_ultravox_payload(raw, "ultravox_secret_primary")
            resp = client.post(
                "/webhooks/ultravox",
                content=raw,
                headers={"X-Ultravox-Webhook-Signature": sig},
            )
            assert resp.status_code == 204

        merged_rows = [c for c in get_all_calls() if c["external_id"] == call_id]
        assert len(merged_rows) == 1
        row = merged_rows[0]
        assert row["agent_id"] == "uv_agent_m"
        assert row["status"] == "completed"
        assert row["summary"] == "Resolved customer billing question."
        assert row["recording_url"] == "https://cdn.ultravox.ai/rec/uv_merge_1.wav"
        assert row["duration_seconds"] == 60.0
        assert row["duration_ms"] == 60000
        assert row["raw_metadata"]["endReason"] == "hangup"
        assert row["raw_metadata"]["billedDuration"] == "60s"
