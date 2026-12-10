import hashlib
import hmac
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from connectors.sarvam import sync_calls
from connectors.sarvam.normalizer import normalize_sarvam_call
from core.database import get_all_calls
from main import app

TEST_SARVAM_SECRET = "sarvam_webhook_secret_test_123"
TEST_SARVAM_API_KEY = "sarvam_api_key_test_456"


def sign_sarvam_payload(raw_body: bytes, secret: str, prefix: str = "") -> str:
    digest = hmac.new(
        secret.encode("utf-8"),
        raw_body,
        hashlib.sha256,
    ).hexdigest()
    return f"{prefix}{digest}"


@pytest.fixture(autouse=True)
def set_sarvam_env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("SARVAM_WEBHOOK_SECRET", TEST_SARVAM_SECRET)
    monkeypatch.setenv("SARVAM_API_KEY", TEST_SARVAM_API_KEY)
    monkeypatch.setenv("SARVAM_BASE_URL", "https://api.sarvam.ai/v1")


# 1. Security & Auth
def test_sarvam_security_and_auth():
    payload = {"call_id": "sarvam_auth_1", "status": "completed"}
    raw_body = json.dumps(payload).encode("utf-8")
    valid_sig = sign_sarvam_payload(raw_body, TEST_SARVAM_SECRET)
    prefixed_sig = sign_sarvam_payload(
        raw_body, TEST_SARVAM_SECRET, prefix="sha256="
    )

    with TestClient(app) as client:
        # Missing auth header -> 401
        resp_missing = client.post("/webhooks/sarvam", content=raw_body)
        assert resp_missing.status_code == 401

        # Tampered body -> 401
        resp_tampered = client.post(
            "/webhooks/sarvam",
            content=raw_body + b" ",
            headers={"X-Sarvam-Signature": valid_sig},
        )
        assert resp_tampered.status_code == 401

        # Wrong secret -> 401
        wrong_sig = sign_sarvam_payload(raw_body, "wrong_sarvam_secret")
        resp_wrong = client.post(
            "/webhooks/sarvam",
            content=raw_body,
            headers={"X-Sarvam-Signature": wrong_sig},
        )
        assert resp_wrong.status_code == 401

        # Valid X-Sarvam-Signature (with sha256= prefix) -> 204
        resp_sig = client.post(
            "/webhooks/sarvam",
            content=raw_body,
            headers={"X-Sarvam-Signature": prefixed_sig},
        )
        assert resp_sig.status_code == 204

        # Valid X-Webhook-Secret fallback -> 204
        resp_secret_hdr = client.post(
            "/webhooks/sarvam",
            content=raw_body,
            headers={"X-Webhook-Secret": TEST_SARVAM_SECRET},
        )
        assert resp_secret_hdr.status_code == 204

        # Valid Authorization Bearer fallback -> 204
        resp_bearer = client.post(
            "/webhooks/sarvam",
            content=raw_body,
            headers={"Authorization": f"Bearer {TEST_SARVAM_SECRET}"},
        )
        assert resp_bearer.status_code == 204


# 2. Malformed & Sparse Payloads
def test_sarvam_invalid_json_returns_400():
    bad_body = b"{invalid-json"
    sig = sign_sarvam_payload(bad_body, TEST_SARVAM_SECRET)

    with TestClient(app) as client:
        resp = client.post(
            "/webhooks/sarvam",
            content=bad_body,
            headers={"X-Sarvam-Signature": sig},
        )
        assert resp.status_code == 400


def test_sarvam_sparse_payload_no_crash():
    sparse_payload = {
        "call_id": "sarvam_sparse_1",
        "summary": None,
        "recording_url": None,
        "duration": None,
    }
    raw_body = json.dumps(sparse_payload).encode("utf-8")
    sig = sign_sarvam_payload(raw_body, TEST_SARVAM_SECRET)

    with TestClient(app) as client:
        resp = client.post(
            "/webhooks/sarvam",
            content=raw_body,
            headers={"X-Sarvam-Signature": sig},
        )
        assert resp.status_code == 204

    rows = [c for c in get_all_calls() if c["external_id"] == "sarvam_sparse_1"]
    assert len(rows) == 1
    row = rows[0]
    assert row["platform"] == "sarvam"
    assert row["summary"] is None
    assert row["recording_url"] is None
    assert row["duration_seconds"] is None
    assert row["duration_ms"] is None
    assert row["status"] == "unknown"


# 3. Multiple Entry Shapes
def test_sarvam_full_post_call_payload():
    full_payload = {
        "call_id": "sarvam_full_1",
        "agent_id": "sarvam_agent_hi",
        "transcript": "Agent: नमस्ते! मैं आपकी कैसे मदद कर सकता हूँ?\nUser: मुझे अपने ऑर्डर की जानकारी चाहिए।",
        "summary": "User inquired about their order status in Hindi.",
        "recording_url": "https://recordings.sarvam.ai/sarvam_full_1.wav",
        "duration_seconds": 48.5,
        "status": "completed",
        "started_at": "2026-12-09T10:00:00Z",
        "ended_at": "2026-12-09T10:00:48Z",
        "language": "Hindi",
        "language_code": "hi-IN",
        "model": "bulbul-v2",
        "caller_number": "+919876543210",
        "callee_number": "+918012345678",
        "direction": "inbound",
        "disconnect_reason": "caller_hangup",
        "variables": {"order_id": "ORD-991"},
        "extracted_data": {"intent": "order_status"},
        "metrics": {"turns": 4},
        "latency_ms": 320,
    }
    raw_body = json.dumps(full_payload).encode("utf-8")
    sig = sign_sarvam_payload(raw_body, TEST_SARVAM_SECRET)

    with TestClient(app) as client:
        resp = client.post(
            "/webhooks/sarvam",
            content=raw_body,
            headers={"X-Sarvam-Signature": sig},
        )
        assert resp.status_code == 204

    rows = [c for c in get_all_calls() if c["external_id"] == "sarvam_full_1"]
    assert len(rows) == 1
    row = rows[0]
    assert row["platform"] == "sarvam"
    assert row["agent_id"] == "sarvam_agent_hi"
    assert "नमस्ते" in row["transcript"]
    assert row["summary"] == "User inquired about their order status in Hindi."
    assert row["recording_url"] == "https://recordings.sarvam.ai/sarvam_full_1.wav"
    assert row["duration_seconds"] == 48.5
    assert row["duration_ms"] == 48500
    assert row["status"] == "completed"
    assert row["started_at"] == "2026-12-09T10:00:00Z"
    assert row["ended_at"] == "2026-12-09T10:00:48Z"
    assert row["raw_metadata"]["language_code"] == "hi-IN"
    assert row["raw_metadata"]["extracted_data"] == {"intent": "order_status"}
    assert row["raw_metadata"]["latency_ms"] == 320


def test_sarvam_event_wrapped_turns_and_fallbacks():
    envelope = {
        "event": "call.ended",
        "data": {
            "session_id": "sarvam_sess_1",
            "bot_id": "bot_ta_01",
            "messages": [
                {"role": "assistant", "content": "Hello, welcome to Sarvam."},
                {"role": "user", "text": "Please check my appointment."},
            ],
            "analysis": {"summary": "Appointment check."},
            "audio_url": "https://cdn.sarvam.ai/audio/sarvam_sess_1.mp3",
            "duration_ms": 15250,
            "start_time": 1765274400000,
            "end_time": 1765274415250,
            "language_code": "ta-IN",
        },
    }
    std = normalize_sarvam_call(envelope)
    assert std.external_id == "sarvam_sess_1"
    assert std.platform == "sarvam"
    assert std.agent_id == "bot_ta_01"
    assert (
        std.transcript
        == "assistant: Hello, welcome to Sarvam.\nuser: Please check my appointment."
    )
    assert std.summary == "Appointment check."
    assert std.recording_url == "https://cdn.sarvam.ai/audio/sarvam_sess_1.mp3"
    assert std.duration_ms == 15250
    assert std.duration_seconds == 15.25
    assert std.status == "completed"
    assert std.started_at is not None
    assert std.ended_at is not None
    assert std.raw_metadata["language_code"] == "ta-IN"


@pytest.mark.anyio
async def test_sarvam_rest_sync_calls_mocked(monkeypatch: pytest.MonkeyPatch):
    mock_api_response = {
        "calls": [
            {
                "call_id": "sarvam_api_1",
                "agent_id": "sarvam_agent_1",
                "transcript": "assistant: Namaste\nuser: Status please",
                "summary": "REST call log item",
                "recording_url": "https://recordings.sarvam.ai/sarvam_api_1.wav",
                "duration": 22.0,
                "status": "completed",
                "started_at": "2026-12-09T11:00:00Z",
                "ended_at": "2026-12-09T11:00:22Z",
                "language_code": "kn-IN",
            }
        ],
        "has_more": False,
    }

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"
        assert request.url.path == "/v1/call-logs"
        assert request.headers["api-subscription-key"] == TEST_SARVAM_API_KEY
        return httpx.Response(200, json=mock_api_response)

    transport = httpx.MockTransport(handler)
    original_async_client = httpx.AsyncClient

    def mocked_client(*args, **kwargs):
        kwargs["transport"] = transport
        return original_async_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", mocked_client)

    synced = await sync_calls()
    assert len(synced) == 1
    assert synced[0].external_id == "sarvam_api_1"
    assert synced[0].platform == "sarvam"
    assert synced[0].duration_seconds == 22.0
    assert synced[0].duration_ms == 22000

    saved = [c for c in get_all_calls() if c["external_id"] == "sarvam_api_1"]
    assert len(saved) == 1
    assert saved[0]["summary"] == "REST call log item"
    assert saved[0]["raw_metadata"]["language_code"] == "kn-IN"


# 4. Deduplication & Non-Destructive Merge
def test_sarvam_deduplication_and_non_destructive_merge():
    with TestClient(app) as client:
        # 4a. Duplicate webhook skipped cleanly
        dup_payload = {
            "event": "call.completed",
            "data": {
                "call_id": "sarvam_dup_1",
                "transcript": "Initial Sarvam transcript",
            },
        }
        dup_bytes = json.dumps(dup_payload).encode("utf-8")
        dup_sig = sign_sarvam_payload(dup_bytes, TEST_SARVAM_SECRET)

        r1 = client.post(
            "/webhooks/sarvam",
            content=dup_bytes,
            headers={"X-Sarvam-Signature": dup_sig},
        )
        r2 = client.post(
            "/webhooks/sarvam",
            content=dup_bytes,
            headers={"X-Sarvam-Signature": dup_sig},
        )
        assert r1.status_code == 204
        assert r2.status_code == 204
        dup_rows = [c for c in get_all_calls() if c["external_id"] == "sarvam_dup_1"]
        assert len(dup_rows) == 1

        # 4b. Partial call.started followed by enriched call.completed -> merges without wiping earlier fields
        call_id = "sarvam_merge_1"
        started_payload = {
            "event": "call.started",
            "data": {
                "call_id": call_id,
                "agent_id": "sarvam_agent_merge",
                "transcript": "assistant: Namaste\nuser: Need loan info.",
                "started_at": "2026-12-09T12:00:00Z",
                "language_code": "hi-IN",
            },
        }
        completed_payload = {
            "event": "call.completed",
            "data": {
                "call_id": call_id,
                "transcript": None,  # must NOT wipe earlier transcript
                "summary": "Provided loan eligibility details.",
                "recording_url": "https://recordings.sarvam.ai/sarvam_merge_1.wav",
                "duration_seconds": 75.0,
                "ended_at": "2026-12-09T12:01:15Z",
                "extracted_data": {"product": "home_loan"},
            },
        }

        for p in (started_payload, completed_payload):
            raw = json.dumps(p).encode("utf-8")
            sig = sign_sarvam_payload(raw, TEST_SARVAM_SECRET)
            resp = client.post(
                "/webhooks/sarvam",
                content=raw,
                headers={"X-Sarvam-Signature": sig},
            )
            assert resp.status_code == 204

        merged_rows = [c for c in get_all_calls() if c["external_id"] == call_id]
        assert len(merged_rows) == 1
        row = merged_rows[0]
        assert row["agent_id"] == "sarvam_agent_merge"
        assert row["status"] == "completed"
        assert row["transcript"] == "assistant: Namaste\nuser: Need loan info."
        assert row["summary"] == "Provided loan eligibility details."
        assert row["recording_url"] == "https://recordings.sarvam.ai/sarvam_merge_1.wav"
        assert row["duration_seconds"] == 75.0
        assert row["duration_ms"] == 75000
        assert row["started_at"] == "2026-12-09T12:00:00Z"
        assert row["ended_at"] == "2026-12-09T12:01:15Z"
        assert row["raw_metadata"]["language_code"] == "hi-IN"
        assert row["raw_metadata"]["extracted_data"] == {"product": "home_loan"}
