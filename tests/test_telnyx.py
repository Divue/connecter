import base64
import hashlib
import hmac
import json
import time

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient

from connectors.telnyx import sync_calls
from connectors.telnyx.normalizer import normalize_telnyx_call
from core.database import get_all_calls
from main import app

TEST_TELNYX_API_KEY = "telnyx_api_key_test_123"
TEST_TELNYX_SECRET = "telnyx_hmac_secret_test_456"

# Generate deterministic Ed25519 test keypair
_PRIVATE_KEY = Ed25519PrivateKey.generate()
_PUBLIC_KEY_B64 = base64.b64encode(
    _PRIVATE_KEY.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
).decode("utf-8")


def sign_telnyx_ed25519(raw_body: bytes, timestamp: int | None = None) -> tuple[str, str]:
    ts = str(timestamp if timestamp is not None else int(time.time()))
    signed_payload = f"{ts}.".encode("utf-8") + raw_body
    sig_b64 = base64.b64encode(_PRIVATE_KEY.sign(signed_payload)).decode("utf-8")
    return sig_b64, ts


def sign_telnyx_hmac(raw_body: bytes, secret: str) -> str:
    return hmac.new(
        secret.encode("utf-8"),
        raw_body,
        hashlib.sha256,
    ).hexdigest()


@pytest.fixture(autouse=True)
def set_telnyx_env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("TELNYX_PUBLIC_KEY", _PUBLIC_KEY_B64)
    monkeypatch.setenv("TELNYX_WEBHOOK_SECRET", TEST_TELNYX_SECRET)
    monkeypatch.setenv("TELNYX_API_KEY", TEST_TELNYX_API_KEY)
    monkeypatch.setenv("TELNYX_BASE_URL", "https://api.telnyx.com/v2")


# 1. Security & Auth
def test_telnyx_security_and_auth():
    payload = {
        "data": {
            "id": "evt_auth_1",
            "event_type": "call.initiated",
            "payload": {"call_control_id": "v3:ctrl_auth_1"},
        }
    }
    raw_body = json.dumps(payload).encode("utf-8")
    valid_sig, valid_ts = sign_telnyx_ed25519(raw_body)

    with TestClient(app) as client:
        # Missing signature -> 401
        resp_missing = client.post("/webhooks/telnyx", content=raw_body)
        assert resp_missing.status_code == 401

        # Tampered body -> 401
        resp_tampered = client.post(
            "/webhooks/telnyx",
            content=raw_body + b" ",
            headers={
                "telnyx-signature-ed25519": valid_sig,
                "telnyx-timestamp": valid_ts,
            },
        )
        assert resp_tampered.status_code == 401

        # Expired timestamp (10 min old) -> 401
        old_ts = int(time.time()) - 600
        expired_sig, expired_ts_str = sign_telnyx_ed25519(raw_body, timestamp=old_ts)
        resp_expired = client.post(
            "/webhooks/telnyx",
            content=raw_body,
            headers={
                "telnyx-signature-ed25519": expired_sig,
                "telnyx-timestamp": expired_ts_str,
            },
        )
        assert resp_expired.status_code == 401

        # Valid Ed25519 signature -> 204
        resp_ed = client.post(
            "/webhooks/telnyx",
            content=raw_body,
            headers={
                "telnyx-signature-ed25519": valid_sig,
                "telnyx-timestamp": valid_ts,
            },
        )
        assert resp_ed.status_code == 204

        # Valid HMAC fallback signature -> 204
        hmac_sig = sign_telnyx_hmac(raw_body, TEST_TELNYX_SECRET)
        resp_hmac = client.post(
            "/webhooks/telnyx",
            content=raw_body,
            headers={"X-Telnyx-Signature": hmac_sig},
        )
        assert resp_hmac.status_code == 204


# 2. Malformed & Sparse Payloads
def test_telnyx_invalid_json_returns_400():
    bad_body = b"{invalid-json"
    sig, ts = sign_telnyx_ed25519(bad_body)

    with TestClient(app) as client:
        resp = client.post(
            "/webhooks/telnyx",
            content=bad_body,
            headers={
                "telnyx-signature-ed25519": sig,
                "telnyx-timestamp": ts,
            },
        )
        assert resp.status_code == 400


def test_telnyx_sparse_call_initiated_no_crash():
    sparse_payload = {
        "data": {
            "id": "evt_sparse_1",
            "event_type": "call.initiated",
            "occurred_at": "2026-12-10T09:00:00Z",
            "payload": {
                "call_control_id": "v3:ctrl_sparse_1",
                "recording_urls": None,
                "summary": None,
                "end_time": None,
            },
        }
    }
    raw_body = json.dumps(sparse_payload).encode("utf-8")
    sig, ts = sign_telnyx_ed25519(raw_body)

    with TestClient(app) as client:
        resp = client.post(
            "/webhooks/telnyx",
            content=raw_body,
            headers={
                "telnyx-signature-ed25519": sig,
                "telnyx-timestamp": ts,
            },
        )
        assert resp.status_code == 204

    rows = [c for c in get_all_calls() if c["external_id"] == "v3:ctrl_sparse_1"]
    assert len(rows) == 1
    row = rows[0]
    assert row["platform"] == "telnyx"
    assert row["status"] == "in_progress"
    assert row["recording_url"] is None
    assert row["summary"] is None
    assert row["ended_at"] is None


# 3. Multiple Entry Shapes
def test_telnyx_hangup_and_recording_saved_envelope():
    envelope = {
        "data": {
            "id": "evt_hangup_1",
            "event_type": "call.hangup",
            "occurred_at": "2026-12-10T10:01:00Z",
            "payload": {
                "call_control_id": "v3:ctrl_full_1",
                "call_session_id": "sess_full_1",
                "call_leg_id": "leg_full_1",
                "connection_id": "conn_99",
                "direction": "incoming",
                "from": "+15551110000",
                "to": "+15552220000",
                "start_time": "2026-12-10T10:00:00Z",
                "end_time": "2026-12-10T10:01:00Z",
                "hangup_cause": "normal_clearing",
                "hangup_source": "caller",
                "sip_hangup_cause": "200",
                "transcript": "Agent: Hello!\nUser: Goodbye.",
                "summary": "Brief inbound call.",
                "recording_urls": {
                    "mp3": "https://cdn.telnyx.com/rec/ctrl_full_1.mp3",
                    "wav": "https://cdn.telnyx.com/rec/ctrl_full_1.wav",
                },
                "ai_insights": {"sentiment": "neutral"},
            },
        }
    }
    raw_body = json.dumps(envelope).encode("utf-8")
    sig, ts = sign_telnyx_ed25519(raw_body)

    with TestClient(app) as client:
        resp = client.post(
            "/webhooks/telnyx",
            content=raw_body,
            headers={
                "telnyx-signature-ed25519": sig,
                "telnyx-timestamp": ts,
            },
        )
        assert resp.status_code == 204

    rows = [c for c in get_all_calls() if c["external_id"] == "v3:ctrl_full_1"]
    assert len(rows) == 1
    row = rows[0]
    assert row["platform"] == "telnyx"
    assert row["agent_id"] == "conn_99"
    assert row["status"] == "completed"
    assert row["duration_seconds"] == 60.0
    assert row["duration_ms"] == 60000
    assert row["recording_url"] == "https://cdn.telnyx.com/rec/ctrl_full_1.mp3"
    assert row["transcript"] == "Agent: Hello!\nUser: Goodbye."
    assert row["summary"] == "Brief inbound call."
    assert row["raw_metadata"]["hangup_cause"] == "normal_clearing"
    assert row["raw_metadata"]["event_id"] == "evt_hangup_1"
    assert row["raw_metadata"]["ai_insights"] == {"sentiment": "neutral"}


def test_telnyx_ai_conversation_turns_fallback():
    conv = {
        "conversation_id": "conv_ai_1",
        "assistant_id": "asst_77",
        "status": "completed",
        "messages": [
            {"role": "assistant", "content": "Welcome to Telnyx AI."},
            {"role": "user", "content": "Check my account."},
        ],
        "ai_summary": "Account check requested.",
        "duration_secs": 33.5,
    }
    std = normalize_telnyx_call(conv)
    assert std.external_id == "conv_ai_1"
    assert std.platform == "telnyx"
    assert std.agent_id == "asst_77"
    assert std.transcript == "assistant: Welcome to Telnyx AI.\nuser: Check my account."
    assert std.summary == "Account check requested."
    assert std.duration_seconds == 33.5
    assert std.duration_ms == 33500
    assert std.status == "completed"


@pytest.mark.anyio
async def test_telnyx_rest_sync_calls_mocked(monkeypatch: pytest.MonkeyPatch):
    mock_api_response = {
        "data": [
            {
                "call_control_id": "v3:ctrl_api_1",
                "connection_id": "conn_api",
                "state": "completed",
                "duration_secs": 45,
                "start_time": "2026-12-10T11:00:00Z",
                "end_time": "2026-12-10T11:00:45Z",
                "direction": "outbound",
            }
        ],
        "meta": {"page_number": 1, "total_pages": 1},
    }

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"
        assert request.url.path == "/v2/calls"
        assert request.headers["Authorization"] == f"Bearer {TEST_TELNYX_API_KEY}"
        return httpx.Response(200, json=mock_api_response)

    transport = httpx.MockTransport(handler)
    original_async_client = httpx.AsyncClient

    def mocked_client(*args, **kwargs):
        kwargs["transport"] = transport
        return original_async_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", mocked_client)

    synced = await sync_calls()
    assert len(synced) == 1
    assert synced[0].external_id == "v3:ctrl_api_1"
    assert synced[0].duration_seconds == 45.0
    assert synced[0].status == "completed"

    saved = [c for c in get_all_calls() if c["external_id"] == "v3:ctrl_api_1"]
    assert len(saved) == 1
    assert saved[0]["raw_metadata"]["direction"] == "outbound"


# 4. Deduplication & Non-Destructive Merge
def test_telnyx_deduplication_and_lifecycle_merge():
    with TestClient(app) as client:
        # 4a. Duplicate data.id webhook skipped cleanly
        dup_payload = {
            "data": {
                "id": "evt_dup_99",
                "event_type": "call.hangup",
                "payload": {
                    "call_control_id": "v3:ctrl_dup_99",
                    "transcript": "Original transcript",
                },
            }
        }
        dup_bytes = json.dumps(dup_payload).encode("utf-8")
        dup_sig, dup_ts = sign_telnyx_ed25519(dup_bytes)

        r1 = client.post(
            "/webhooks/telnyx",
            content=dup_bytes,
            headers={"telnyx-signature-ed25519": dup_sig, "telnyx-timestamp": dup_ts},
        )
        r2 = client.post(
            "/webhooks/telnyx",
            content=dup_bytes,
            headers={"telnyx-signature-ed25519": dup_sig, "telnyx-timestamp": dup_ts},
        )
        assert r1.status_code == 204
        assert r2.status_code == 204
        dup_rows = [c for c in get_all_calls() if c["external_id"] == "v3:ctrl_dup_99"]
        assert len(dup_rows) == 1

        # 4b. call.answered -> call.hangup -> call.recording.saved merges into one row
        ctrl_id = "v3:ctrl_merge_1"
        events = [
            {
                "data": {
                    "id": "evt_m_1",
                    "event_type": "call.answered",
                    "occurred_at": "2026-12-10T12:00:00Z",
                    "payload": {
                        "call_control_id": ctrl_id,
                        "connection_id": "conn_m",
                        "start_time": "2026-12-10T12:00:00Z",
                        "direction": "incoming",
                    },
                }
            },
            {
                "data": {
                    "id": "evt_m_2",
                    "event_type": "call.hangup",
                    "occurred_at": "2026-12-10T12:01:00Z",
                    "payload": {
                        "call_control_id": ctrl_id,
                        "end_time": "2026-12-10T12:01:00Z",
                        "duration_secs": 60,
                        "transcript": "Agent: Hi\nUser: Bye",
                        "summary": "Handled inquiry.",
                        "hangup_cause": "normal_clearing",
                    },
                }
            },
            {
                "data": {
                    "id": "evt_m_3",
                    "event_type": "call.recording.saved",
                    "occurred_at": "2026-12-10T12:01:05Z",
                    "payload": {
                        "call_control_id": ctrl_id,
                        "recording_urls": {
                            "mp3": "https://cdn.telnyx.com/rec/ctrl_merge_1.mp3"
                        },
                    },
                }
            },
        ]

        for evt in events:
            raw = json.dumps(evt).encode("utf-8")
            sig, ts = sign_telnyx_ed25519(raw)
            resp = client.post(
                "/webhooks/telnyx",
                content=raw,
                headers={"telnyx-signature-ed25519": sig, "telnyx-timestamp": ts},
            )
            assert resp.status_code == 204

        merged_rows = [c for c in get_all_calls() if c["external_id"] == ctrl_id]
        assert len(merged_rows) == 1
        row = merged_rows[0]
        assert row["agent_id"] == "conn_m"
        assert row["status"] == "completed"
        assert row["transcript"] == "Agent: Hi\nUser: Bye"
        assert row["summary"] == "Handled inquiry."
        assert row["recording_url"] == "https://cdn.telnyx.com/rec/ctrl_merge_1.mp3"
        assert row["duration_seconds"] == 60.0
        assert row["started_at"] == "2026-12-10T12:00:00Z"
        assert row["ended_at"] == "2026-12-10T12:01:00Z"
        assert row["raw_metadata"]["direction"] == "incoming"
        assert row["raw_metadata"]["hangup_cause"] == "normal_clearing"
