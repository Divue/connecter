import hashlib
import hmac
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from connectors.bland import sync_calls
from connectors.bland.normalizer import normalize_bland_call
from core.database import get_all_calls
from main import app

TEST_BLAND_SECRET = "bland_webhook_secret_test_123"
TEST_BLAND_API_KEY = "bland_api_key_test_456"


def sign_bland_payload(raw_body: bytes, secret: str) -> str:
    return hmac.new(
        secret.encode("utf-8"),
        raw_body,
        hashlib.sha256,
    ).hexdigest()


@pytest.fixture(autouse=True)
def set_bland_env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("BLAND_WEBHOOK_SECRET", TEST_BLAND_SECRET)
    monkeypatch.setenv("BLAND_API_KEY", TEST_BLAND_API_KEY)


# 1. Security & Auth
def test_bland_security_and_auth():
    payload = {"call_id": "bland_auth_1", "completed": True}
    raw_body = json.dumps(payload).encode("utf-8")
    valid_sig = sign_bland_payload(raw_body, TEST_BLAND_SECRET)

    with TestClient(app) as client:
        # Missing X-Webhook-Signature -> 401
        resp_missing = client.post("/webhooks/bland", content=raw_body)
        assert resp_missing.status_code == 401

        # Tampered body with valid-format signature -> 401
        tampered_body = raw_body + b" "
        resp_tampered = client.post(
            "/webhooks/bland",
            content=tampered_body,
            headers={"X-Webhook-Signature": valid_sig},
        )
        assert resp_tampered.status_code == 401

        # Wrong secret -> 401
        wrong_sig = sign_bland_payload(raw_body, "completely_wrong_secret")
        resp_wrong = client.post(
            "/webhooks/bland",
            content=raw_body,
            headers={"X-Webhook-Signature": wrong_sig},
        )
        assert resp_wrong.status_code == 401

        # Valid HMAC-SHA256 signature -> 204
        resp_valid = client.post(
            "/webhooks/bland",
            content=raw_body,
            headers={"X-Webhook-Signature": valid_sig},
        )
        assert resp_valid.status_code == 204


# 2. Malformed & Sparse Inputs
def test_bland_invalid_json_returns_400():
    bad_body = b"{not-valid-json"
    sig = sign_bland_payload(bad_body, TEST_BLAND_SECRET)

    with TestClient(app) as client:
        resp = client.post(
            "/webhooks/bland",
            content=bad_body,
            headers={"X-Webhook-Signature": sig},
        )
        assert resp.status_code == 400


def test_bland_sparse_payload_no_crash():
    sparse_payload = {
        "call_id": "bland_sparse_1",
        "summary": None,
        "recording_url": None,
        "call_length": None,
    }
    raw_body = json.dumps(sparse_payload).encode("utf-8")
    sig = sign_bland_payload(raw_body, TEST_BLAND_SECRET)

    with TestClient(app) as client:
        resp = client.post(
            "/webhooks/bland",
            content=raw_body,
            headers={"X-Webhook-Signature": sig},
        )
        assert resp.status_code == 204

    calls = [c for c in get_all_calls() if c["external_id"] == "bland_sparse_1"]
    assert len(calls) == 1
    row = calls[0]
    assert row["platform"] == "bland"
    assert row["summary"] is None
    assert row["recording_url"] is None
    assert row["duration_seconds"] is None
    assert row["status"] == "unknown"


# 3. Multiple Entry Shapes
def test_bland_full_webhook_payload_mapping():
    full_payload = {
        "call_id": "bland_full_1",
        "pathway_id": "pathway_xyz",
        "concatenated_transcript": "assistant: Hello!\nuser: I need help with billing.",
        "summary": "Customer asked about billing.",
        "recording_url": "https://recordings.bland.ai/bland_full_1.mp3",
        "call_length": 1.5,  # 1.5 minutes -> 90.0 seconds
        "completed": True,
        "status": "completed",
        "created_at": "2026-12-01T10:00:00Z",
        "end_at": "2026-12-01T10:01:30Z",
        "variables": {"customer_name": "Alice"},
        "pathway_logs": [{"node": "greeting"}],
        "price": 0.135,
        "to": "+15551234567",
        "from": "+15557654321",
        "answered_by": "human",
        "analysis": {"sentiment": "positive"},
        "error_message": None,
    }
    raw_body = json.dumps(full_payload).encode("utf-8")
    sig = sign_bland_payload(raw_body, TEST_BLAND_SECRET)

    with TestClient(app) as client:
        resp = client.post(
            "/webhooks/bland",
            content=raw_body,
            headers={"X-Webhook-Signature": sig},
        )
        assert resp.status_code == 204

    calls = [c for c in get_all_calls() if c["external_id"] == "bland_full_1"]
    assert len(calls) == 1
    row = calls[0]
    assert row["platform"] == "bland"
    assert row["agent_id"] == "pathway_xyz"
    assert row["transcript"] == "assistant: Hello!\nuser: I need help with billing."
    assert row["summary"] == "Customer asked about billing."
    assert row["recording_url"] == "https://recordings.bland.ai/bland_full_1.mp3"
    assert row["duration_seconds"] == 90.0
    assert row["status"] == "completed"
    assert row["started_at"] == "2026-12-01T10:00:00Z"
    assert row["ended_at"] == "2026-12-01T10:01:30Z"
    assert row["raw_metadata"]["variables"] == {"customer_name": "Alice"}
    assert row["raw_metadata"]["price"] == 0.135
    assert row["raw_metadata"]["answered_by"] == "human"


def test_bland_transcripts_array_and_fallback_fields():
    payload = {
        "c_id": "bland_cid_fallback",
        "concatenated_transcript": "",
        "transcripts": [
            {"user": "assistant", "text": "Welcome to Acme."},
            {"user": "user", "text": "Thanks, I have a question."},
        ],
        "corrected_duration": "42.5",
        "queue_status": "queued",
    }
    std = normalize_bland_call(payload)
    assert std.external_id == "bland_cid_fallback"
    assert std.platform == "bland"
    assert std.transcript == "assistant: Welcome to Acme.\nuser: Thanks, I have a question."
    assert std.duration_seconds == 42.5
    assert std.status == "queued"


@pytest.mark.anyio
async def test_bland_rest_sync_calls_mocked(monkeypatch: pytest.MonkeyPatch):
    mock_api_response = {
        "calls": [
            {
                "call_id": "bland_api_1",
                "concatenated_transcript": "assistant: Hi\nuser: Hello",
                "summary": "Quick greeting",
                "recording_url": "https://recordings.bland.ai/bland_api_1.mp3",
                "call_length": 0.5,
                "completed": True,
                "created_at": "2026-12-01T12:00:00Z",
                "end_at": "2026-12-01T12:00:30Z",
                "to": "+15550001111",
            }
        ],
        "has_more": False,
    }

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"
        assert request.url.path == "/v1/calls"
        assert request.headers["Authorization"] == TEST_BLAND_API_KEY
        return httpx.Response(200, json=mock_api_response)

    transport = httpx.MockTransport(handler)
    original_async_client = httpx.AsyncClient

    def mocked_client(*args, **kwargs):
        kwargs["transport"] = transport
        return original_async_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", mocked_client)

    synced = await sync_calls(api_key=TEST_BLAND_API_KEY)
    assert len(synced) == 1
    assert synced[0].external_id == "bland_api_1"
    assert synced[0].duration_seconds == 30.0
    assert synced[0].status == "completed"

    saved = [c for c in get_all_calls() if c["external_id"] == "bland_api_1"]
    assert len(saved) == 1
    assert saved[0]["summary"] == "Quick greeting"
    assert saved[0]["raw_metadata"]["to"] == "+15550001111"


# 4. Deduplication & Non-Destructive Merge
def test_bland_deduplication_and_non_destructive_merge():
    with TestClient(app) as client:
        # 4a. Exact same webhook twice -> skipped duplicate
        dup_payload = {
            "call_id": "bland_dup_1",
            "status": "completed",
            "concatenated_transcript": "Initial transcript",
        }
        dup_bytes = json.dumps(dup_payload).encode("utf-8")
        dup_sig = sign_bland_payload(dup_bytes, TEST_BLAND_SECRET)

        r1 = client.post(
            "/webhooks/bland",
            content=dup_bytes,
            headers={"X-Webhook-Signature": dup_sig},
        )
        r2 = client.post(
            "/webhooks/bland",
            content=dup_bytes,
            headers={"X-Webhook-Signature": dup_sig},
        )
        assert r1.status_code == 204
        assert r2.status_code == 204
        dup_rows = [c for c in get_all_calls() if c["external_id"] == "bland_dup_1"]
        assert len(dup_rows) == 1

        # 4b. Initial partial payload followed by enriched payload -> merges without wiping earlier fields
        call_id = "bland_merge_1"
        partial_payload = {
            "call_id": call_id,
            "completed": False,
            "status": "in_progress",
            "concatenated_transcript": "assistant: How can I help?\nuser: Reset my password.",
            "created_at": "2026-12-01T14:00:00Z",
            "to": "+15559998888",
        }
        enriched_payload = {
            "call_id": call_id,
            "completed": True,
            "status": "completed",
            "concatenated_transcript": None,  # should NOT wipe earlier transcript
            "summary": "Assisted user with password reset.",
            "recording_url": "https://recordings.bland.ai/bland_merge_1.mp3",
            "call_length": 2.0,
            "end_at": "2026-12-01T14:02:00Z",
            "variables": {"ticket_id": "T-99"},
        }

        for p in (partial_payload, enriched_payload):
            raw = json.dumps(p).encode("utf-8")
            sig = sign_bland_payload(raw, TEST_BLAND_SECRET)
            resp = client.post(
                "/webhooks/bland",
                content=raw,
                headers={"X-Webhook-Signature": sig},
            )
            assert resp.status_code == 204

        merged_rows = [c for c in get_all_calls() if c["external_id"] == call_id]
        assert len(merged_rows) == 1
        row = merged_rows[0]
        assert row["status"] == "completed"
        assert row["transcript"] == "assistant: How can I help?\nuser: Reset my password."
        assert row["summary"] == "Assisted user with password reset."
        assert row["recording_url"] == "https://recordings.bland.ai/bland_merge_1.mp3"
        assert row["duration_seconds"] == 120.0
        assert row["started_at"] == "2026-12-01T14:00:00Z"
        assert row["ended_at"] == "2026-12-01T14:02:00Z"
        assert row["raw_metadata"]["to"] == "+15559998888"
        assert row["raw_metadata"]["variables"] == {"ticket_id": "T-99"}
