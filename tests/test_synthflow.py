import hashlib
import hmac
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from connectors.synthflow import sync_calls
from connectors.synthflow.normalizer import normalize_synthflow_call
from core.database import get_all_calls
from main import app

TEST_SYNTHFLOW_SECRET = "synthflow_webhook_secret_test_123"
TEST_SYNTHFLOW_API_KEY = "synthflow_api_key_test_456"


def sign_synthflow_payload(raw_body: bytes, secret: str, prefix: str = "") -> str:
    digest = hmac.new(
        secret.encode("utf-8"),
        raw_body,
        hashlib.sha256,
    ).hexdigest()
    return f"{prefix}{digest}"


@pytest.fixture(autouse=True)
def set_synthflow_env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("SYNTHFLOW_WEBHOOK_SECRET", TEST_SYNTHFLOW_SECRET)
    monkeypatch.setenv("SYNTHFLOW_API_KEY", TEST_SYNTHFLOW_API_KEY)
    monkeypatch.setenv("SYNTHFLOW_BASE_URL", "https://api.synthflow.ai/v2")


# 1. Security & Auth
def test_synthflow_security_and_auth():
    payload = {"call_id": "sf_auth_1", "call_status": "completed"}
    raw_body = json.dumps(payload).encode("utf-8")
    valid_sig = sign_synthflow_payload(raw_body, TEST_SYNTHFLOW_SECRET)
    prefixed_sig = sign_synthflow_payload(
        raw_body, TEST_SYNTHFLOW_SECRET, prefix="sha256="
    )

    with TestClient(app) as client:
        # Missing signature -> 401
        resp_missing = client.post("/webhooks/synthflow", content=raw_body)
        assert resp_missing.status_code == 401

        # Tampered body -> 401
        resp_tampered = client.post(
            "/webhooks/synthflow",
            content=raw_body + b" ",
            headers={"X-Synthflow-Signature": valid_sig},
        )
        assert resp_tampered.status_code == 401

        # Wrong secret -> 401
        wrong_sig = sign_synthflow_payload(raw_body, "wrong_synthflow_secret")
        resp_wrong = client.post(
            "/webhooks/synthflow",
            content=raw_body,
            headers={"X-Synthflow-Signature": wrong_sig},
        )
        assert resp_wrong.status_code == 401

        # Valid X-Synthflow-Signature (with sha256= prefix) -> 204
        resp_valid_1 = client.post(
            "/webhooks/synthflow",
            content=raw_body,
            headers={"X-Synthflow-Signature": prefixed_sig},
        )
        assert resp_valid_1.status_code == 204

        # Valid HTTP_SYNTHFLOW_SIGNATURE -> 204
        resp_valid_2 = client.post(
            "/webhooks/synthflow",
            content=raw_body,
            headers={"HTTP_SYNTHFLOW_SIGNATURE": valid_sig},
        )
        assert resp_valid_2.status_code == 204


# 2. Malformed & Sparse Payloads
def test_synthflow_invalid_json_returns_400():
    bad_body = b"{invalid-json"
    sig = sign_synthflow_payload(bad_body, TEST_SYNTHFLOW_SECRET)

    with TestClient(app) as client:
        resp = client.post(
            "/webhooks/synthflow",
            content=bad_body,
            headers={"X-Synthflow-Signature": sig},
        )
        assert resp.status_code == 400


def test_synthflow_sparse_payload_no_crash():
    sparse_payload = {
        "call_id": "sf_sparse_1",
        "summary": None,
        "recording_url": None,
        "duration": None,
    }
    raw_body = json.dumps(sparse_payload).encode("utf-8")
    sig = sign_synthflow_payload(raw_body, TEST_SYNTHFLOW_SECRET)

    with TestClient(app) as client:
        resp = client.post(
            "/webhooks/synthflow",
            content=raw_body,
            headers={"X-Synthflow-Signature": sig},
        )
        assert resp.status_code == 204

    rows = [c for c in get_all_calls() if c["external_id"] == "sf_sparse_1"]
    assert len(rows) == 1
    row = rows[0]
    assert row["platform"] == "synthflow"
    assert row["summary"] is None
    assert row["recording_url"] is None
    assert row["duration_seconds"] is None
    assert row["duration_ms"] is None
    assert row["status"] == "unknown"


# 3. Multiple Entry Shapes
def test_synthflow_full_post_call_payload():
    full_payload = {
        "call_id": "sf_full_1",
        "model_id": "model_abc",
        "transcript": "Agent: Hello!\nUser: I want to book an appointment.",
        "summary": "User requested an appointment booking.",
        "recording_url": "https://recordings.synthflow.ai/sf_full_1.mp3",
        "duration": 64.5,
        "call_status": "completed",
        "start_time": "1761150177868",
        "end_time": "1761150242368",
        "end_call_reason": "user_hangup",
        "type_of_call": "inbound",
        "lead_phone_number": "+15551112222",
        "phone_number_from": "+15551112222",
        "phone_number_to": "+15553334444",
        "lead_name": "Jane Doe",
        "executed_actions": ["book_calendar"],
        "all_executed_actions": [{"action": "book_calendar", "status": "ok"}],
        "collected_variables": {"date": "2026-12-10"},
        "telephony_disconnect_reason": "normal_clearing",
        "telephony_rtp_mos": 4.3,
        "judge_results": {"passed": True},
    }
    raw_body = json.dumps(full_payload).encode("utf-8")
    sig = sign_synthflow_payload(raw_body, TEST_SYNTHFLOW_SECRET)

    with TestClient(app) as client:
        resp = client.post(
            "/webhooks/synthflow",
            content=raw_body,
            headers={"X-Synthflow-Signature": sig},
        )
        assert resp.status_code == 204

    rows = [c for c in get_all_calls() if c["external_id"] == "sf_full_1"]
    assert len(rows) == 1
    row = rows[0]
    assert row["platform"] == "synthflow"
    assert row["agent_id"] == "model_abc"
    assert row["transcript"] == "Agent: Hello!\nUser: I want to book an appointment."
    assert row["summary"] == "User requested an appointment booking."
    assert row["recording_url"] == "https://recordings.synthflow.ai/sf_full_1.mp3"
    assert row["duration_seconds"] == 64.5
    assert row["duration_ms"] == 64500
    assert row["status"] == "completed"
    assert row["started_at"] == "2025-10-22T16:22:57.868000Z"
    assert row["ended_at"] == "2025-10-22T16:24:02.368000Z"
    assert row["raw_metadata"]["executed_actions"] == ["book_calendar"]
    assert row["raw_metadata"]["collected_variables"] == {"date": "2026-12-10"}
    assert row["raw_metadata"]["telephony_rtp_mos"] == 4.3
    assert row["raw_metadata"]["judge_results"] == {"passed": True}


def test_synthflow_iso_timestamp_and_fallback_fields():
    payload = {
        "id": "sf_iso_1",
        "agent_id": "agent_fallback_9",
        "transcript": "",
        "messages": [
            {"role": "assistant", "content": "How can I help?"},
            {"role": "user", "content": "Check my balance."},
        ],
        "analysis": {"summary": "Balance inquiry."},
        "duration": 12,
        "status": "ended",
        "start_time": "2026-12-01T08:00:00Z",
        "end_time": "2026-12-01T08:00:12Z",
    }
    std = normalize_synthflow_call(payload)
    assert std.external_id == "sf_iso_1"
    assert std.platform == "synthflow"
    assert std.agent_id == "agent_fallback_9"
    assert std.transcript == "assistant: How can I help?\nuser: Check my balance."
    assert std.summary == "Balance inquiry."
    assert std.duration_seconds == 12.0
    assert std.duration_ms == 12000
    assert std.status == "ended"
    assert std.started_at == "2026-12-01T08:00:00Z"
    assert std.ended_at == "2026-12-01T08:00:12Z"


@pytest.mark.anyio
async def test_synthflow_rest_sync_calls_mocked(monkeypatch: pytest.MonkeyPatch):
    mock_api_response = {
        "status": "ok",
        "response": {
            "calls": [
                {
                    "call_id": "sf_api_1",
                    "model_id": "model_rest_1",
                    "transcript": "assistant: Hi\nuser: Thanks",
                    "summary": "Quick REST call",
                    "recording_url": "https://recordings.synthflow.ai/sf_api_1.mp3",
                    "duration": 30,
                    "call_status": "completed",
                    "start_time": "2026-12-01T10:00:00Z",
                    "end_time": "2026-12-01T10:00:30Z",
                    "type_of_call": "outbound",
                }
            ],
            "pagination": {"limit": 50, "offset": 0, "has_more": False},
        },
    }

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"
        assert request.url.path == "/v2/calls"
        assert request.headers["Authorization"] == f"Bearer {TEST_SYNTHFLOW_API_KEY}"
        assert request.url.params["model_id"] == "model_rest_1"
        return httpx.Response(200, json=mock_api_response)

    transport = httpx.MockTransport(handler)
    original_async_client = httpx.AsyncClient

    def mocked_client(*args, **kwargs):
        kwargs["transport"] = transport
        return original_async_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", mocked_client)

    synced = await sync_calls(model_id="model_rest_1")
    assert len(synced) == 1
    assert synced[0].external_id == "sf_api_1"
    assert synced[0].platform == "synthflow"
    assert synced[0].duration_seconds == 30.0
    assert synced[0].duration_ms == 30000

    saved = [c for c in get_all_calls() if c["external_id"] == "sf_api_1"]
    assert len(saved) == 1
    assert saved[0]["summary"] == "Quick REST call"
    assert saved[0]["raw_metadata"]["type_of_call"] == "outbound"


# 4. Deduplication & Non-Destructive Merge
def test_synthflow_deduplication_and_non_destructive_merge():
    with TestClient(app) as client:
        # 4a. Duplicate webhook skipped cleanly
        dup_payload = {
            "call_id": "sf_dup_1",
            "call_status": "completed",
            "transcript": "Initial transcript",
        }
        dup_bytes = json.dumps(dup_payload).encode("utf-8")
        dup_sig = sign_synthflow_payload(dup_bytes, TEST_SYNTHFLOW_SECRET)

        r1 = client.post(
            "/webhooks/synthflow",
            content=dup_bytes,
            headers={"X-Synthflow-Signature": dup_sig},
        )
        r2 = client.post(
            "/webhooks/synthflow",
            content=dup_bytes,
            headers={"X-Synthflow-Signature": dup_sig},
        )
        assert r1.status_code == 204
        assert r2.status_code == 204
        dup_rows = [c for c in get_all_calls() if c["external_id"] == "sf_dup_1"]
        assert len(dup_rows) == 1

        # 4b. Partial payload followed by enriched payload -> merges without wiping earlier fields
        call_id = "sf_merge_1"
        partial_payload = {
            "call_id": call_id,
            "model_id": "model_merge",
            "call_status": "in_progress",
            "transcript": "assistant: Hello\nuser: Need support.",
            "start_time": "2026-12-01T15:00:00Z",
            "lead_name": "Alex",
        }
        enriched_payload = {
            "call_id": call_id,
            "call_status": "completed",
            "transcript": None,  # should NOT wipe earlier transcript
            "summary": "Support issue resolved.",
            "recording_url": "https://recordings.synthflow.ai/sf_merge_1.mp3",
            "duration": 95.0,
            "end_time": "2026-12-01T15:01:35Z",
            "collected_variables": {"ticket": "SF-42"},
        }

        for p in (partial_payload, enriched_payload):
            raw = json.dumps(p).encode("utf-8")
            sig = sign_synthflow_payload(raw, TEST_SYNTHFLOW_SECRET)
            resp = client.post(
                "/webhooks/synthflow",
                content=raw,
                headers={"X-Synthflow-Signature": sig},
            )
            assert resp.status_code == 204

        merged_rows = [c for c in get_all_calls() if c["external_id"] == call_id]
        assert len(merged_rows) == 1
        row = merged_rows[0]
        assert row["agent_id"] == "model_merge"
        assert row["status"] == "completed"
        assert row["transcript"] == "assistant: Hello\nuser: Need support."
        assert row["summary"] == "Support issue resolved."
        assert row["recording_url"] == "https://recordings.synthflow.ai/sf_merge_1.mp3"
        assert row["duration_seconds"] == 95.0
        assert row["duration_ms"] == 95000
        assert row["started_at"] == "2026-12-01T15:00:00Z"
        assert row["ended_at"] == "2026-12-01T15:01:35Z"
        assert row["raw_metadata"]["lead_name"] == "Alex"
        assert row["raw_metadata"]["collected_variables"] == {"ticket": "SF-42"}
