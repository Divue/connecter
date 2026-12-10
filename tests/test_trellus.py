import hashlib
import hmac
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from connectors.trellus import sync_calls
from connectors.trellus.normalizer import normalize_trellus_call
from core.database import get_all_calls
from main import app

TEST_TRELLUS_SECRET = "trellus_webhook_secret_test_123"
TEST_TRELLUS_API_KEY = "trellus_api_key_test_456"


def sign_trellus_payload(raw_body: bytes, secret: str, prefix: str = "") -> str:
    digest = hmac.new(
        secret.encode("utf-8"),
        raw_body,
        hashlib.sha256,
    ).hexdigest()
    return f"{prefix}{digest}"


@pytest.fixture(autouse=True)
def set_trellus_env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("TRELLUS_WEBHOOK_SECRET", TEST_TRELLUS_SECRET)
    monkeypatch.setenv("TRELLUS_API_KEY", TEST_TRELLUS_API_KEY)
    monkeypatch.setenv("TRELLUS_BASE_URL", "https://api.trellus.ai/v1")


# 1. Security & Auth
def test_trellus_security_and_auth():
    payload = {"call_id": "tr_auth_1", "status": "completed"}
    raw_body = json.dumps(payload).encode("utf-8")
    valid_sig = sign_trellus_payload(raw_body, TEST_TRELLUS_SECRET)
    prefixed_sig = sign_trellus_payload(
        raw_body, TEST_TRELLUS_SECRET, prefix="sha256="
    )

    with TestClient(app) as client:
        # Missing signature -> 401
        resp_missing = client.post("/webhooks/trellus", content=raw_body)
        assert resp_missing.status_code == 401

        # Tampered body -> 401
        resp_tampered = client.post(
            "/webhooks/trellus",
            content=raw_body + b" ",
            headers={"X-Trellus-Signature": valid_sig},
        )
        assert resp_tampered.status_code == 401

        # Wrong secret -> 401
        wrong_sig = sign_trellus_payload(raw_body, "wrong_trellus_secret")
        resp_wrong = client.post(
            "/webhooks/trellus",
            content=raw_body,
            headers={"X-Trellus-Signature": wrong_sig},
        )
        assert resp_wrong.status_code == 401

        # Valid X-Trellus-Signature (with sha256= prefix) -> 204
        resp_sig = client.post(
            "/webhooks/trellus",
            content=raw_body,
            headers={"X-Trellus-Signature": prefixed_sig},
        )
        assert resp_sig.status_code == 204

        # Valid X-Webhook-Secret fallback -> 204
        resp_secret_hdr = client.post(
            "/webhooks/trellus",
            content=raw_body,
            headers={"X-Webhook-Secret": TEST_TRELLUS_SECRET},
        )
        assert resp_secret_hdr.status_code == 204

        # Valid Authorization Bearer fallback -> 204
        resp_bearer = client.post(
            "/webhooks/trellus",
            content=raw_body,
            headers={"Authorization": f"Bearer {TEST_TRELLUS_SECRET}"},
        )
        assert resp_bearer.status_code == 204


# 2. Malformed & Sparse Payloads
def test_trellus_invalid_json_returns_400():
    bad_body = b"{invalid-json"
    sig = sign_trellus_payload(bad_body, TEST_TRELLUS_SECRET)

    with TestClient(app) as client:
        resp = client.post(
            "/webhooks/trellus",
            content=bad_body,
            headers={"X-Trellus-Signature": sig},
        )
        assert resp.status_code == 400


def test_trellus_sparse_payload_no_crash():
    sparse_payload = {
        "call_id": "tr_sparse_1",
        "summary": None,
        "recording_url": None,
        "duration": None,
    }
    raw_body = json.dumps(sparse_payload).encode("utf-8")
    sig = sign_trellus_payload(raw_body, TEST_TRELLUS_SECRET)

    with TestClient(app) as client:
        resp = client.post(
            "/webhooks/trellus",
            content=raw_body,
            headers={"X-Trellus-Signature": sig},
        )
        assert resp.status_code == 204

    rows = [c for c in get_all_calls() if c["external_id"] == "tr_sparse_1"]
    assert len(rows) == 1
    row = rows[0]
    assert row["platform"] == "trellus"
    assert row["summary"] is None
    assert row["recording_url"] is None
    assert row["duration_seconds"] is None
    assert row["duration_ms"] is None
    assert row["status"] == "unknown"


# 3. Multiple Entry Shapes
def test_trellus_full_coaching_payload():
    full_payload = {
        "event": "call.completed",
        "data": {
            "call_id": "tr_full_1",
            "user_id": "rep_42",
            "transcript": "Rep: Hi, calling from Acme.\nProspect: Tell me about pricing.",
            "summary": "Discussed enterprise pricing tiers.",
            "recording_url": "https://cdn.trellus.ai/rec/tr_full_1.mp3",
            "duration_seconds": 185.5,
            "started_at": "2026-12-10T14:00:00Z",
            "ended_at": "2026-12-10T14:03:05Z",
            "disposition": "interested",
            "outcome": "demo_booked",
            "prospect_phone": "+15554443333",
            "prospect_name": "Sam Buyer",
            "rep_email": "rep@acme.com",
            "coaching_insights": ["Great discovery questions"],
            "objections_detected": ["budget_timing"],
            "talk_ratio": 0.42,
            "sentiment": "positive",
            "scorecard": {"overall": 88},
            "crm_sync_status": "synced",
            "metadata": {"campaign": "Q4-Outbound"},
        },
    }
    raw_body = json.dumps(full_payload).encode("utf-8")
    sig = sign_trellus_payload(raw_body, TEST_TRELLUS_SECRET)

    with TestClient(app) as client:
        resp = client.post(
            "/webhooks/trellus",
            content=raw_body,
            headers={"X-Trellus-Signature": sig},
        )
        assert resp.status_code == 204

    rows = [c for c in get_all_calls() if c["external_id"] == "tr_full_1"]
    assert len(rows) == 1
    row = rows[0]
    assert row["platform"] == "trellus"
    assert row["agent_id"] == "rep_42"
    assert row["status"] == "completed"
    assert row["duration_seconds"] == 185.5
    assert row["duration_ms"] == 185500
    assert row["recording_url"] == "https://cdn.trellus.ai/rec/tr_full_1.mp3"
    assert row["summary"] == "Discussed enterprise pricing tiers."
    assert row["raw_metadata"]["disposition"] == "interested"
    assert row["raw_metadata"]["coaching_insights"] == ["Great discovery questions"]
    assert row["raw_metadata"]["objections_detected"] == ["budget_timing"]
    assert row["raw_metadata"]["scorecard"] == {"overall": 88}


def test_trellus_utterances_fallback():
    payload = {
        "session_id": "tr_utt_1",
        "rep_id": "rep_99",
        "utterances": [
            {"speaker": "rep", "text": "Hello, is this a good time?"},
            {"speaker": "prospect", "text": "Yes, go ahead."},
        ],
        "notes": "Quick intro call.",
        "audio_url": "https://cdn.trellus.ai/rec/tr_utt_1.wav",
        "duration_ms": 21500,
        "call_status": "completed",
    }
    std = normalize_trellus_call(payload)
    assert std.external_id == "tr_utt_1"
    assert std.platform == "trellus"
    assert std.agent_id == "rep_99"
    assert std.transcript == "rep: Hello, is this a good time?\nprospect: Yes, go ahead."
    assert std.summary == "Quick intro call."
    assert std.recording_url == "https://cdn.trellus.ai/rec/tr_utt_1.wav"
    assert std.duration_ms == 21500
    assert std.duration_seconds == 21.5
    assert std.status == "completed"


@pytest.mark.anyio
async def test_trellus_rest_sync_calls_paginated_mocked(monkeypatch: pytest.MonkeyPatch):
    page_1 = {
        "calls": [
            {
                "call_id": "tr_api_1",
                "user_id": "rep_1",
                "transcript": "rep: Hi\nprospect: Hey",
                "duration": 30,
                "status": "completed",
                "disposition": "connected",
            }
        ],
        "next_cursor": "cur_2",
        "has_more": True,
    }
    page_2 = {
        "calls": [
            {
                "call_id": "tr_api_2",
                "user_id": "rep_2",
                "transcript": "rep: Follow up\nprospect: Sure",
                "duration": 45,
                "status": "completed",
                "disposition": "demo_booked",
            }
        ],
        "has_more": False,
    }

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"
        assert request.url.path == "/v1/calls"
        assert request.headers["Authorization"] == f"Bearer {TEST_TRELLUS_API_KEY}"
        if request.url.params.get("cursor") == "cur_2":
            return httpx.Response(200, json=page_2)
        return httpx.Response(200, json=page_1)

    transport = httpx.MockTransport(handler)
    original_async_client = httpx.AsyncClient

    def mocked_client(*args, **kwargs):
        kwargs["transport"] = transport
        return original_async_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", mocked_client)

    synced = await sync_calls(limit=1)
    assert len(synced) == 2
    assert {c.external_id for c in synced} == {"tr_api_1", "tr_api_2"}

    saved = [
        c for c in get_all_calls() if c["external_id"] in ("tr_api_1", "tr_api_2")
    ]
    assert len(saved) == 2


# 4. Deduplication & Non-Destructive Merge
def test_trellus_deduplication_and_non_destructive_merge():
    with TestClient(app) as client:
        # 4a. Duplicate webhook skipped cleanly
        dup_payload = {
            "event": "call.ended",
            "data": {
                "call_id": "tr_dup_1",
                "transcript": "Initial Trellus transcript",
            },
        }
        dup_bytes = json.dumps(dup_payload).encode("utf-8")
        dup_sig = sign_trellus_payload(dup_bytes, TEST_TRELLUS_SECRET)

        r1 = client.post(
            "/webhooks/trellus",
            content=dup_bytes,
            headers={"X-Trellus-Signature": dup_sig},
        )
        r2 = client.post(
            "/webhooks/trellus",
            content=dup_bytes,
            headers={"X-Trellus-Signature": dup_sig},
        )
        assert r1.status_code == 204
        assert r2.status_code == 204
        dup_rows = [c for c in get_all_calls() if c["external_id"] == "tr_dup_1"]
        assert len(dup_rows) == 1

        # 4b. call.ended followed by call.analyzed -> merges without wiping earlier fields
        call_id = "tr_merge_1"
        ended_payload = {
            "event": "call.ended",
            "data": {
                "call_id": call_id,
                "user_id": "rep_merge",
                "transcript": "rep: Let's schedule.\nprospect: Tuesday works.",
                "recording_url": "https://cdn.trellus.ai/rec/tr_merge_1.mp3",
                "duration_seconds": 120.0,
                "started_at": "2026-12-10T15:00:00Z",
                "ended_at": "2026-12-10T15:02:00Z",
                "disposition": "meeting_booked",
            },
        }
        analyzed_payload = {
            "event": "call.analyzed",
            "data": {
                "call_id": call_id,
                "transcript": None,  # must NOT wipe earlier transcript
                "summary": "Booked Tuesday demo.",
                "scorecard": {"overall": 94},
                "coaching_insights": ["Strong close"],
            },
        }

        for p in (ended_payload, analyzed_payload):
            raw = json.dumps(p).encode("utf-8")
            sig = sign_trellus_payload(raw, TEST_TRELLUS_SECRET)
            resp = client.post(
                "/webhooks/trellus",
                content=raw,
                headers={"X-Trellus-Signature": sig},
            )
            assert resp.status_code == 204

        merged_rows = [c for c in get_all_calls() if c["external_id"] == call_id]
        assert len(merged_rows) == 1
        row = merged_rows[0]
        assert row["agent_id"] == "rep_merge"
        assert row["status"] == "completed"
        assert row["transcript"] == "rep: Let's schedule.\nprospect: Tuesday works."
        assert row["summary"] == "Booked Tuesday demo."
        assert row["recording_url"] == "https://cdn.trellus.ai/rec/tr_merge_1.mp3"
        assert row["duration_seconds"] == 120.0
        assert row["raw_metadata"]["disposition"] == "meeting_booked"
        assert row["raw_metadata"]["scorecard"] == {"overall": 94}
        assert row["raw_metadata"]["coaching_insights"] == ["Strong close"]
