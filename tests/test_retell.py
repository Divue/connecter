import hashlib
import hmac
import json
import time
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from connectors.retell import sync_calls
from core.database import get_all_calls
from main import app

TEST_RETELL_API_KEY = "retell_test_key_12345"


def sign_retell_payload(
    raw_body: str,
    api_key: str,
    timestamp_ms: int | None = None,
) -> str:
    ts = str(timestamp_ms if timestamp_ms is not None else int(time.time() * 1000))
    digest = hmac.new(
        api_key.encode("utf-8"),
        (raw_body + ts).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return f"v={ts},d={digest}"


def make_retell_payload(
    event: str,
    call_id: str,
    extra_call_fields: dict[str, Any] | None = None,
) -> str:
    call_obj: dict[str, Any] = {
        "call_id": call_id,
        "call_status": "ended" if event in ("call_ended", "call_analyzed") else "ongoing",
    }
    if extra_call_fields:
        call_obj.update(extra_call_fields)
    return json.dumps({"event": event, "call": call_obj})


@pytest.fixture(autouse=True)
def set_retell_env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("RETELL_API_KEY", TEST_RETELL_API_KEY)


def test_retell_security_rejections():
    with TestClient(app) as client:
        # 1. Unsigned request -> 401
        body_unsigned = make_retell_payload("call_ended", "retell_unsigned")
        resp = client.post("/webhooks/retell", content=body_unsigned)
        assert resp.status_code == 401

        # 2. Wrong API key -> 401
        body_wrong = make_retell_payload("call_ended", "retell_wrong_key")
        sig_wrong = sign_retell_payload(body_wrong, "wrong_retell_api_key_999")
        resp = client.post(
            "/webhooks/retell",
            content=body_wrong,
            headers={"X-Retell-Signature": sig_wrong},
        )
        assert resp.status_code == 401

        # 3. Tampered body -> 401
        body_orig = make_retell_payload("call_ended", "retell_tampered")
        sig_orig = sign_retell_payload(body_orig, TEST_RETELL_API_KEY)
        resp = client.post(
            "/webhooks/retell",
            content=body_orig + " ",
            headers={"X-Retell-Signature": sig_orig},
        )
        assert resp.status_code == 401

        # 4. Replay attack (10 min old) -> 401
        ten_min_ago = int(time.time() * 1000) - (10 * 60 * 1000)
        sig_replay = sign_retell_payload(
            body_orig, TEST_RETELL_API_KEY, timestamp_ms=ten_min_ago
        )
        resp = client.post(
            "/webhooks/retell",
            content=body_orig,
            headers={"X-Retell-Signature": sig_replay},
        )
        assert resp.status_code == 401


def test_retell_lifecycle_events_and_unknown_event():
    with TestClient(app) as client:
        for event, cid in [
            ("call_started", "retell_s_1"),
            ("call_ended", "retell_e_1"),
            ("call_analyzed", "retell_a_1"),
            ("transcript_updated", "retell_u_1"),
        ]:
            body = make_retell_payload(event, cid)
            sig = sign_retell_payload(body, TEST_RETELL_API_KEY)
            resp = client.post(
                "/webhooks/retell",
                content=body,
                headers={"X-Retell-Signature": sig},
            )
            assert resp.status_code == 204


def test_retell_deduplication_and_lifecycle_merge():
    with TestClient(app) as client:
        # Deduplication
        dedup_body = make_retell_payload("call_ended", "retell_dedup_1")
        for _ in range(2):
            sig = sign_retell_payload(dedup_body, TEST_RETELL_API_KEY)
            resp = client.post(
                "/webhooks/retell",
                content=dedup_body,
                headers={"X-Retell-Signature": sig},
            )
            assert resp.status_code == 204

        # Lifecycle merge
        call_id = "retell_lifecycle_1"
        expected_transcript = "Agent: Hello! User: Checking my order."
        expected_summary = "User inquired about order status."

        payloads = [
            make_retell_payload(
                "call_started",
                call_id,
                {"agent_id": "agent_001", "start_timestamp": 1700000000000},
            ),
            make_retell_payload(
                "call_ended",
                call_id,
                {
                    "agent_id": "agent_001",
                    "transcript": expected_transcript,
                    "start_timestamp": 1700000000000,
                    "end_timestamp": 1700000045000,
                },
            ),
            make_retell_payload(
                "call_analyzed",
                call_id,
                {
                    "agent_id": "agent_001",
                    "call_status": "ended",
                    "call_analysis": {"call_summary": expected_summary},
                },
            ),
        ]
        for body in payloads:
            sig = sign_retell_payload(body, TEST_RETELL_API_KEY)
            resp = client.post(
                "/webhooks/retell",
                content=body,
                headers={"X-Retell-Signature": sig},
            )
            assert resp.status_code == 204

        get_resp = client.get("/calls")
        assert get_resp.status_code == 200
        all_calls = get_resp.json()
        matching = [c for c in all_calls if c["external_id"] == call_id]
        assert len(matching) == 1
        row = matching[0]
        assert row["platform"] == "retell"
        assert row["status"] == "ended"
        assert row["transcript"] == expected_transcript
        assert row["summary"] == expected_summary
        assert row["duration_ms"] == 45000
        assert row["duration_seconds"] == 45.0


@pytest.mark.anyio
async def test_retell_sync_calls_mocked(monkeypatch: pytest.MonkeyPatch):
    mock_response_data = [
        {
            "call_id": "retell_sync_1",
            "agent_id": "agent_sync",
            "call_status": "ended",
            "transcript": "Agent: Hi\nUser: Bye",
            "duration_ms": 12000,
            "call_analysis": {"call_summary": "Short call"},
        }
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == f"Bearer {TEST_RETELL_API_KEY}"
        return httpx.Response(200, json=mock_response_data)

    transport = httpx.MockTransport(handler)
    original_async_client = httpx.AsyncClient

    def mocked_client(*args, **kwargs):
        kwargs["transport"] = transport
        return original_async_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", mocked_client)

    calls = await sync_calls(api_key=TEST_RETELL_API_KEY, limit=10)
    assert len(calls) == 1
    assert calls[0].external_id == "retell_sync_1"
    assert calls[0].platform == "retell"
    assert calls[0].summary == "Short call"

    saved = [c for c in get_all_calls() if c["external_id"] == "retell_sync_1"]
    assert len(saved) == 1
