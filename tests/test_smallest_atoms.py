import hashlib
import hmac
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from connectors.smallest_atoms import sync_calls
from connectors.smallest_atoms.normalizer import normalize_smallest_atoms_call
from core.database import get_all_calls
from main import app

TEST_ATOMS_SECRET = "atoms_webhook_secret_123"
TEST_ATOMS_API_KEY = "atoms_api_key_456"


def sign_atoms(raw_body: bytes, secret: str, prefix: str = "") -> str:
    return prefix + hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()


@pytest.fixture(autouse=True)
def set_atoms_env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("SMALLEST_ATOMS_WEBHOOK_SECRET", TEST_ATOMS_SECRET)
    monkeypatch.setenv("SMALLEST_ATOMS_API_KEY", TEST_ATOMS_API_KEY)
    monkeypatch.setenv("SMALLEST_ATOMS_BASE_URL", "https://atoms-api.smallest.ai/api/v1")


def test_smallest_atoms_security_and_auth():
    payload = {"callId": "atoms_auth_1", "status": "completed"}
    raw_body = json.dumps(payload).encode("utf-8")
    valid_sig = sign_atoms(raw_body, TEST_ATOMS_SECRET, prefix="sha256=")

    with TestClient(app) as client:
        assert client.post("/webhooks/smallest-atoms", content=raw_body).status_code == 401
        assert (
            client.post(
                "/webhooks/smallest-atoms",
                content=raw_body + b" ",
                headers={"X-Atoms-Signature": valid_sig},
            ).status_code
            == 401
        )
        assert (
            client.post(
                "/webhooks/smallest-atoms",
                content=raw_body,
                headers={"X-Atoms-Signature": sign_atoms(raw_body, "wrong")},
            ).status_code
            == 401
        )
        assert (
            client.post(
                "/webhooks/smallest-atoms",
                content=raw_body,
                headers={"X-Atoms-Signature": valid_sig},
            ).status_code
            == 204
        )
        assert (
            client.post(
                "/webhooks/smallest-atoms",
                content=raw_body,
                headers={"Authorization": f"Bearer {TEST_ATOMS_SECRET}"},
            ).status_code
            == 204
        )


def test_smallest_atoms_invalid_json_and_sparse_payload():
    bad_body = b"{bad-json"
    with TestClient(app) as client:
        assert (
            client.post(
                "/webhooks/smallest-atoms",
                content=bad_body,
                headers={"X-Smallest-Signature": sign_atoms(bad_body, TEST_ATOMS_SECRET)},
            ).status_code
            == 400
        )

        sparse = {
            "callId": "atoms_sparse_1",
            "summary": None,
            "recordingUrl": None,
            "duration": None,
        }
        raw = json.dumps(sparse).encode("utf-8")
        assert (
            client.post(
                "/webhooks/smallest-atoms",
                content=raw,
                headers={"X-Atoms-Signature": sign_atoms(raw, TEST_ATOMS_SECRET)},
            ).status_code
            == 204
        )

    rows = [c for c in get_all_calls() if c["external_id"] == "atoms_sparse_1"]
    assert len(rows) == 1
    assert rows[0]["platform"] == "smallest_atoms"
    assert rows[0]["summary"] is None


def test_smallest_atoms_post_call_turns_and_rest_sync(monkeypatch: pytest.MonkeyPatch):
    payload = {
        "event": "call.ended",
        "data": {
            "callId": "atoms_full_1",
            "agentId": "atoms_agent_1",
            "messages": [
                {"role": "assistant", "content": "Hello!"},
                {"role": "user", "text": "Need support."},
            ],
            "post_call_analysis": {"summary": "Support inquiry."},
            "recordingUrl": "https://cdn.smallest.ai/atoms_full_1.wav",
            "duration": 55.5,
            "startTime": "2026-12-10T10:00:00Z",
            "endTime": "2026-12-10T10:00:55Z",
            "language": "en-IN",
            "cost": 0.04,
        },
    }
    raw = json.dumps(payload).encode("utf-8")
    with TestClient(app) as client:
        assert (
            client.post(
                "/webhooks/smallest-atoms",
                content=raw,
                headers={"X-Atoms-Signature": sign_atoms(raw, TEST_ATOMS_SECRET)},
            ).status_code
            == 204
        )

    rows = [c for c in get_all_calls() if c["external_id"] == "atoms_full_1"]
    assert len(rows) == 1
    row = rows[0]
    assert row["status"] == "completed"
    assert row["transcript"] == "assistant: Hello!\nuser: Need support."
    assert row["summary"] == "Support inquiry."
    assert row["duration_seconds"] == 55.5
    assert row["raw_metadata"]["language"] == "en-IN"

    std = normalize_smallest_atoms_call({"conversation_id": "conv_2", "workflow_id": "wf_2", "duration_ms": 5000})
    assert std.external_id == "conv_2"
    assert std.agent_id == "wf_2"
    assert std.duration_seconds == 5.0


@pytest.mark.anyio
async def test_smallest_atoms_rest_sync_mocked(monkeypatch: pytest.MonkeyPatch):
    mock_resp = {
        "data": {
            "conversations": [
                {
                    "callId": "atoms_api_1",
                    "agentId": "ag_1",
                    "transcript": "assistant: Hi",
                    "duration": 15,
                    "status": "completed",
                }
            ]
        },
        "has_more": False,
    }

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/v1/conversation"
        assert request.headers["Authorization"] == f"Bearer {TEST_ATOMS_API_KEY}"
        return httpx.Response(200, json=mock_resp)

    transport = httpx.MockTransport(handler)
    orig = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda *a, **kw: orig(*a, transport=transport, **kw))

    synced = await sync_calls()
    assert len(synced) == 1
    assert synced[0].external_id == "atoms_api_1"


def test_smallest_atoms_dedup_and_merge():
    with TestClient(app) as client:
        dup = {"event": "call.ended", "data": {"callId": "atoms_dup_1", "transcript": "Hi"}}
        dup_b = json.dumps(dup).encode("utf-8")
        hdr = {"X-Atoms-Signature": sign_atoms(dup_b, TEST_ATOMS_SECRET)}
        assert client.post("/webhooks/smallest-atoms", content=dup_b, headers=hdr).status_code == 204
        assert client.post("/webhooks/smallest-atoms", content=dup_b, headers=hdr).status_code == 204
        assert len([c for c in get_all_calls() if c["external_id"] == "atoms_dup_1"]) == 1

        p1 = {"event": "call.started", "data": {"callId": "atoms_m_1", "transcript": "Hello!", "language": "en"}}
        p2 = {"event": "call.ended", "data": {"callId": "atoms_m_1", "transcript": None, "summary": "Done"}}
        for p in (p1, p2):
            rb = json.dumps(p).encode("utf-8")
            assert (
                client.post(
                    "/webhooks/smallest-atoms",
                    content=rb,
                    headers={"X-Atoms-Signature": sign_atoms(rb, TEST_ATOMS_SECRET)},
                ).status_code
                == 204
            )
        rows = [c for c in get_all_calls() if c["external_id"] == "atoms_m_1"]
        assert len(rows) == 1
        assert rows[0]["transcript"] == "Hello!"
        assert rows[0]["summary"] == "Done"
        assert rows[0]["status"] == "completed"
