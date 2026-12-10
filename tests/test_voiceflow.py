import base64
import hashlib
import hmac
import json
import time

import httpx
import pytest
from fastapi.testclient import TestClient

from connectors.voiceflow import sync_calls
from core.database import get_all_calls
from main import app

_RAW_SECRET_BYTES = b"voiceflow_svix_test_key_32bytes!"
TEST_VOICEFLOW_SVIX_SECRET = "whsec_" + base64.b64encode(_RAW_SECRET_BYTES).decode("utf-8")
TEST_VOICEFLOW_API_KEY = "VF.DM.test_api_key"
TEST_VOICEFLOW_PROJECT_ID = "proj_vf_123"


def sign_svix(
    raw_body: bytes,
    svix_id: str = "msg_vf_1",
    timestamp: int | None = None,
    secret_bytes: bytes = _RAW_SECRET_BYTES,
) -> dict[str, str]:
    ts = str(timestamp if timestamp is not None else int(time.time()))
    signed = f"{svix_id}.{ts}.".encode("utf-8") + raw_body
    sig_b64 = base64.b64encode(
        hmac.new(secret_bytes, signed, hashlib.sha256).digest()
    ).decode("utf-8")
    return {
        "svix-id": svix_id,
        "svix-timestamp": ts,
        "svix-signature": f"v1,{sig_b64}",
    }


def sign_hmac_hex(raw_body: bytes, secret: str) -> str:
    return hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()


@pytest.fixture(autouse=True)
def set_voiceflow_env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("VOICEFLOW_WEBHOOK_SECRET", TEST_VOICEFLOW_SVIX_SECRET)
    monkeypatch.setenv("VOICEFLOW_API_KEY", TEST_VOICEFLOW_API_KEY)
    monkeypatch.setenv("VOICEFLOW_PROJECT_ID", TEST_VOICEFLOW_PROJECT_ID)
    monkeypatch.setenv("VOICEFLOW_BASE_URL", "https://api.voiceflow.com")


# 1. Security & Auth
def test_voiceflow_security_and_auth():
    payload = {
        "type": "runtime.call.start",
        "data": {"sessionID": "vf_auth_1", "projectID": TEST_VOICEFLOW_PROJECT_ID},
    }
    raw_body = json.dumps(payload).encode("utf-8")
    valid_svix = sign_svix(raw_body, svix_id="msg_auth_1")

    with TestClient(app) as client:
        # Missing Svix headers -> 401
        assert client.post("/webhooks/voiceflow", content=raw_body).status_code == 401

        # Tampered body -> 401
        assert (
            client.post(
                "/webhooks/voiceflow",
                content=raw_body + b" ",
                headers=valid_svix,
            ).status_code
            == 401
        )

        # Expired svix-timestamp (10 min old) -> 401
        expired_svix = sign_svix(
            raw_body, svix_id="msg_exp_1", timestamp=int(time.time()) - 600
        )
        assert (
            client.post(
                "/webhooks/voiceflow",
                content=raw_body,
                headers=expired_svix,
            ).status_code
            == 401
        )

        # Valid Svix whsec_... signature -> 204
        assert (
            client.post(
                "/webhooks/voiceflow",
                content=raw_body,
                headers=valid_svix,
            ).status_code
            == 204
        )

        # Valid HMAC fallback -> 204
        hmac_sig = sign_hmac_hex(raw_body, TEST_VOICEFLOW_SVIX_SECRET)
        assert (
            client.post(
                "/webhooks/voiceflow",
                content=raw_body,
                headers={"X-Voiceflow-Signature": hmac_sig},
            ).status_code
            == 204
        )


# 2. Malformed & Sparse Payloads
def test_voiceflow_invalid_json_returns_400():
    bad_body = b"{invalid-json"
    headers = sign_svix(bad_body, svix_id="msg_bad_json")
    with TestClient(app) as client:
        resp = client.post("/webhooks/voiceflow", content=bad_body, headers=headers)
        assert resp.status_code == 400


def test_voiceflow_sparse_call_start_no_crash():
    sparse = {
        "type": "runtime.call.start",
        "data": {
            "transcriptID": "vf_sparse_1",
            "sessionID": None,
            "versionID": None,
            "endTime": None,
        },
    }
    raw_body = json.dumps(sparse).encode("utf-8")
    headers = sign_svix(raw_body, svix_id="msg_sparse_1")

    with TestClient(app) as client:
        resp = client.post("/webhooks/voiceflow", content=raw_body, headers=headers)
        assert resp.status_code == 204

    rows = [c for c in get_all_calls() if c["external_id"] == "vf_sparse_1"]
    assert len(rows) == 1
    row = rows[0]
    assert row["platform"] == "voiceflow"
    assert row["status"] == "in_progress"
    assert row["ended_at"] is None


# 3. Lifecycle & Evaluation Shapes
def test_voiceflow_lifecycle_and_rest_sync(monkeypatch: pytest.MonkeyPatch):
    session_id = "vf_sess_life_1"
    events = [
        (
            "msg_vf_l1",
            {
                "type": "runtime.call.start",
                "data": {
                    "sessionID": session_id,
                    "projectID": TEST_VOICEFLOW_PROJECT_ID,
                    "versionID": "ver_1",
                    "startTime": 1765350000000,
                    "metadata": {"callSid": "CA_vf_999"},
                },
            },
        ),
        (
            "msg_vf_l2",
            {
                "type": "runtime.call.end",
                "data": {
                    "sessionID": session_id,
                    "projectID": TEST_VOICEFLOW_PROJECT_ID,
                    "startTime": 1765350000000,
                    "endTime": 1765350045000,
                    "endReason": "user_hangup",
                    "turns": [
                        {"role": "assistant", "text": "Hi!"},
                        {"role": "user", "text": "Book a table."},
                    ],
                    "metadata": {
                        "callSid": "CA_vf_999",
                        "recordingUrl": "https://cdn.voiceflow.com/rec/CA_vf_999.mp3",
                    },
                },
            },
        ),
        (
            "msg_vf_l3",
            {
                "type": "transcript.evaluated",
                "data": {
                    "sessionID": session_id,
                    "projectID": TEST_VOICEFLOW_PROJECT_ID,
                    "metadata": {"callSid": "CA_vf_999"},
                    "evaluation": {"summary": "User booked a table.", "score": 5},
                },
            },
        ),
    ]

    with TestClient(app) as client:
        for msg_id, payload in events:
            raw = json.dumps(payload).encode("utf-8")
            resp = client.post(
                "/webhooks/voiceflow",
                content=raw,
                headers=sign_svix(raw, svix_id=msg_id),
            )
            assert resp.status_code == 204

    rows = [c for c in get_all_calls() if c["external_id"] == "CA_vf_999"]
    assert len(rows) == 1
    row = rows[0]
    assert row["platform"] == "voiceflow"
    assert row["agent_id"] == TEST_VOICEFLOW_PROJECT_ID
    assert row["status"] == "completed"
    assert row["duration_seconds"] == 45.0
    assert row["duration_ms"] == 45000
    assert row["transcript"] == "assistant: Hi!\nuser: Book a table."
    assert row["summary"] == "User booked a table."
    assert row["recording_url"] == "https://cdn.voiceflow.com/rec/CA_vf_999.mp3"
    assert row["raw_metadata"]["endReason"] == "user_hangup"


@pytest.mark.anyio
async def test_voiceflow_rest_sync_mocked(monkeypatch: pytest.MonkeyPatch):
    mock_transcripts = [
        {
            "_id": "vf_tr_api_1",
            "sessionID": "vf_sess_api_1",
            "projectID": TEST_VOICEFLOW_PROJECT_ID,
            "summary": "REST synced transcript",
            "turns": [{"role": "user", "text": "Hello"}],
            "startTime": 1765350000000,
            "endTime": 1765350020000,
        }
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == f"/v2/transcripts/{TEST_VOICEFLOW_PROJECT_ID}"
        assert request.headers["Authorization"] == TEST_VOICEFLOW_API_KEY
        return httpx.Response(200, json=mock_transcripts)

    transport = httpx.MockTransport(handler)
    original_async_client = httpx.AsyncClient

    def mocked_client(*args, **kwargs):
        kwargs["transport"] = transport
        return original_async_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", mocked_client)

    synced = await sync_calls()
    assert len(synced) == 1
    assert synced[0].external_id == "vf_sess_api_1"
    assert synced[0].duration_seconds == 20.0


# 4. Deduplication & Non-Destructive Merge
def test_voiceflow_deduplication_and_non_destructive_merge():
    with TestClient(app) as client:
        dup_payload = {
            "type": "runtime.call.end",
            "data": {"sessionID": "vf_dup_1", "transcript": "Original"},
        }
        dup_bytes = json.dumps(dup_payload).encode("utf-8")
        dup_headers = sign_svix(dup_bytes, svix_id="msg_vf_dup_1")

        assert client.post("/webhooks/voiceflow", content=dup_bytes, headers=dup_headers).status_code == 204
        assert client.post("/webhooks/voiceflow", content=dup_bytes, headers=dup_headers).status_code == 204
        assert len([c for c in get_all_calls() if c["external_id"] == "vf_dup_1"]) == 1

        end_payload = {
            "type": "runtime.call.end",
            "data": {
                "sessionID": "vf_merge_1",
                "projectID": TEST_VOICEFLOW_PROJECT_ID,
                "startTime": 1765350000000,
                "endTime": 1765350030000,
                "transcript": "assistant: Done!",
                "endReason": "completed",
            },
        }
        eval_payload = {
            "type": "transcript.evaluated",
            "data": {
                "sessionID": "vf_merge_1",
                "evaluation": {"summary": "Evaluated OK"},
            },
        }

        for mid, p in [("msg_m1", end_payload), ("msg_m2", eval_payload)]:
            raw = json.dumps(p).encode("utf-8")
            assert (
                client.post(
                    "/webhooks/voiceflow",
                    content=raw,
                    headers=sign_svix(raw, svix_id=mid),
                ).status_code
                == 204
            )

        rows = [c for c in get_all_calls() if c["external_id"] == "vf_merge_1"]
        assert len(rows) == 1
        row = rows[0]
        assert row["transcript"] == "assistant: Done!"
        assert row["summary"] == "Evaluated OK"
        assert row["duration_seconds"] == 30.0
        assert row["raw_metadata"]["endReason"] == "completed"
