import base64
import hashlib
import hmac
import json
import time

import httpx
import pytest
from fastapi.testclient import TestClient

from connectors.pipecat import sync_calls
from connectors.pipecat.normalizer import normalize_pipecat_call
from core.database import get_all_calls
from main import app

_RAW_SECRET_BYTES = b"pipecat_svix_test_secret_32byte!"
TEST_PIPECAT_SVIX_SECRET = "whsec_" + base64.b64encode(_RAW_SECRET_BYTES).decode("utf-8")
TEST_PIPECAT_API_KEY = "pc_priv_api_key_test_123"
TEST_PIPECAT_AGENT = "pipecat-support-agent"


def sign_pipecat_svix(
    raw_body: bytes,
    msg_id: str = "msg_pc_1",
    timestamp: int | None = None,
    use_webhook_aliases: bool = False,
    extra_rotated: bool = False,
) -> dict[str, str]:
    ts = str(timestamp if timestamp is not None else int(time.time()))
    signed = f"{msg_id}.{ts}.".encode("utf-8") + raw_body
    sig_b64 = base64.b64encode(
        hmac.new(_RAW_SECRET_BYTES, signed, hashlib.sha256).digest()
    ).decode("utf-8")
    sig_header = f"v1,invalid_old_sig v1,{sig_b64}" if extra_rotated else f"v1,{sig_b64}"
    if use_webhook_aliases:
        return {
            "webhook-id": msg_id,
            "webhook-timestamp": ts,
            "webhook-signature": sig_header,
        }
    return {
        "svix-id": msg_id,
        "svix-timestamp": ts,
        "svix-signature": sig_header,
    }


def sign_pipecat_hmac(raw_body: bytes, secret: str, prefix: str = "") -> str:
    return prefix + hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()


@pytest.fixture(autouse=True)
def set_pipecat_env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("PIPECAT_WEBHOOK_SECRET", TEST_PIPECAT_SVIX_SECRET)
    monkeypatch.setenv("PIPECAT_API_KEY", TEST_PIPECAT_API_KEY)
    monkeypatch.setenv("PIPECAT_AGENT_NAME", TEST_PIPECAT_AGENT)
    monkeypatch.setenv("PIPECAT_BASE_URL", "https://api.pipecat.daily.co/v1")


# 1. Security
def test_pipecat_security_and_auth(monkeypatch: pytest.MonkeyPatch):
    payload = {"event_type": "session.started", "data": {"sessionId": "pc_auth_1"}}
    raw_body = json.dumps(payload).encode("utf-8")
    valid_svix = sign_pipecat_svix(raw_body, msg_id="msg_pc_auth_1")

    with TestClient(app) as client:
        # Missing headers -> 401
        assert client.post("/webhooks/pipecat", content=raw_body).status_code == 401

        # Tampered body -> 401
        assert (
            client.post(
                "/webhooks/pipecat",
                content=raw_body + b" ",
                headers=valid_svix,
            ).status_code
            == 401
        )

        # Expired timestamp (>300s past) -> 401
        expired_svix = sign_pipecat_svix(
            raw_body, msg_id="msg_exp", timestamp=int(time.time()) - 600
        )
        assert client.post("/webhooks/pipecat", content=raw_body, headers=expired_svix).status_code == 401

        # Future timestamp (>300s ahead) -> 401
        future_svix = sign_pipecat_svix(
            raw_body, msg_id="msg_fut", timestamp=int(time.time()) + 600
        )
        assert client.post("/webhooks/pipecat", content=raw_body, headers=future_svix).status_code == 401

        # Valid svix-* headers -> 204
        assert client.post("/webhooks/pipecat", content=raw_body, headers=valid_svix).status_code == 204

        # Valid webhook-* aliases -> 204
        alias_hdrs = sign_pipecat_svix(
            raw_body, msg_id="msg_alias_1", use_webhook_aliases=True
        )
        assert client.post("/webhooks/pipecat", content=raw_body, headers=alias_hdrs).status_code == 204

        # Space-separated rotated v1, signatures -> 204
        rotated_hdrs = sign_pipecat_svix(
            raw_body, msg_id="msg_rot_1", extra_rotated=True
        )
        assert client.post("/webhooks/pipecat", content=raw_body, headers=rotated_hdrs).status_code == 204

        # Valid HMAC fallback -> 204
        hmac_sig = sign_pipecat_hmac(raw_body, TEST_PIPECAT_SVIX_SECRET, prefix="sha256=")
        assert (
            client.post(
                "/webhooks/pipecat",
                content=raw_body,
                headers={"X-Pipecat-Signature": hmac_sig},
            ).status_code
            == 204
        )

        # Whitespace secret -> 401 fail-closed
        monkeypatch.setenv("PIPECAT_WEBHOOK_SECRET", "   ")
        assert client.post("/webhooks/pipecat", content=raw_body, headers=valid_svix).status_code == 401


# 2. Real-world payload diversity & non-session org event
def test_pipecat_payload_diversity_and_non_session_event():
    with TestClient(app) as client:
        # 2a. Non-session build.succeeded event -> 204, 0 DB rows!
        build_evt = {
            "event_type": "build.succeeded",
            "org": "acme-org",
            "data": {"buildId": "bld_1", "deploymentId": "dep_1", "organizationId": "org_1"},
        }
        rb_build = json.dumps(build_evt).encode("utf-8")
        assert (
            client.post(
                "/webhooks/pipecat",
                content=rb_build,
                headers=sign_pipecat_svix(rb_build, msg_id="msg_build_1"),
            ).status_code
            == 204
        )
        assert get_all_calls() == []

        # 2b. Pipecat Cloud HTTP_COMPLETED + resourceMetrics + webhook-test header
        cloud_evt = {
            "event_type": "session.ended",
            "org": "acme-org",
            "data": {
                "sessionId": "pc_cloud_1",
                "serviceId": "svc_1",
                "completionStatus": "HTTP_COMPLETED",
                "createdAt": "2026-12-10T10:00:00Z",
                "endedAt": "2026-12-10T10:01:05Z",
                "resourceMetrics": {"cpuMs": 900},
                "summary": "Cloud session done",
                "recordingUrl": "https://cdn.pipecat.daily.co/pc_cloud_1.wav",
            },
        }
        rb_cloud = json.dumps(cloud_evt).encode("utf-8")
        hdrs_cloud = {
            **sign_pipecat_svix(rb_cloud, msg_id="msg_cloud_1"),
            "webhook-test": "true",
        }
        assert client.post("/webhooks/pipecat", content=rb_cloud, headers=hdrs_cloud).status_code == 204

        # 2c. Failed session HTTP_ERROR -> status="failed"
        err_evt = {
            "event_type": "session.ended",
            "data": {"sessionId": "pc_err_1", "completionStatus": "HTTP_ERROR"},
        }
        rb_err = json.dumps(err_evt).encode("utf-8")
        assert (
            client.post(
                "/webhooks/pipecat",
                content=rb_err,
                headers=sign_pipecat_svix(rb_err, msg_id="msg_err_1"),
            ).status_code
            == 204
        )

        # 2d. Self-hosted flat payload with duration_seconds=0 -> stays 0.0, not None
        self_evt = {
            "call_id": "pc_self_0",
            "agent_id": "self_bot_1",
            "status": "completed",
            "duration_seconds": 0,
            "messages": [
                {"role": "assistant", "content": "Hi"},
                {"role": "user", "text": "Bye"},
            ],
        }
        rb_self = json.dumps(self_evt).encode("utf-8")
        assert (
            client.post(
                "/webhooks/pipecat",
                content=rb_self,
                headers=sign_pipecat_svix(rb_self, msg_id="msg_self_0"),
            ).status_code
            == 204
        )

    by_id = {c["external_id"]: c for c in get_all_calls()}
    assert set(by_id.keys()) == {"pc_cloud_1", "pc_err_1", "pc_self_0"}
    assert by_id["pc_cloud_1"]["status"] == "completed"
    assert by_id["pc_cloud_1"]["duration_seconds"] == 65.0
    assert by_id["pc_cloud_1"]["raw_metadata"]["resourceMetrics"] == {"cpuMs": 900}
    assert by_id["pc_cloud_1"]["raw_metadata"]["webhook_test"] is True
    assert by_id["pc_err_1"]["status"] == "failed"
    assert by_id["pc_self_0"]["duration_seconds"] == 0.0
    assert by_id["pc_self_0"]["transcript"] == "assistant: Hi\nuser: Bye"


# 3. Adversarial & corrupt inputs + out-of-order delivery
def test_pipecat_adversarial_and_out_of_order():
    with TestClient(app) as client:
        for bad in (b"[]", b"null", b'"x"', b"{bad-json"):
            assert (
                client.post(
                    "/webhooks/pipecat",
                    content=bad,
                    headers=sign_pipecat_svix(bad, msg_id="msg_bad_1"),
                ).status_code
                == 400
            )

        for corrupt in (
            {"data": None},
            {"call_id": "pc_corrupt_1", "messages": [None, {"role": "user", "content": 123}]},
        ):
            rb = json.dumps(corrupt).encode("utf-8")
            assert (
                client.post(
                    "/webhooks/pipecat",
                    content=rb,
                    headers=sign_pipecat_svix(rb, msg_id=f"msg_c_{time.time_ns()}"),
                ).status_code
                == 204
            )

        # Out-of-order: session.ended first, then late session.started -> stays completed
        ended = {
            "event_type": "session.ended",
            "data": {"sessionId": "pc_ooo_1", "completionStatus": "HTTP_COMPLETED", "summary": "Done"},
        }
        started = {
            "event_type": "session.started",
            "data": {"sessionId": "pc_ooo_1", "status": "started"},
        }
        for mid, p in [("msg_ooo_1", ended), ("msg_ooo_2", started)]:
            rb = json.dumps(p).encode("utf-8")
            assert (
                client.post(
                    "/webhooks/pipecat",
                    content=rb,
                    headers=sign_pipecat_svix(rb, msg_id=mid),
                ).status_code
                == 204
            )

    rows = [c for c in get_all_calls() if c["external_id"] == "pc_ooo_1"]
    assert len(rows) == 1
    assert rows[0]["status"] == "completed"
    assert rows[0]["summary"] == "Done"

    # Mixed naive vs aware timestamps + negative duration clamped to None
    std_mixed = normalize_pipecat_call({
        "sessionId": "pc_tz",
        "createdAt": "2026-12-10T10:00:00",
        "endedAt": "2026-12-10T10:00:25Z",
    })
    assert std_mixed.duration_seconds == 25.0

    std_neg = normalize_pipecat_call({
        "sessionId": "pc_neg",
        "createdAt": "2026-12-10T10:01:00Z",
        "endedAt": "2026-12-10T10:00:00Z",
    })
    assert std_neg.duration_seconds is None


# 4. REST client.py
@pytest.mark.anyio
async def test_pipecat_rest_client_validation_and_sync(
    monkeypatch: pytest.MonkeyPatch,
):
    # Missing API key -> ValueError
    monkeypatch.setenv("PIPECAT_API_KEY", "  ")
    with pytest.raises(ValueError):
        await sync_calls()
    monkeypatch.setenv("PIPECAT_API_KEY", TEST_PIPECAT_API_KEY)

    # Missing agent_name -> ValueError
    monkeypatch.setenv("PIPECAT_AGENT_NAME", "  ")
    with pytest.raises(ValueError):
        await sync_calls()
    monkeypatch.setenv("PIPECAT_AGENT_NAME", TEST_PIPECAT_AGENT)

    # Paginated + include_details=True hydration
    list_page_1 = {
        "sessions": [{"sessionId": "pc_api_1", "completionStatus": "HTTP_COMPLETED"}],
        "next_cursor": "cur_2",
        "has_more": True,
    }
    list_page_2 = {
        "sessions": [{"sessionId": "pc_api_2", "completionStatus": "HTTP_COMPLETED"}],
        "has_more": False,
    }

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == f"Bearer {TEST_PIPECAT_API_KEY}"
        path = request.url.path
        if path == f"/v1/agents/{TEST_PIPECAT_AGENT}/sessions":
            if request.url.params.get("cursor") == "cur_2":
                return httpx.Response(200, json=list_page_2)
            return httpx.Response(200, json=list_page_1)
        if path == f"/v1/agents/{TEST_PIPECAT_AGENT}/sessions/pc_api_1":
            return httpx.Response(200, json={"summary": "Detail 1", "duration_seconds": 12})
        if path == f"/v1/agents/{TEST_PIPECAT_AGENT}/sessions/pc_api_2":
            return httpx.Response(200, json={"summary": "Detail 2", "duration_seconds": 18})
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    orig = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda *a, **kw: orig(*a, transport=transport, **kw))

    synced = await sync_calls(include_details=True)
    assert len(synced) == 2
    by_id = {c.external_id: c for c in synced}
    assert by_id["pc_api_1"].summary == "Detail 1"
    assert by_id["pc_api_2"].duration_seconds == 18.0

    # Stuck cursor cycle guard
    call_count = 0

    def stuck_handler(request: httpx.Request) -> httpx.Response:
        nonlocal call_count
        call_count += 1
        return httpx.Response(
            200,
            json={"sessions": [{"sessionId": "pc_loop"}], "next_cursor": "stuck", "has_more": True},
        )

    stuck_transport = httpx.MockTransport(stuck_handler)
    monkeypatch.setattr(httpx, "AsyncClient", lambda *a, **kw: orig(*a, transport=stuck_transport, **kw))
    loop_res = await sync_calls(max_pages=10)
    assert len(loop_res) == 2
    assert call_count == 2
