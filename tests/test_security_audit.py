import base64
import hashlib
import hmac
import json
import time
from unittest.mock import patch

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient

from connectors.dograh.router import _hydrate_transcript_from_url, _is_safe_public_url
from connectors.dograh.client import sync_calls as dograh_sync
from connectors.pipecat.client import sync_calls as pipecat_sync
from connectors.rasa.client import sync_calls as rasa_sync
from connectors.ultravox.client import sync_calls as ultravox_sync
from connectors.ultravox.router import process_ultravox_webhook_event
from core.database import get_all_calls, upsert_call
from core.models import StandardCall
from main import app

_SECRET = "audit_test_secret_123"


def _hmac_hex(raw_body: bytes, secret: str = _SECRET) -> str:
    return hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()


# 1. SSRF guard in Dograh transcript_url hydration
@pytest.mark.anyio
@pytest.mark.parametrize(
    "ssrf_url",
    [
        "http://127.0.0.1/secret",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/admin",
        "http://10.0.0.1/internal",
        "http://192.168.1.10/router",
        "http://localhost:8000/calls",
    ],
)
async def test_dograh_ssrf_blocks_private_and_metadata_urls(ssrf_url: str):
    assert _is_safe_public_url(ssrf_url) is False
    with patch("connectors.dograh.router.httpx.AsyncClient") as mock_client:
        res = await _hydrate_transcript_from_url(ssrf_url)
    assert res is None
    mock_client.assert_not_called()


# 2. Path-traversal IDs blocked before outbound requests
@pytest.mark.anyio
async def test_path_traversal_blocked_before_outbound_requests(monkeypatch: pytest.MonkeyPatch):
    # Ultravox router hydration: ../../admin must NOT trigger outbound GET
    monkeypatch.setenv("ULTRAVOX_API_KEY", "uv_key")
    with patch("connectors.ultravox.router.httpx.AsyncClient") as mock_uv_router:
        await process_ultravox_webhook_event(
            "call.ended",
            StandardCall(external_id="../../admin", platform="ultravox", status="completed"),
        )
    mock_uv_router.assert_not_called()

    # Ultravox client: ../../admin callId must NOT trigger /calls/../../admin/messages
    requested_urls: list[str] = []
    real_async = httpx.AsyncClient

    def _uv_handler(req: httpx.Request) -> httpx.Response:
        requested_urls.append(str(req.url))
        return httpx.Response(200, json={"results": [{"callId": "../../admin"}]})

    with patch(
        "connectors.ultravox.client.httpx.AsyncClient",
        return_value=real_async(transport=httpx.MockTransport(_uv_handler)),
    ):
        await ultravox_sync(api_key="uv_key", include_messages=True, max_pages=1)
    assert all("/messages" not in u for u in requested_urls)

    # Pipecat, Dograh, Rasa user_id path-traversal raises ValueError before HTTP
    with pytest.raises(ValueError):
        await pipecat_sync(api_key="pc_key", agent_name="../../admin")
    with pytest.raises(ValueError):
        await dograh_sync(api_key="dg_key", workflow_id="../../admin")
    with pytest.raises(ValueError):
        await rasa_sync(api_token="rs_key", user_id="../../admin")


# 3. Auth non-fallthrough across multi-scheme connectors
def test_auth_non_fallthrough_rejects_bad_primary_even_with_valid_secondary(
    monkeypatch: pytest.MonkeyPatch,
):
    svix_secret = "whsec_" + base64.b64encode(b"audit_svix_32_byte_key_material!").decode()
    priv = Ed25519PrivateKey.generate()
    pub_b64 = base64.b64encode(
        priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ).decode()

    monkeypatch.setenv("CARTESIA_WEBHOOK_SECRET", _SECRET)
    monkeypatch.setenv("PIPECAT_WEBHOOK_SECRET", svix_secret)
    monkeypatch.setenv("VOICEFLOW_WEBHOOK_SECRET", svix_secret)
    monkeypatch.setenv("TELNYX_PUBLIC_KEY", pub_b64)
    monkeypatch.setenv("TELNYX_WEBHOOK_SECRET", _SECRET)
    monkeypatch.setenv("RASA_WEBHOOK_SECRET", _SECRET)
    monkeypatch.setenv("BOLNA_WEBHOOK_SECRET", _SECRET)
    monkeypatch.setenv("DEEPGRAM_WEBHOOK_SECRET", _SECRET)
    monkeypatch.setenv("DOGRAH_WEBHOOK_SECRET", _SECRET)

    body = json.dumps({"call_id": "non_fallthrough_1", "id": "non_fallthrough_1"}).encode()
    valid_hmac = _hmac_hex(body)
    ts = str(int(time.time()))

    cases = [
        # Cartesia: bad Standard Webhooks signature + valid x-webhook-secret -> 401
        (
            "/webhooks/cartesia",
            {
                "webhook-id": "msg_1",
                "webhook-timestamp": ts,
                "webhook-signature": "v1,bad_sig",
                "x-webhook-secret": _SECRET,
            },
        ),
        # Pipecat: bad Svix signature + valid Authorization: Bearer -> 401
        (
            "/webhooks/pipecat",
            {
                "svix-id": "msg_1",
                "svix-timestamp": ts,
                "svix-signature": "v1,bad_sig",
                "Authorization": f"Bearer {svix_secret}",
            },
        ),
        # Voiceflow: bad Svix signature + valid X-Voiceflow-Signature -> 401
        (
            "/webhooks/voiceflow",
            {
                "svix-id": "msg_1",
                "svix-timestamp": ts,
                "svix-signature": "v1,bad_sig",
                "X-Voiceflow-Signature": _hmac_hex(body, svix_secret),
            },
        ),
        # Telnyx: bad Ed25519 signature + valid X-Telnyx-Signature -> 401
        (
            "/webhooks/telnyx",
            {
                "telnyx-signature-ed25519": base64.b64encode(b"x" * 64).decode(),
                "telnyx-timestamp": ts,
                "X-Telnyx-Signature": valid_hmac,
            },
        ),
        # Rasa: bad HMAC + valid ?token= -> 401
        (
            f"/webhooks/rasa?token={_SECRET}",
            {
                "X-Rasa-Signature": "0" * 64,
                "X-Webhook-Secret": _SECRET,
            },
        ),
        # Bolna: bad HMAC + valid Bearer -> 401
        (
            "/webhooks/bolna",
            {
                "X-Bolna-Signature": "0" * 64,
                "Authorization": f"Bearer {_SECRET}",
            },
        ),
        # Deepgram: bad HMAC + valid X-Webhook-Secret -> 401
        (
            "/webhooks/deepgram",
            {
                "X-Deepgram-Signature": "0" * 64,
                "X-Webhook-Secret": _SECRET,
            },
        ),
        # Dograh: bad HMAC + valid X-API-Key -> 401
        (
            "/webhooks/dograh",
            {
                "X-Dograh-Signature": "0" * 64,
                "X-API-Key": _SECRET,
            },
        ),
    ]

    with TestClient(app) as client:
        for path, headers in cases:
            resp = client.post(path, content=body, headers=headers)
            assert resp.status_code == 401, f"{path} should return 401, got {resp.status_code}"


# 4. Oversized request body (> MAX_WEBHOOK_BODY_BYTES) -> 413 Payload Too Large
def test_oversized_body_returns_413(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("MAX_WEBHOOK_BODY_BYTES", "128")
    monkeypatch.setenv("DOGRAH_WEBHOOK_SECRET", _SECRET)

    big_body = json.dumps({"workflow_run_id": "big_1", "transcript": "A" * 512}).encode()
    with TestClient(app) as client:
        resp = client.post(
            "/webhooks/dograh",
            content=big_body,
            headers={"X-Dograh-Signature": _hmac_hex(big_body)},
        )
        assert resp.status_code == 413


# 5. GET /calls optional API-key auth & pagination/platform filtering
def test_get_calls_auth_and_filtering(monkeypatch: pytest.MonkeyPatch):
    upsert_call(StandardCall(external_id="flt_dg_1", platform="dograh", status="completed"))
    upsert_call(StandardCall(external_id="flt_rs_1", platform="rasa", status="completed"))

    monkeypatch.setenv("CALLS_API_KEY", "calls_secret_xyz")
    with TestClient(app) as client:
        assert client.get("/calls").status_code == 401
        assert client.get("/calls", headers={"X-API-Key": "wrong"}).status_code == 401

        ok_resp = client.get(
            "/calls?platform=dograh&limit=1&offset=0",
            headers={"Authorization": "Bearer calls_secret_xyz"},
        )
        assert ok_resp.status_code == 200
        rows = ok_resp.json()
        assert len(rows) == 1
        assert rows[0]["platform"] == "dograh"


# 6. Centralized sensitive metadata redaction
def test_sensitive_metadata_keys_redacted_from_db_and_api(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("CALLS_API_KEY", raising=False)
    upsert_call(
        StandardCall(
            external_id="redact_1",
            platform="dograh",
            status="completed",
            raw_metadata={
                "workflow_name": "Safe Workflow",
                "access_token": "leak_1",
                "custom_headers": {
                    "Authorization": "Bearer leak_2",
                    "X-Custom": "keep_me",
                },
                "sip_headers": {
                    "x-api-key": "leak_3",
                    "password": "leak_4",
                },
                "metadata": {
                    "client_secret": "leak_5",
                    "tenant": "acme",
                },
            },
        )
    )

    rows = [c for c in get_all_calls(platform="dograh") if c["external_id"] == "redact_1"]
    assert len(rows) == 1
    meta = rows[0]["raw_metadata"]
    assert meta["workflow_name"] == "Safe Workflow"
    assert "access_token" not in meta
    assert meta["custom_headers"] == {"X-Custom": "keep_me"}
    assert meta["sip_headers"] == {}
    assert meta["metadata"] == {"tenant": "acme"}

    with TestClient(app) as client:
        resp = client.get("/calls?platform=dograh")
        assert resp.status_code == 200
        text = resp.text
        for leaked in ("leak_1", "leak_2", "leak_3", "leak_4", "leak_5"):
            assert leaked not in text
