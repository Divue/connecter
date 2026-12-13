import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import hmac
import importlib
import json
import time
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient

from core.database import get_all_calls
from main import app
from tests.test_all_connectors_edge_cases import (
    CONNECTORS,
    _HMAC_SECRET,
    _RETELL_KEY,
    _SVIX_SECRET,
    _sign_headers,
)

_TELNYX_PRIV = Ed25519PrivateKey.generate()
_TELNYX_PUB_B64 = base64.b64encode(
    _TELNYX_PRIV.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
).decode("utf-8")


@pytest.fixture(autouse=True)
def _hardening_env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("RETELL_API_KEY", _RETELL_KEY)
    monkeypatch.setenv("BLAND_WEBHOOK_SECRET", _HMAC_SECRET)
    monkeypatch.setenv("SYNTHFLOW_WEBHOOK_SECRET", _HMAC_SECRET)
    monkeypatch.setenv("SARVAM_WEBHOOK_SECRET", _HMAC_SECRET)
    monkeypatch.setenv("TELNYX_PUBLIC_KEY", _TELNYX_PUB_B64)
    monkeypatch.setenv("TELNYX_WEBHOOK_SECRET", _HMAC_SECRET)
    monkeypatch.setenv("TRELLUS_WEBHOOK_SECRET", _HMAC_SECRET)
    monkeypatch.setenv("ULTRAVOX_WEBHOOK_SECRET", _HMAC_SECRET)
    monkeypatch.setenv("VOICEFLOW_WEBHOOK_SECRET", _SVIX_SECRET)
    monkeypatch.setenv("SMALLEST_ATOMS_WEBHOOK_SECRET", _HMAC_SECRET)
    monkeypatch.setenv("BOLNA_WEBHOOK_SECRET", _HMAC_SECRET)
    monkeypatch.setenv("AGENTPHONE_WEBHOOK_SECRET", _HMAC_SECRET)
    monkeypatch.setenv("BOTPRESS_WEBHOOK_SECRET", _HMAC_SECRET)
    monkeypatch.setenv("CARTESIA_WEBHOOK_SECRET", _HMAC_SECRET)
    monkeypatch.setenv("PIPECAT_WEBHOOK_SECRET", _SVIX_SECRET)
    monkeypatch.setenv("DEEPGRAM_WEBHOOK_SECRET", _HMAC_SECRET)
    monkeypatch.setenv("RASA_WEBHOOK_SECRET", _HMAC_SECRET)
    monkeypatch.setenv("DOGRAH_WEBHOOK_SECRET", _HMAC_SECRET)


# 1. Non-dict JSON roots -> 400 Bad Request across all 13 connectors
@pytest.mark.parametrize("platform,path", CONNECTORS)
@pytest.mark.parametrize("raw_body", [b"[]", b'"hello"', b"123", b"null"])
def test_non_dict_json_roots_return_400(platform: str, path: str, raw_body: bytes):
    headers = _sign_headers(platform, raw_body, msg_idx=1)
    if platform == "telnyx":
        ts = str(int(time.time()))
        sig = base64.b64encode(_TELNYX_PRIV.sign(f"{ts}|".encode() + raw_body)).decode()
        headers = {"telnyx-signature-ed25519": sig, "telnyx-timestamp": ts}
    with TestClient(app) as client:
        resp = client.post(path, content=raw_body, headers=headers)
        assert resp.status_code == 400


# 2. Empty / whitespace webhook secrets -> 401 fail-closed across all 13 connectors
@pytest.mark.parametrize("platform,path", CONNECTORS)
def test_whitespace_secret_fails_closed_401(
    platform: str, path: str, monkeypatch: pytest.MonkeyPatch
):
    for env_key in (
        "RETELL_API_KEY",
        "BLAND_WEBHOOK_SECRET",
        "SYNTHFLOW_WEBHOOK_SECRET",
        "SARVAM_WEBHOOK_SECRET",
        "TELNYX_PUBLIC_KEY",
        "TELNYX_WEBHOOK_SECRET",
        "TRELLUS_WEBHOOK_SECRET",
        "ULTRAVOX_WEBHOOK_SECRET",
        "VOICEFLOW_WEBHOOK_SECRET",
        "SMALLEST_ATOMS_WEBHOOK_SECRET",
        "BOLNA_WEBHOOK_SECRET",
        "AGENTPHONE_WEBHOOK_SECRET",
        "BOTPRESS_WEBHOOK_SECRET",
        "CARTESIA_WEBHOOK_SECRET",
        "PIPECAT_WEBHOOK_SECRET",
        "DEEPGRAM_WEBHOOK_SECRET",
        "DEEPGRAM_CALLBACK_USERNAME",
        "DEEPGRAM_CALLBACK_PASSWORD",
        "RASA_WEBHOOK_SECRET",
    ):
        monkeypatch.setenv(env_key, "   ")

    raw_body = b'{"call_id": "fail_closed_1"}'
    with TestClient(app) as client:
        resp = client.post(
            path,
            content=raw_body,
            headers={
                "X-Webhook-Signature": "deadbeef",
                "X-Webhook-Secret": "   ",
                "Authorization": "Bearer    ",
            },
        )
        assert resp.status_code == 401


# 3. Uppercase hex HMAC signature acceptance across HMAC connectors
@pytest.mark.parametrize(
    "platform,path,header_name",
    [
        ("bland", "/webhooks/bland", "X-Webhook-Signature"),
        ("synthflow", "/webhooks/synthflow", "X-Synthflow-Signature"),
        ("sarvam", "/webhooks/sarvam", "X-Sarvam-Signature"),
        ("trellus", "/webhooks/trellus", "X-Trellus-Signature"),
        ("ultravox", "/webhooks/ultravox", "X-Ultravox-Webhook-Signature"),
        ("smallest_atoms", "/webhooks/smallest-atoms", "X-Atoms-Signature"),
        ("bolna", "/webhooks/bolna", "X-Bolna-Signature"),
        ("agentphone", "/webhooks/agentphone", "X-AgentPhone-Signature"),
        ("botpress", "/webhooks/botpress", "X-Botpress-Signature"),
        ("cartesia", "/webhooks/cartesia", "X-Cartesia-Signature"),
        ("deepgram", "/webhooks/deepgram", "X-Deepgram-Signature"),
        ("rasa", "/webhooks/rasa", "X-Rasa-Signature"),
        ("dograh", "/webhooks/dograh", "X-Dograh-Signature"),
    ],
)
def test_uppercase_hex_hmac_accepted(platform: str, path: str, header_name: str):
    raw_body = json.dumps({"call_id": f"upper_{platform}", "id": f"upper_{platform}"}).encode()
    upper_sig = hmac.new(_HMAC_SECRET.encode(), raw_body, hashlib.sha256).hexdigest().upper()
    with TestClient(app) as client:
        resp = client.post(path, content=raw_body, headers={header_name: upper_sig})
        assert resp.status_code == 204


# 4. 0-second duration preservation (duration=0 -> 0.0, NOT None)
def test_zero_duration_preserved_in_db():
    payload = {"call_id": "bland_zero_dur", "status": "completed", "call_length": 0}
    raw_body = json.dumps(payload).encode()
    sig = hmac.new(_HMAC_SECRET.encode(), raw_body, hashlib.sha256).hexdigest()
    with TestClient(app) as client:
        assert client.post("/webhooks/bland", content=raw_body, headers={"X-Webhook-Signature": sig}).status_code == 204
    rows = [c for c in get_all_calls() if c["external_id"] == "bland_zero_dur"]
    assert len(rows) == 1
    assert rows[0]["duration_seconds"] == 0.0


# 5. Null nested sub-objects never crash any connector
@pytest.mark.parametrize("platform,path", CONNECTORS)
def test_null_nested_sub_objects_survive(platform: str, path: str):
    payload: dict[str, Any] = {
        "call_id": f"null_sub_{platform}",
        "data": None,
        "call": None,
        "telephony_data": None,
        "messages": [None, "bad", {"text": None}],
    }
    raw_body = json.dumps(payload).encode()
    headers = _sign_headers(platform, raw_body, msg_idx=50)
    if platform == "telnyx":
        ts = str(int(time.time()))
        sig = base64.b64encode(_TELNYX_PRIV.sign(f"{ts}|".encode() + raw_body)).decode()
        headers = {"telnyx-signature-ed25519": sig, "telnyx-timestamp": ts}
    with TestClient(app) as client:
        resp = client.post(path, content=raw_body, headers=headers)
        assert resp.status_code == 204


# 6. Strict terminal-status protection (completed/ended/failed never overwritten by in_progress/started)
def test_strict_terminal_status_protection():
    with TestClient(app) as client:
        p_done = {"event": "call.completed", "data": {"call_id": "sarvam_term_1", "status": "completed"}}
        p_early = {"event": "call.started", "data": {"call_id": "sarvam_term_1", "status": "started"}}
        for p in (p_done, p_early):
            rb = json.dumps(p).encode()
            sig = hmac.new(_HMAC_SECRET.encode(), rb, hashlib.sha256).hexdigest()
            assert client.post("/webhooks/sarvam", content=rb, headers={"X-Sarvam-Signature": sig}).status_code == 204

    rows = [c for c in get_all_calls() if c["external_id"] == "sarvam_term_1"]
    assert len(rows) == 1
    assert rows[0]["status"] == "completed"


# 7. Concurrent burst test (20 concurrent signed webhooks -> 0 errors, 20 rows)
def test_concurrent_burst_20_webhooks():
    def send_one(idx: int) -> int:
        payload = {"call_id": f"burst_bland_{idx}", "status": "completed", "call_length": 1.0}
        rb = json.dumps(payload).encode()
        sig = hmac.new(_HMAC_SECRET.encode(), rb, hashlib.sha256).hexdigest()
        with TestClient(app) as client:
            return client.post("/webhooks/bland", content=rb, headers={"X-Webhook-Signature": sig}).status_code

    with ThreadPoolExecutor(max_workers=8) as pool:
        statuses = list(pool.map(send_one, range(20)))

    assert all(s == 204 for s in statuses)
    burst_rows = [c for c in get_all_calls() if c["external_id"].startswith("burst_bland_")]
    assert len(burst_rows) == 20


# 8. client.py safety: missing API key raises ValueError & repeated cursor stops cleanly
@pytest.mark.anyio
@pytest.mark.parametrize(
    "slug,api_env",
    [
        ("retell", "RETELL_API_KEY"),
        ("bland", "BLAND_API_KEY"),
        ("synthflow", "SYNTHFLOW_API_KEY"),
        ("sarvam", "SARVAM_API_KEY"),
        ("telnyx", "TELNYX_API_KEY"),
        ("trellus", "TRELLUS_API_KEY"),
        ("ultravox", "ULTRAVOX_API_KEY"),
        ("voiceflow", "VOICEFLOW_API_KEY"),
        ("smallest_atoms", "SMALLEST_ATOMS_API_KEY"),
        ("bolna", "BOLNA_API_KEY"),
        ("agentphone", "AGENTPHONE_API_KEY"),
        ("botpress", "BOTPRESS_API_KEY"),
        ("cartesia", "CARTESIA_API_KEY"),
        ("pipecat", "PIPECAT_API_KEY"),
        ("deepgram", "DEEPGRAM_API_KEY"),
        ("rasa", "RASA_API_TOKEN"),
        ("dograh", "DOGRAH_API_KEY"),
    ],
)
async def test_client_missing_api_key_raises_value_error(
    slug: str, api_env: str, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setenv(api_env, "   ")
    mod = importlib.import_module(f"connectors.{slug}")
    with pytest.raises(ValueError):
        await mod.sync_calls()


@pytest.mark.anyio
async def test_client_repeated_cursor_terminates_cleanly(monkeypatch: pytest.MonkeyPatch):
    from connectors.cartesia import sync_calls as cartesia_sync

    call_count = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal call_count
        call_count += 1
        return httpx.Response(
            200,
            json={"data": [{"id": "c_loop", "status": "completed"}], "has_more": True, "next_page": "same_cursor"},
        )

    transport = httpx.MockTransport(handler)
    orig = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda *a, **kw: orig(*a, transport=transport, **kw))

    res = await cartesia_sync(api_key="cart_key_ok", max_pages=10)
    assert len(res) == 2  # initial page + 1st repeated cursor check -> breaks before 3rd call
    assert call_count == 2


# 9. Vendor-specific fixes: Telnyx pipe '|', Cartesia schemes & webhook-id dedup, Bland error_message & citations
def test_telnyx_pipe_vs_dot_delimiter():
    raw_body = json.dumps({"data": {"id": "evt_pipe", "event_type": "call.initiated", "payload": {"call_control_id": "ctrl_pipe"}}}).encode()
    ts = str(int(time.time()))
    dot_sig = base64.b64encode(_TELNYX_PRIV.sign(f"{ts}.".encode() + raw_body)).decode()
    pipe_sig = base64.b64encode(_TELNYX_PRIV.sign(f"{ts}|".encode() + raw_body)).decode()

    with TestClient(app) as client:
        assert client.post("/webhooks/telnyx", content=raw_body, headers={"telnyx-signature-ed25519": dot_sig, "telnyx-timestamp": ts}).status_code == 401
        assert client.post("/webhooks/telnyx", content=raw_body, headers={"telnyx-signature-ed25519": pipe_sig, "telnyx-timestamp": ts}).status_code == 204


def test_cartesia_x_webhook_secret_and_standard_webhooks_dedup(monkeypatch: pytest.MonkeyPatch):
    raw_sec_bytes = b"cartesia_whsec_32bytes_secret_!!"
    whsec = "whsec_" + base64.b64encode(raw_sec_bytes).decode()
    monkeypatch.setenv("CARTESIA_WEBHOOK_SECRET", whsec)

    p1 = {"event": "call.ended", "data": {"call_id": "cart_sw_1", "transcript": "Hello"}}
    p2 = {"event": "call.ended", "data": {"call_id": "cart_sw_1", "transcript": "Should be deduped"}}
    rb1 = json.dumps(p1).encode()
    rb2 = json.dumps(p2).encode()
    ts = str(int(time.time()))
    sig1 = base64.b64encode(hmac.new(raw_sec_bytes, f"wh_id_1.{ts}.".encode() + rb1, hashlib.sha256).digest()).decode()
    sig2 = base64.b64encode(hmac.new(raw_sec_bytes, f"wh_id_1.{ts}.".encode() + rb2, hashlib.sha256).digest()).decode()

    with TestClient(app) as client:
        # x-webhook-secret scheme on a separate call
        rb_sec = json.dumps({"event": "call.ended", "data": {"call_id": "cart_sec_1"}}).encode()
        assert client.post("/webhooks/cartesia", content=rb_sec, headers={"x-webhook-secret": whsec}).status_code == 204
        # Standard Webhooks scheme with same webhook-id -> 2nd is deduped
        assert client.post(
            "/webhooks/cartesia",
            content=rb1,
            headers={"webhook-id": "wh_id_1", "webhook-timestamp": ts, "webhook-signature": f"v1,{sig1}"},
        ).status_code == 204
        assert client.post(
            "/webhooks/cartesia",
            content=rb2,
            headers={"webhook-id": "wh_id_1", "webhook-timestamp": ts, "webhook-signature": f"v1,{sig2}"},
        ).status_code == 204

    rows = [c for c in get_all_calls() if c["external_id"] == "cart_sw_1"]
    assert len(rows) == 1
    assert rows[0]["transcript"] == "Hello"


def test_bland_error_message_failed_and_citations_not_dropped():
    with TestClient(app) as client:
        err_payload = {"call_id": "bland_err_1", "status": "completed", "error_message": "SIP 503", "concatenated_transcript": "Tried"}
        rb1 = json.dumps(err_payload).encode()
        sig1 = hmac.new(_HMAC_SECRET.encode(), rb1, hashlib.sha256).hexdigest()
        assert client.post("/webhooks/bland", content=rb1, headers={"X-Webhook-Signature": sig1}).status_code == 204

        cit_payload = {"call_id": "bland_err_1", "category": "citations", "summary": "Citations attached"}
        rb2 = json.dumps(cit_payload).encode()
        sig2 = hmac.new(_HMAC_SECRET.encode(), rb2, hashlib.sha256).hexdigest()
        assert client.post("/webhooks/bland", content=rb2, headers={"X-Webhook-Signature": sig2}).status_code == 204

    rows = [c for c in get_all_calls() if c["external_id"] == "bland_err_1"]
    assert len(rows) == 1
    assert rows[0]["status"] == "failed"
    assert rows[0]["summary"] == "Citations attached"
    assert rows[0]["raw_metadata"]["error_message"] == "SIP 503"


# 10. NaN / Inf timestamp bypass regression tests (401)
@pytest.mark.parametrize("bad_ts", ["nan", "NaN", "inf", "-inf", "1e500"])
@pytest.mark.parametrize(
    "platform,path",
    [
        ("telnyx", "/webhooks/telnyx"),
        ("ultravox", "/webhooks/ultravox"),
        ("voiceflow", "/webhooks/voiceflow"),
        ("cartesia", "/webhooks/cartesia"),
        ("pipecat", "/webhooks/pipecat"),
    ],
)
def test_nan_inf_timestamp_rejected_401(
    platform: str, path: str, bad_ts: str, monkeypatch: pytest.MonkeyPatch
):
    raw_body = b'{"call_id": "nan_ts_1"}'
    if platform == "telnyx":
        sig = base64.b64encode(_TELNYX_PRIV.sign(f"{bad_ts}|".encode() + raw_body)).decode()
        headers = {"telnyx-signature-ed25519": sig, "telnyx-timestamp": bad_ts}
    elif platform == "ultravox":
        sig = hmac.new(_HMAC_SECRET.encode(), raw_body + bad_ts.encode(), hashlib.sha256).hexdigest()
        headers = {"X-Ultravox-Webhook-Signature": sig, "X-Ultravox-Webhook-Timestamp": bad_ts}
    elif platform == "voiceflow":
        raw_sec = b"vf_nan_secret_32bytes_padding_!!"
        monkeypatch.setenv("VOICEFLOW_WEBHOOK_SECRET", "whsec_" + base64.b64encode(raw_sec).decode())
        sig = base64.b64encode(hmac.new(raw_sec, f"m1.{bad_ts}.".encode() + raw_body, hashlib.sha256).digest()).decode()
        headers = {"svix-id": "m1", "svix-timestamp": bad_ts, "svix-signature": f"v1,{sig}"}
    elif platform == "cartesia":
        raw_sec = b"ct_nan_secret_32bytes_padding_!!"
        monkeypatch.setenv("CARTESIA_WEBHOOK_SECRET", "whsec_" + base64.b64encode(raw_sec).decode())
        sig = base64.b64encode(hmac.new(raw_sec, f"w1.{bad_ts}.".encode() + raw_body, hashlib.sha256).digest()).decode()
        headers = {"webhook-id": "w1", "webhook-timestamp": bad_ts, "webhook-signature": f"v1,{sig}"}
    else:
        raw_sec = b"pc_nan_secret_32bytes_padding_!!"
        monkeypatch.setenv("PIPECAT_WEBHOOK_SECRET", "whsec_" + base64.b64encode(raw_sec).decode())
        sig = base64.b64encode(hmac.new(raw_sec, f"p1.{bad_ts}.".encode() + raw_body, hashlib.sha256).digest()).decode()
        headers = {"svix-id": "p1", "svix-timestamp": bad_ts, "svix-signature": f"v1,{sig}"}

    with TestClient(app) as client:
        assert client.post(path, content=raw_body, headers=headers).status_code == 401


# 11. All 14 normalizers handle duration="nan"/"inf"/"-inf" safely
@pytest.mark.parametrize("bad_dur", ["nan", "inf", "-inf", "1e500"])
@pytest.mark.parametrize(
    "slug,fn_name",
    [
        ("retell", "normalize_retell_call"),
        ("bland", "normalize_bland_call"),
        ("synthflow", "normalize_synthflow_call"),
        ("sarvam", "normalize_sarvam_call"),
        ("telnyx", "normalize_telnyx_call"),
        ("trellus", "normalize_trellus_call"),
        ("ultravox", "normalize_ultravox_call"),
        ("voiceflow", "normalize_voiceflow_call"),
        ("smallest_atoms", "normalize_smallest_atoms_call"),
        ("bolna", "normalize_bolna_call"),
        ("agentphone", "normalize_agentphone_call"),
        ("botpress", "normalize_botpress_call"),
        ("cartesia", "normalize_cartesia_call"),
        ("pipecat", "normalize_pipecat_call"),
        ("deepgram", "normalize_deepgram_call"),
        ("rasa", "normalize_rasa_call"),
        ("dograh", "normalize_dograh_call"),
    ],
)
def test_normalizer_nan_inf_duration_safe(slug: str, fn_name: str, bad_dur: str):
    mod = importlib.import_module(f"connectors.{slug}.normalizer")
    fn = getattr(mod, fn_name)
    res = fn({
        "call_id": "n1", "callId": "n1", "id": "n1", "sessionId": "n1", "sessionID": "n1",
        "conversationId": "n1", "call_control_id": "n1",
        "duration": bad_dur, "duration_secs": bad_dur, "duration_seconds": bad_dur,
        "duration_ms": bad_dur, "call_length": bad_dur, "conversation_duration": bad_dur,
        "billedDuration": bad_dur,
    })
    assert res.duration_seconds is None
    assert res.duration_ms is None


# 12. All 14 client.py modules skip records with missing IDs (0 DB rows)
@pytest.mark.anyio
@pytest.mark.parametrize(
    "slug,api_env,extra_env",
    [
        ("retell", "RETELL_API_KEY", {}),
        ("bland", "BLAND_API_KEY", {}),
        ("synthflow", "SYNTHFLOW_API_KEY", {}),
        ("sarvam", "SARVAM_API_KEY", {}),
        ("telnyx", "TELNYX_API_KEY", {}),
        ("trellus", "TRELLUS_API_KEY", {}),
        ("ultravox", "ULTRAVOX_API_KEY", {}),
        ("voiceflow", "VOICEFLOW_API_KEY", {"VOICEFLOW_PROJECT_ID": "p1"}),
        ("smallest_atoms", "SMALLEST_ATOMS_API_KEY", {}),
        ("bolna", "BOLNA_API_KEY", {}),
        ("agentphone", "AGENTPHONE_API_KEY", {}),
        ("botpress", "BOTPRESS_API_KEY", {}),
        ("cartesia", "CARTESIA_API_KEY", {}),
        ("pipecat", "PIPECAT_API_KEY", {"PIPECAT_AGENT_NAME": "ag1"}),
        ("deepgram", "DEEPGRAM_API_KEY", {"DEEPGRAM_PROJECT_ID": "proj1"}),
        ("rasa", "RASA_API_TOKEN", {"RASA_USER_ID": "u1"}),
        ("dograh", "DOGRAH_API_KEY", {}),
    ],
)
async def test_client_skips_empty_external_id_records(
    slug: str, api_env: str, extra_env: dict[str, str], monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setenv(api_env, "valid_test_key")
    for k, v in extra_env.items():
        monkeypatch.setenv(k, v)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=[{}])

    transport = httpx.MockTransport(handler)
    orig = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda *a, **kw: orig(*a, transport=transport, **kw))

    mod = importlib.import_module(f"connectors.{slug}")
    synced = await mod.sync_calls()
    assert synced == []
    assert get_all_calls() == []


# 13. Direct upsert_call with whitespace external_id writes 0 rows
def test_direct_upsert_whitespace_external_id_noop():
    from core.database import upsert_call
    from core.models import StandardCall

    upsert_call(StandardCall(external_id="   ", platform="pipecat"))
    assert get_all_calls() == []
