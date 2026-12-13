import base64
import hashlib
import hmac
import importlib
import json
import time

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient

from core.database import get_all_calls
from main import app

_HMAC_SEC = "agnost_test_secret_123"
_SVIX_RAW = b"agnost_svix_secret_32_bytes_key!"
_SVIX_SEC = "whsec_" + base64.b64encode(_SVIX_RAW).decode()
_TELNYX_PRIV = Ed25519PrivateKey.generate()
_TELNYX_PUB = base64.b64encode(
    _TELNYX_PRIV.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
).decode()


def _hmac(raw: bytes, sec: str = _HMAC_SEC) -> str:
    return hmac.new(sec.encode(), raw, hashlib.sha256).hexdigest()


def _svix_headers(raw: bytes, msg_id: str = "msg_ag_1") -> dict[str, str]:
    ts = str(int(time.time()))
    sig = base64.b64encode(
        hmac.new(_SVIX_RAW, f"{msg_id}.{ts}.".encode() + raw, hashlib.sha256).digest()
    ).decode()
    return {"svix-id": msg_id, "svix-timestamp": ts, "svix-signature": f"v1,{sig}"}


# 1. Smallest AI Atoms post-conversation shape + ?agent_name=
def test_smallest_atoms_post_conversation_and_agent_name(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("SMALLEST_ATOMS_WEBHOOK_SECRET", _HMAC_SEC)
    payload = {
        "event": "post-conversation",
        "delivery_id": "deliv_atoms_1",
        "conversationType": "phone",
        "toolCallPayloadsOmitted": False,
        "metadata": {"callId": "atoms_meta_cid_1"},
        "callData": {
            "answerTime": "2026-12-13T10:00:00Z",
            "endTime": "2026-12-13T10:01:05Z",
            "callStatus": "completed",
            "callDuration": 65.0,
            "callDirection": "outbound",
            "fromNumber": "+15551110000",
            "toNumber": "+15552220000",
            "recordingUrl": "https://cdn.smallest.ai/rec/atoms_meta_cid_1.wav",
        },
        "transcript": [
            {"role": "agent", "content": "Hello from Collections!", "timestamp": "10:00:01"},
            {"role": "user", "text": "Hi, checking balance."},
        ],
        "variables": {"user_number": "+15552220000"},
    }
    rb = json.dumps(payload).encode()
    with TestClient(app) as client:
        resp = client.post(
            "/webhooks/smallest-atoms?agent_name=Collections%20Agent",
            content=rb,
            headers={"X-Atoms-Signature": _hmac(rb)},
        )
        assert resp.status_code == 204

    rows = [c for c in get_all_calls() if c["external_id"] == "atoms_meta_cid_1"]
    assert len(rows) == 1
    row = rows[0]
    assert row["agent_id"] == "Collections Agent"
    assert row["raw_metadata"]["agent_name"] == "Collections Agent"
    assert row["raw_metadata"]["variables"]["user_number"] == "+15552220000"
    assert row["raw_metadata"]["delivery_id"] == "deliv_atoms_1"
    assert row["duration_seconds"] == 65.0
    assert row["recording_url"] == "https://cdn.smallest.ai/rec/atoms_meta_cid_1.wav"
    assert "agent: Hello from Collections!" in row["transcript"]


# 2. Bolna unsigned mode, initiated_at priority, error->failed, ?agent_name=
def test_bolna_unsigned_mode_and_fields(monkeypatch: pytest.MonkeyPatch):
    payload = {
        "id": "bolna_agnost_1",
        "status": "error",
        "initiated_at": "2026-12-13T09:59:55Z",
        "created_at": "2026-12-13T10:00:00Z",
        "termination_reason": "carrier_drop",
        "smart_status": "failed",
        "time_to_first_audio": 0.42,
    }
    rb = json.dumps(payload).encode()

    with TestClient(app) as client:
        # Default (no secret, no flag) -> 401
        monkeypatch.setenv("BOLNA_WEBHOOK_SECRET", "")
        monkeypatch.setenv("BOLNA_ALLOW_UNSIGNED", "false")
        assert client.post("/webhooks/bolna", content=rb).status_code == 401

        # With secret set, even if BOLNA_ALLOW_UNSIGNED=true -> 401
        monkeypatch.setenv("BOLNA_WEBHOOK_SECRET", _HMAC_SEC)
        monkeypatch.setenv("BOLNA_ALLOW_UNSIGNED", "true")
        assert client.post("/webhooks/bolna", content=rb).status_code == 401

        # Unsigned mode allowed when secret empty AND BOLNA_ALLOW_UNSIGNED=true -> 204
        monkeypatch.setenv("BOLNA_WEBHOOK_SECRET", "")
        monkeypatch.setenv("BOLNA_ALLOW_UNSIGNED", "true")
        assert (
            client.post("/webhooks/bolna?agent_name=Sales%20Bot", content=rb).status_code
            == 204
        )

    rows = [c for c in get_all_calls() if c["external_id"] == "bolna_agnost_1"]
    assert len(rows) == 1
    row = rows[0]
    assert row["status"] == "failed"
    assert row["started_at"] == "2026-12-13T09:59:55Z"
    assert row["agent_id"] == "Sales Bot"
    assert row["raw_metadata"]["agent_name"] == "Sales Bot"
    assert row["raw_metadata"]["termination_reason"] == "carrier_drop"
    assert row["raw_metadata"]["time_to_first_audio"] == 0.42


# 3. Trellus unique_id/custom_id, Rep (4.44 - 7.81): stripping, unsafe URL rejection
def test_trellus_speaker_strip_and_safe_url(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("TRELLUS_WEBHOOK_SECRET", _HMAC_SEC)
    payload = {
        "unique_id": "tr_uniq_99",
        "call_id": "tr_fallback_id",
        "transcript": "Rep (4.44 - 7.81): Hello there!\nContact (8.10 - 11.20): Hi!",
        "recording_url": "javascript:alert(1)",
        "contact_name": "Alex",
        "target_number": "+15553334444",
        "purpose": "Follow up",
    }
    rb = json.dumps(payload).encode()
    with TestClient(app) as client:
        assert (
            client.post(
                "/webhooks/trellus?agent_name=SDR%20Coach",
                content=rb,
                headers={"X-Trellus-Signature": _hmac(rb)},
            ).status_code
            == 204
        )

    rows = [c for c in get_all_calls() if c["external_id"] == "tr_uniq_99"]
    assert len(rows) == 1
    row = rows[0]
    assert row["transcript"] == "Rep: Hello there!\nContact: Hi!"
    assert row["recording_url"] is None
    assert row["agent_id"] == "SDR Coach"
    assert row["raw_metadata"]["contact_name"] == "Alex"
    assert row["raw_metadata"]["target_number"] == "+15553334444"


# 4. Ultravox call.ended auto-hydration + graceful 500 fallback
def test_ultravox_auto_hydration_and_error_resilience(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("ULTRAVOX_WEBHOOK_SECRET", _HMAC_SEC)
    monkeypatch.setenv("ULTRAVOX_API_KEY", "uv_test_api_key")
    monkeypatch.setenv("ULTRAVOX_BASE_URL", "https://api.ultravox.ai/api")

    orig_async_client = httpx.AsyncClient

    # 4a. Successful hydration
    def ok_handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/calls/uv_hyd_1/messages"
        return httpx.Response(
            200,
            json={
                "results": [
                    {"role": "MESSAGE_ROLE_AGENT", "text": "Welcome!"},
                    {"role": "MESSAGE_ROLE_TOOL_CALL", "toolName": "lookupOrder", "text": ""},
                    {"role": "MESSAGE_ROLE_USER", "text": "Check order 42."},
                ]
            },
        )

    ok_transport = httpx.MockTransport(ok_handler)
    monkeypatch.setattr(httpx, "AsyncClient", lambda *a, **kw: orig_async_client(*a, transport=ok_transport, **kw))

    evt1 = {"event": "call.ended", "call": {"callId": "uv_hyd_1", "shortSummary": "Order check"}}
    rb1 = json.dumps(evt1).encode()
    with TestClient(app) as client:
        assert (
            client.post(
                "/webhooks/ultravox",
                content=rb1,
                headers={"X-Ultravox-Webhook-Signature": _hmac(rb1)},
            ).status_code
            == 204
        )

    # 4b. API 500 fallback -> still upserts base call row
    def err_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, json={"error": "upstream down"})

    err_transport = httpx.MockTransport(err_handler)
    monkeypatch.setattr(httpx, "AsyncClient", lambda *a, **kw: orig_async_client(*a, transport=err_transport, **kw))

    evt2 = {"event": "call.ended", "call": {"callId": "uv_hyd_err", "shortSummary": "Still saved"}}
    rb2 = json.dumps(evt2).encode()
    with TestClient(app) as client:
        assert (
            client.post(
                "/webhooks/ultravox",
                content=rb2,
                headers={"X-Ultravox-Webhook-Signature": _hmac(rb2)},
            ).status_code
            == 204
        )

    by_id = {c["external_id"]: c for c in get_all_calls()}
    assert by_id["uv_hyd_1"]["transcript"] == "MESSAGE_ROLE_AGENT: Welcome!\nMESSAGE_ROLE_USER: Check order 42."
    assert len(by_id["uv_hyd_1"]["raw_metadata"]["tool_calls"]) == 1
    assert by_id["uv_hyd_err"]["summary"] == "Still saved"


# 5. Telnyx call.conversation.ended, decoded client_state, partial transcription ignored
def test_telnyx_ai_conversation_and_partial_transcription(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("TELNYX_PUBLIC_KEY", _TELNYX_PUB)

    def sign_tx(raw: bytes) -> dict[str, str]:
        ts = str(int(time.time()))
        sig = base64.b64encode(_TELNYX_PRIV.sign(f"{ts}|".encode() + raw)).decode()
        return {"telnyx-signature-ed25519": sig, "telnyx-timestamp": ts}

    client_state_b64 = base64.b64encode(json.dumps({"tenant": "acme"}).encode()).decode()
    conv_evt = {
        "data": {
            "id": "evt_tx_conv_1",
            "event_type": "call.conversation.ended",
            "payload": {
                "conversation_id": "tx_conv_1",
                "duration_sec": 27.5,
                "client_state": client_state_b64,
                "messages": [
                    {"role": "assistant", "content": "Checking account."},
                    {"role": "tool", "content": "balance=100", "tool_calls": [{"name": "get_balance"}]},
                    {"role": "user", "content": "Thanks!"},
                ],
            },
        }
    }
    partial_evt = {
        "data": {
            "id": "evt_tx_stt_partial",
            "event_type": "call.transcription",
            "payload": {
                "call_control_id": "tx_conv_1",
                "is_final": False,
                "transcript": "PARTIAL SHOULD BE IGNORED",
            },
        }
    }

    with TestClient(app) as client:
        rb1 = json.dumps(conv_evt).encode()
        assert client.post("/webhooks/telnyx", content=rb1, headers=sign_tx(rb1)).status_code == 204
        rb2 = json.dumps(partial_evt).encode()
        assert client.post("/webhooks/telnyx", content=rb2, headers=sign_tx(rb2)).status_code == 204

    rows = [c for c in get_all_calls() if c["external_id"] == "tx_conv_1"]
    assert len(rows) == 1
    row = rows[0]
    assert row["status"] == "completed"
    assert row["duration_seconds"] == 27.5
    assert "PARTIAL" not in (row["transcript"] or "")
    assert row["raw_metadata"]["decoded_client_state"] == {"tenant": "acme"}
    assert row["raw_metadata"]["tool_calls"] == [[{"name": "get_balance"}]]


# 6. Retell access_token stripped, transcript_object fallback, combined_cost USD
def test_retell_security_strip_and_cost_conversion(monkeypatch: pytest.MonkeyPatch):
    key = "retell_agnost_key"
    monkeypatch.setenv("RETELL_API_KEY", key)
    ts_ms = str(int(time.time() * 1000))
    payload = {
        "event": "call_analyzed",
        "call": {
            "call_id": "retell_agnost_1",
            "call_status": "ended",
            "agent_name": "Receptionist",
            "access_token": "SECRET_DO_NOT_STORE",
            "metadata": {"user_id": "u_99", "access_token": "NESTED_SECRET"},
            "transcript_object": [
                {"role": "agent", "content": "Hello!"},
                {"role": "user", "content": "Hi!"},
            ],
            "call_cost": {"combined_cost": 15.5},
        },
    }
    rb = json.dumps(payload).encode()
    sig = hmac.new(key.encode(), rb + ts_ms.encode(), hashlib.sha256).hexdigest()

    with TestClient(app) as client:
        assert (
            client.post(
                "/webhooks/retell",
                content=rb,
                headers={"X-Retell-Signature": f"v={ts_ms},d={sig}"},
            ).status_code
            == 204
        )

    rows = [c for c in get_all_calls() if c["external_id"] == "retell_agnost_1"]
    assert len(rows) == 1
    row = rows[0]
    assert row["transcript"] == "agent: Hello!\nuser: Hi!"
    assert row["raw_metadata"]["agent_name"] == "Receptionist"
    assert row["raw_metadata"]["user_id"] == "u_99"
    assert row["raw_metadata"]["total_cost_usd"] == 0.155
    assert "SECRET_DO_NOT_STORE" not in json.dumps(row["raw_metadata"])
    assert "NESTED_SECRET" not in json.dumps(row["raw_metadata"])


# 7. Pipecat OTLP /webhooks/pipecat/traces
def test_pipecat_otlp_traces_endpoint(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("PIPECAT_WEBHOOK_SECRET", _SVIX_SEC)
    otlp_payload = {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [{"key": "service.name", "value": {"stringValue": "pipecat-otlp-bot"}}]
                },
                "scopeSpans": [
                    {
                        "spans": [
                            {
                                "traceId": "trace_123",
                                "name": "conversation.turn",
                                "startTimeUnixNano": "1765368000000000000",
                                "endTimeUnixNano": "1765368042500000000",
                                "attributes": [
                                    {"key": "conversation_id", "value": {"stringValue": "otlp_conv_1"}},
                                    {"key": "enduser.id", "value": {"stringValue": "enduser_77"}},
                                    {"key": "gen_ai.prompt.0.role", "value": {"stringValue": "user"}},
                                    {"key": "gen_ai.prompt.0.content", "value": {"stringValue": "Book flight"}},
                                    {"key": "gen_ai.completion.0.role", "value": {"stringValue": "assistant"}},
                                    {"key": "gen_ai.completion.0.content", "value": {"stringValue": "Booked!"}},
                                    {"key": "metrics.ttfb", "value": {"doubleValue": 0.21}},
                                    {"key": "gen_ai.usage.input_tokens", "value": {"intValue": "45"}},
                                ],
                            }
                        ]
                    }
                ],
            }
        ]
    }
    rb = json.dumps(otlp_payload).encode()

    with TestClient(app) as client:
        # Unsigned -> 401
        assert client.post("/webhooks/pipecat/traces", content=rb).status_code == 401
        # Invalid JSON -> 400
        bad = b"{bad"
        assert (
            client.post(
                "/webhooks/pipecat/traces",
                content=bad,
                headers=_svix_headers(bad, "msg_otlp_bad"),
            ).status_code
            == 400
        )
        # Valid OTLP trace -> 204
        assert (
            client.post(
                "/webhooks/pipecat/traces",
                content=rb,
                headers=_svix_headers(rb, "msg_otlp_1"),
            ).status_code
            == 204
        )

    rows = [c for c in get_all_calls() if c["external_id"] == "otlp_conv_1"]
    assert len(rows) == 1
    row = rows[0]
    assert row["agent_id"] == "pipecat-otlp-bot"
    assert row["duration_seconds"] == 42.5
    assert "user: Book flight" in row["transcript"]
    assert "assistant: Booked!" in row["transcript"]
    assert row["raw_metadata"]["enduser.id"] == "enduser_77"
    assert row["raw_metadata"]["metrics.ttfb"] == 0.21
    assert row["raw_metadata"]["gen_ai.usage.input_tokens"] == 45


# 8. All 14 normalizers reject unsafe javascript: recording_url -> None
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
def test_all_14_normalizers_reject_unsafe_recording_url(slug: str, fn_name: str):
    mod = importlib.import_module(f"connectors.{slug}.normalizer")
    fn = getattr(mod, fn_name)
    res = fn({
        "call_id": "u1", "callId": "u1", "id": "u1", "sessionId": "u1", "sessionID": "u1",
        "conversationId": "u1", "call_control_id": "u1",
        "recording_url": "javascript:alert(1)",
        "recordingUrl": "javascript:alert(1)",
        "audio_url": "javascript:alert(1)",
        "telephony_data": {"recording_url": "javascript:alert(1)"},
        "recording_urls": {"mp3": "javascript:alert(1)"},
        "recording": {"url": "javascript:alert(1)"},
    })
    assert res.recording_url is None
