import base64
import hashlib
import hmac
import json
import time
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient

from core.database import get_all_calls
from main import app

_HMAC_SECRET = "edge_case_shared_secret_123"
_RETELL_KEY = "edge_case_retell_key"
_TELNYX_PRIV = Ed25519PrivateKey.generate()
_TELNYX_PUB_B64 = base64.b64encode(
    _TELNYX_PRIV.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
).decode("utf-8")
_SVIX_RAW = b"edge_case_svix_32_byte_secret_!!"
_SVIX_SECRET = "whsec_" + base64.b64encode(_SVIX_RAW).decode("utf-8")


def _hmac_hex(raw_body: bytes, secret: str = _HMAC_SECRET) -> str:
    return hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()


def _sign_headers(platform: str, raw_body: bytes, msg_idx: int = 1) -> dict[str, str]:
    ts = str(int(time.time()))
    if platform == "retell":
        ts_ms = str(int(time.time() * 1000))
        digest = hmac.new(
            _RETELL_KEY.encode("utf-8"),
            raw_body + ts_ms.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        return {"X-Retell-Signature": f"v={ts_ms},d={digest}"}
    if platform == "bland":
        return {"X-Webhook-Signature": _hmac_hex(raw_body)}
    if platform == "synthflow":
        return {"X-Synthflow-Signature": _hmac_hex(raw_body)}
    if platform == "sarvam":
        return {"X-Sarvam-Signature": _hmac_hex(raw_body)}
    if platform == "telnyx":
        signed = f"{ts}|".encode("utf-8") + raw_body
        sig_b64 = base64.b64encode(_TELNYX_PRIV.sign(signed)).decode("utf-8")
        return {"telnyx-signature-ed25519": sig_b64, "telnyx-timestamp": ts}
    if platform == "trellus":
        return {"X-Trellus-Signature": _hmac_hex(raw_body)}
    if platform == "ultravox":
        digest = hmac.new(
            _HMAC_SECRET.encode("utf-8"),
            raw_body + ts.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        return {
            "X-Ultravox-Webhook-Signature": digest,
            "X-Ultravox-Webhook-Timestamp": ts,
        }
    if platform == "voiceflow":
        svix_id = f"msg_edge_{msg_idx}_{time.time_ns()}"
        signed = f"{svix_id}.{ts}.".encode("utf-8") + raw_body
        sig_b64 = base64.b64encode(
            hmac.new(_SVIX_RAW, signed, hashlib.sha256).digest()
        ).decode("utf-8")
        return {
            "svix-id": svix_id,
            "svix-timestamp": ts,
            "svix-signature": f"v1,{sig_b64}",
        }
    if platform == "smallest_atoms":
        return {"X-Atoms-Signature": _hmac_hex(raw_body)}
    if platform == "bolna":
        return {"X-Bolna-Signature": _hmac_hex(raw_body)}
    if platform == "agentphone":
        return {"X-AgentPhone-Signature": _hmac_hex(raw_body)}
    if platform == "botpress":
        return {"X-Botpress-Signature": _hmac_hex(raw_body)}
    if platform == "cartesia":
        return {"X-Cartesia-Signature": _hmac_hex(raw_body)}
    if platform == "pipecat":
        svix_id = f"msg_pc_edge_{msg_idx}_{time.time_ns()}"
        signed = f"{svix_id}.{ts}.".encode("utf-8") + raw_body
        sig_b64 = base64.b64encode(
            hmac.new(_SVIX_RAW, signed, hashlib.sha256).digest()
        ).decode("utf-8")
        return {
            "svix-id": svix_id,
            "svix-timestamp": ts,
            "svix-signature": f"v1,{sig_b64}",
        }
    if platform == "deepgram":
        return {"X-Deepgram-Signature": _hmac_hex(raw_body)}
    if platform == "rasa":
        return {"X-Rasa-Signature": _hmac_hex(raw_body)}
    if platform == "dograh":
        return {"X-Dograh-Signature": _hmac_hex(raw_body)}
    raise ValueError(f"Unknown platform: {platform}")


CONNECTORS = [
    ("retell", "/webhooks/retell"),
    ("bland", "/webhooks/bland"),
    ("synthflow", "/webhooks/synthflow"),
    ("sarvam", "/webhooks/sarvam"),
    ("telnyx", "/webhooks/telnyx"),
    ("trellus", "/webhooks/trellus"),
    ("ultravox", "/webhooks/ultravox"),
    ("voiceflow", "/webhooks/voiceflow"),
    ("smallest_atoms", "/webhooks/smallest-atoms"),
    ("bolna", "/webhooks/bolna"),
    ("agentphone", "/webhooks/agentphone"),
    ("botpress", "/webhooks/botpress"),
    ("cartesia", "/webhooks/cartesia"),
    ("pipecat", "/webhooks/pipecat"),
    ("deepgram", "/webhooks/deepgram"),
    ("rasa", "/webhooks/rasa"),
    ("dograh", "/webhooks/dograh"),
]


@pytest.fixture(autouse=True)
def configure_all_env(monkeypatch: pytest.MonkeyPatch):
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


@pytest.mark.parametrize("platform,path", CONNECTORS)
def test_empty_body_returns_400(platform: str, path: str):
    raw_body = b""
    with TestClient(app) as client:
        resp = client.post(path, content=raw_body, headers=_sign_headers(platform, raw_body, 1))
        assert resp.status_code == 400


@pytest.mark.parametrize("platform,path", CONNECTORS)
def test_corrupted_non_json_returns_400(platform: str, path: str):
    raw_body = b"{corrupted-non-json"
    with TestClient(app) as client:
        resp = client.post(path, content=raw_body, headers=_sign_headers(platform, raw_body, 2))
        assert resp.status_code == 400


@pytest.mark.parametrize("platform,path", CONNECTORS)
def test_corrupted_non_utf8_bytes_never_500(platform: str, path: str):
    raw_body = b"\xff\xfe{corrupted-non-json"
    with TestClient(app) as client:
        resp = client.post(path, content=raw_body, headers=_sign_headers(platform, raw_body, 20))
        if platform == "retell":
            # retell-sdk verify() only accepts UTF-8 str, so non-UTF8 bytes fail verification (401)
            assert resp.status_code in (400, 401)
        else:
            assert resp.status_code == 400


@pytest.mark.parametrize("platform,path", CONNECTORS)
def test_empty_json_object_no_crash_and_no_empty_row(platform: str, path: str):
    raw_body = b"{}"
    with TestClient(app) as client:
        resp = client.post(path, content=raw_body, headers=_sign_headers(platform, raw_body, 3))
        assert resp.status_code == 204
    empty_rows = [c for c in get_all_calls() if c["external_id"] == ""]
    assert empty_rows == []


@pytest.mark.parametrize("platform,path", CONNECTORS)
def test_wrong_field_types_survive_cleanly(platform: str, path: str):
    bad_obj: dict[str, Any] = {
        "call_id": f"{platform}_bad_types",
        "callId": f"{platform}_bad_types",
        "id": f"{platform}_bad_types",
        "sessionID": f"{platform}_bad_types",
        "conversationId": f"{platform}_bad_types",
        "call_control_id": f"{platform}_bad_types",
        "duration": "bad",
        "duration_secs": "bad",
        "duration_seconds": "bad",
        "duration_ms": "bad",
        "call_length": "bad",
        "conversation_duration": "bad",
        "billedDuration": "bad",
        "transcript": None,
        "recording_url": 123,
        "recordingUrl": 123,
        "summary": 123,
        "shortSummary": 123,
        "agent_id": 123,
    }
    if platform == "retell":
        payload: dict[str, Any] = {"event": "call_ended", "call": bad_obj}
    elif platform == "telnyx":
        payload = {"data": {"id": "evt_bad", "event_type": "call.hangup", "payload": bad_obj}}
    elif platform == "ultravox":
        payload = {"event": "call.ended", "call": bad_obj}
    elif platform in ("voiceflow", "botpress"):
        payload = {"type": "conversation.ended", "data": bad_obj}
    elif platform in ("sarvam", "smallest_atoms", "trellus", "agentphone", "cartesia"):
        payload = {"event": "call.ended", "data": bad_obj}
    else:
        payload = bad_obj

    raw_body = json.dumps(payload).encode("utf-8")
    with TestClient(app) as client:
        resp = client.post(path, content=raw_body, headers=_sign_headers(platform, raw_body, 4))
        assert resp.status_code == 204


def _build_out_of_order_pair(platform: str, ext_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
    t_text = f"Transcript for {platform}"
    s_text = f"Summary for {platform}"
    r_url = f"https://cdn.example.com/{platform}/{ext_id}.mp3"

    if platform == "retell":
        return (
            {"event": "call_analyzed", "call": {"call_id": ext_id, "call_status": "ended", "transcript": t_text, "recording_url": r_url, "call_analysis": {"call_summary": s_text}}},
            {"event": "call_started", "call": {"call_id": ext_id, "call_status": "ongoing"}},
        )
    if platform == "bland":
        return (
            {"call_id": ext_id, "status": "completed", "concatenated_transcript": t_text, "summary": s_text, "recording_url": r_url},
            {"call_id": ext_id, "status": "in_progress", "completed": False},
        )
    if platform == "synthflow":
        return (
            {"call_id": ext_id, "call_status": "completed", "transcript": t_text, "summary": s_text, "recording_url": r_url},
            {"call_id": ext_id, "call_status": "in_progress"},
        )
    if platform == "sarvam":
        return (
            {"event": "call.completed", "data": {"call_id": ext_id, "transcript": t_text, "summary": s_text, "recording_url": r_url}},
            {"event": "call.started", "data": {"call_id": ext_id}},
        )
    if platform == "telnyx":
        return (
            {"data": {"id": f"evt_end_{ext_id}", "event_type": "call.hangup", "payload": {"call_control_id": ext_id, "transcript": t_text, "summary": s_text, "recording_urls": {"mp3": r_url}}}},
            {"data": {"id": f"evt_start_{ext_id}", "event_type": "call.initiated", "payload": {"call_control_id": ext_id}}},
        )
    if platform == "trellus":
        return (
            {"event": "call.completed", "data": {"call_id": ext_id, "transcript": t_text, "summary": s_text, "recording_url": r_url}},
            {"event": "call.started", "data": {"call_id": ext_id}},
        )
    if platform == "ultravox":
        return (
            {"event": "call.ended", "call": {"callId": ext_id, "transcript": t_text, "shortSummary": s_text, "recordingUrl": r_url}},
            {"event": "call.started", "call": {"callId": ext_id}},
        )
    if platform == "voiceflow":
        return (
            {"type": "runtime.call.end", "data": {"sessionID": ext_id, "transcript": t_text, "summary": s_text, "recordingUrl": r_url}},
            {"type": "runtime.call.start", "data": {"sessionID": ext_id}},
        )
    if platform == "smallest_atoms":
        return (
            {"event": "call.ended", "data": {"callId": ext_id, "transcript": t_text, "summary": s_text, "recordingUrl": r_url}},
            {"event": "call.started", "data": {"callId": ext_id}},
        )
    if platform == "bolna":
        return (
            {"id": ext_id, "status": "completed", "transcript": t_text, "summary": s_text, "telephony_data": {"recording_url": r_url}},
            {"id": ext_id, "status": "in-progress"},
        )
    if platform == "agentphone":
        return (
            {"event": "call.ended", "data": {"call_id": ext_id, "transcript": t_text, "summary": s_text, "recording_url": r_url}},
            {"event": "call.started", "data": {"call_id": ext_id}},
        )
    if platform == "botpress":
        return (
            {"type": "conversation.ended", "data": {"conversationId": ext_id, "transcript": t_text, "summary": s_text, "recording_url": r_url}},
            {"type": "conversation.started", "data": {"conversationId": ext_id}},
        )
    if platform == "cartesia":
        return (
            {"event": "call.ended", "data": {"call_id": ext_id, "transcript": t_text, "summary": s_text, "recording_url": r_url}},
            {"event": "call.started", "data": {"call_id": ext_id}},
        )
    if platform == "pipecat":
        return (
            {"event_type": "session.ended", "data": {"sessionId": ext_id, "completionStatus": "HTTP_COMPLETED", "transcript": t_text, "summary": s_text, "recording_url": r_url}},
            {"event_type": "session.started", "data": {"sessionId": ext_id}},
        )
    if platform == "deepgram":
        return (
            {"event_type": "session.ended", "request_id": ext_id, "status": "completed", "transcript": t_text, "summary": s_text, "recording_url": r_url},
            {"event_type": "session.started", "request_id": ext_id, "status": "in_progress"},
        )
    if platform == "rasa":
        return (
            {"sender_id": ext_id, "status": "completed", "transcript": t_text, "summary": s_text, "recording_url": r_url},
            {"event": "session_started", "sender_id": ext_id},
        )
    if platform == "dograh":
        return (
            {"workflow_run_id": ext_id, "status": "completed", "transcript": t_text, "summary": s_text, "recording_url": r_url},
            {"event": "workflow_run.started", "workflow_run_id": ext_id, "status": "running"},
        )
    raise ValueError(platform)


@pytest.mark.parametrize("platform,path", CONNECTORS)
def test_out_of_order_lifecycle_preserves_rich_fields(platform: str, path: str):
    ext_id = f"{platform}_ooo_1"
    completed_payload, started_payload = _build_out_of_order_pair(platform, ext_id)

    with TestClient(app) as client:
        for idx, p in enumerate((completed_payload, started_payload), start=10):
            rb = json.dumps(p).encode("utf-8")
            resp = client.post(path, content=rb, headers=_sign_headers(platform, rb, idx))
            assert resp.status_code == 204

    rows = [c for c in get_all_calls() if c["external_id"] == ext_id and c["platform"] == platform]
    assert len(rows) == 1
    row = rows[0]
    assert row["status"] in ("completed", "ended")
    assert row["transcript"] == f"Transcript for {platform}"
    assert row["summary"] == f"Summary for {platform}"
    assert row["recording_url"] == f"https://cdn.example.com/{platform}/{ext_id}.mp3"
