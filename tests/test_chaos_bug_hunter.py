import base64
import hashlib
import hmac
import json
import time
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient

from connectors.retell.normalizer import normalize_retell_call
from core.database import get_all_calls
from main import app
from tests.test_all_connectors_edge_cases import (
    CONNECTORS,
    _HMAC_SECRET,
    _RETELL_KEY,
    _SVIX_RAW,
    _SVIX_SECRET,
    _sign_headers,
)

_TELNYX_PRIV = Ed25519PrivateKey.generate()
_TELNYX_PUB = base64.b64encode(
    _TELNYX_PRIV.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
).decode()


def _sign(platform: str, raw_body: bytes, idx: int = 1) -> dict[str, str]:
    if platform == "telnyx":
        ts = str(int(time.time()))
        sig = base64.b64encode(_TELNYX_PRIV.sign(f"{ts}|".encode() + raw_body)).decode()
        return {"telnyx-signature-ed25519": sig, "telnyx-timestamp": ts}
    return _sign_headers(platform, raw_body, msg_idx=idx)


@pytest.fixture(autouse=True)
def _chaos_env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("RETELL_API_KEY", _RETELL_KEY)
    monkeypatch.setenv("BLAND_WEBHOOK_SECRET", _HMAC_SECRET)
    monkeypatch.setenv("SYNTHFLOW_WEBHOOK_SECRET", _HMAC_SECRET)
    monkeypatch.setenv("SARVAM_WEBHOOK_SECRET", _HMAC_SECRET)
    monkeypatch.setenv("TELNYX_PUBLIC_KEY", _TELNYX_PUB)
    monkeypatch.setenv("TELNYX_WEBHOOK_SECRET", _HMAC_SECRET)
    monkeypatch.setenv("TRELLUS_WEBHOOK_SECRET", _HMAC_SECRET)
    monkeypatch.setenv("ULTRAVOX_WEBHOOK_SECRET", _HMAC_SECRET)
    monkeypatch.setenv("VOICEFLOW_WEBHOOK_SECRET", _SVIX_SECRET)
    monkeypatch.setenv("SMALLEST_ATOMS_WEBHOOK_SECRET", _HMAC_SECRET)
    monkeypatch.setenv("BOLNA_WEBHOOK_SECRET", _HMAC_SECRET)
    monkeypatch.setenv("BOLNA_ALLOW_UNSIGNED", "false")
    monkeypatch.setenv("AGENTPHONE_WEBHOOK_SECRET", _HMAC_SECRET)
    monkeypatch.setenv("BOTPRESS_WEBHOOK_SECRET", _HMAC_SECRET)
    monkeypatch.setenv("CARTESIA_WEBHOOK_SECRET", _HMAC_SECRET)
    monkeypatch.setenv("PIPECAT_WEBHOOK_SECRET", _SVIX_SECRET)
    monkeypatch.setenv("DEEPGRAM_WEBHOOK_SECRET", _HMAC_SECRET)
    monkeypatch.setenv("RASA_WEBHOOK_SECRET", _HMAC_SECRET)
    monkeypatch.setenv("DOGRAH_WEBHOOK_SECRET", _HMAC_SECRET)


# 1. Nested Type Confusion (All 14 endpoints)
@pytest.mark.parametrize("platform,path", CONNECTORS)
def test_chaos_nested_type_confusion(platform: str, path: str):
    payloads = [
        {
            "call": ["list"],
            "data": 123,
            "metadata": True,
            "analysis": "bad",
            "call_analysis": 42,
            "callData": ["bad"],
            "telephony_data": "bad",
            "extracted_data": 0,
            "recording": ["bad"],
            "recording_urls": "bad",
            "tags": ["bad"],
            "variables": "bad",
        },
        {
            "event": ["call_ended"],
            "event_type": {"a": 1},
            "type": 123,
            "status": ["completed"],
            "call_status": {"x": 1},
            "call_id": True,
            "id": ["bad"],
            "session_id": {"x": 1},
        },
        {
            "call_id": f"chaos_bool_{platform}",
            "duration": True,
            "duration_ms": False,
            "duration_seconds": True,
            "start_time": True,
            "end_time": False,
        },
    ]
    with TestClient(app) as client:
        for i, p in enumerate(payloads):
            rb = json.dumps(p).encode()
            resp = client.post(path, content=rb, headers=_sign(platform, rb, idx=i + 1))
            assert resp.status_code in (204, 400)

    # Booleans MUST NOT become 1.0 / 0.0 seconds or epoch 1/0
    rows = [c for c in get_all_calls() if c["external_id"] == f"chaos_bool_{platform}"]
    for row in rows:
        assert row["duration_seconds"] is None
        assert row["duration_ms"] is None
        assert row["started_at"] is None
        assert row["ended_at"] is None


# 2. Malformed Auth Header Fuzzing (All 14 endpoints)
@pytest.mark.parametrize("platform,path", CONNECTORS)
@pytest.mark.parametrize(
    "bad_headers",
    [
        {"X-Webhook-Signature": "sig_🔥_\x00", "X-Retell-Signature": "sig_🔥_\x00"},
        {"svix-id": "m1", "svix-timestamp": "not_a_num", "svix-signature": "v1"},
        {"svix-id": "m1", "svix-timestamp": str(int(time.time())), "svix-signature": "v1,!!!bad_b64!!!"},
        {"telnyx-signature-ed25519": "not_valid_base64!!!", "telnyx-timestamp": "abc"},
        {"telnyx-signature-ed25519": base64.b64encode(b"short").decode(), "telnyx-timestamp": str(int(time.time()))},
        {"X-Ultravox-Webhook-Signature": "abc", "X-Ultravox-Webhook-Timestamp": "2026-99-99T99:99:99Z"},
        {"Authorization": "Bearer   "},
        {"Authorization": "Basic dXNlcjpwYXNz"},
    ],
)
def test_chaos_malformed_auth_headers_return_401(
    platform: str, path: str, bad_headers: dict[str, str]
):
    rb = b'{"call_id": "fuzz_1"}'
    # Note: httpx/TestClient rejects control chars like \x00 in HTTP headers at client side if invalid,
    # so skip client-side illegal header construction if httpx raises ValueError, otherwise assert 401.
    try:
        with TestClient(app) as client:
            resp = client.post(path, content=rb, headers=bad_headers)
            assert resp.status_code == 401
    except UnicodeEncodeError:
        pytest.skip("Client transport rejects non-ASCII HTTP header value")
    except Exception as exc:
        if "Illegal header value" in str(exc) or "Invalid non-printable ASCII" in str(exc):
            pytest.skip("Client transport rejects raw NUL in HTTP header")
        raise


# 3. JSON NaN / Infinity Serialization Bomb (All 14 endpoints + GET /calls)
@pytest.mark.parametrize("platform,path", CONNECTORS)
def test_chaos_nan_infinity_json_bomb(platform: str, path: str):
    ext_id = f"chaos_nan_{platform}"
    # Raw non-standard JSON with NaN and Infinity inside metadata/cost
    raw_body = (
        f'{{"call_id": "{ext_id}", "callId": "{ext_id}", "id": "{ext_id}", '
        f'"sessionId": "{ext_id}", "sessionID": "{ext_id}", "conversationId": "{ext_id}", '
        f'"call_control_id": "{ext_id}", "status": "completed", '
        f'"metadata": {{"score": NaN, "cost": Infinity}}, '
        f'"metrics": {{"latency": -Infinity}}, '
        f'"data": {{"call_id": "{ext_id}", "sessionId": "{ext_id}", "conversationId": "{ext_id}", "call_control_id": "{ext_id}", "metadata": {{"score": NaN}}, "metrics": {{"x": Infinity}}}}, '
        f'"call": {{"call_id": "{ext_id}", "callId": "{ext_id}", "metadata": {{"score": NaN}}}}}}'
    ).encode("utf-8")

    with TestClient(app) as client:
        resp = client.post(path, content=raw_body, headers=_sign(platform, raw_body, idx=77))
        assert resp.status_code in (204, 400)
        # GET /calls MUST ALWAYS return valid 200 JSON (never ValueError: Out of range float)
        calls_resp = client.get("/calls")
        assert calls_resp.status_code == 200
        assert isinstance(calls_resp.json(), list)


# 4. Whitespace Split-Brain Dedup & Case-Insensitive Terminal Status Protection
def test_chaos_whitespace_split_brain_and_uppercase_terminal_status():
    with TestClient(app) as client:
        p1 = {"call_id": "split_1", "status": "COMPLETED", "concatenated_transcript": "Done"}
        p2 = {"call_id": "  split_1  ", "status": "in_progress", "completed": False}
        for p in (p1, p2):
            rb = json.dumps(p).encode()
            assert client.post("/webhooks/bland", content=rb, headers=_sign("bland", rb)).status_code == 204

    rows = [c for c in get_all_calls() if c["external_id"].strip() == "split_1"]
    assert len(rows) == 1
    assert rows[0]["external_id"] == "split_1"
    assert rows[0]["status"].lower() == "completed"


# 5. SQL Injection, Null Bytes, & Extreme Payloads
def test_chaos_sql_injection_null_bytes_and_huge_payload():
    sqli_id = "'; DROP TABLE calls; --"
    huge_tx = ("नमस्ते 🚀 " * 3000) + "\x00END"
    payload = {
        "call_id": sqli_id,
        "status": "completed",
        "concatenated_transcript": huge_tx,
    }
    rb = json.dumps(payload).encode("utf-8")
    with TestClient(app) as client:
        assert client.post("/webhooks/bland", content=rb, headers=_sign("bland", rb)).status_code == 204
        calls_resp = client.get("/calls")
        assert calls_resp.status_code == 200
        rows = [c for c in calls_resp.json() if c["external_id"] == sqli_id]
        assert len(rows) == 1
        assert "नमस्ते" in rows[0]["transcript"]


# 6. URL Validation & Retell Secret Leak Edge Cases
def test_chaos_url_validation_and_retell_secret_case():
    # Uppercase HTTPS scheme -> accepted
    r_upper = normalize_retell_call({"call_id": "u1", "recording_url": "HTTPS://example.com/call.mp3"})
    assert r_upper.recording_url == "HTTPS://example.com/call.mp3"

    # No host ("https://"), control chars/newlines, ftp:// -> None
    for bad_url in (
        "https://",
        "http://",
        "https://example.com/a.mp3\r\nX-Injected: 1",
        "https://example.com/a.mp3\nEvil",
        "ftp://example.com/a.mp3",
    ):
        r_bad = normalize_retell_call({"call_id": "u2", "recording_url": bad_url})
        assert r_bad.recording_url is None, f"Failed to reject {bad_url!r}"

    # Retell access_token / ACCESS_TOKEN stripped recursively
    r_sec = normalize_retell_call({
        "call_id": "u3",
        "access_token": "leak1",
        "ACCESS_TOKEN": "leak2",
        "metadata": {"access_token": "leak3", "ACCESS_TOKEN": "leak4", "ok": 1},
        "retell_llm_dynamic_variables": {"ACCESS_TOKEN": "leak5"},
    })
    dumped = json.dumps(r_sec.raw_metadata)
    for leak in ("leak1", "leak2", "leak3", "leak4", "leak5"):
        assert leak not in dumped


# 7. Pipecat OTLP Chaos
def test_chaos_pipecat_otlp_malformed_and_multi_conv():
    with TestClient(app) as client:
        malformed_batches = [
            {"resourceSpans": None},
            {"resourceSpans": ["bad", {"scopeSpans": "bad"}]},
            {
                "resourceSpans": [
                    {
                        "scopeSpans": [
                            {
                                "spans": [
                                    {
                                        "traceId": "t1",
                                        "startTimeUnixNano": "bad",
                                        "endTimeUnixNano": -5,
                                        "attributes": [
                                            None,
                                            "bad",
                                            {"key": "conversation_id", "value": "not_dict"},
                                        ],
                                    }
                                ]
                            }
                        ]
                    }
                ]
            },
        ]
        for idx, p in enumerate(malformed_batches):
            rb = json.dumps(p).encode()
            assert (
                client.post(
                    "/webhooks/pipecat/traces",
                    content=rb,
                    headers=_sign("pipecat", rb, idx=idx + 10),
                ).status_code
                == 204
            )

        # Multi-conversation batch -> 2 distinct rows
        multi = {
            "resourceSpans": [
                {
                    "scopeSpans": [
                        {
                            "spans": [
                                {
                                    "traceId": "tr_a",
                                    "startTimeUnixNano": "1765368000000000000",
                                    "endTimeUnixNano": "1765368010000000000",
                                    "attributes": [
                                        {"key": "conversation_id", "value": {"stringValue": "otlp_multi_1"}},
                                        {"key": "gen_ai.prompt", "value": {"stringValue": "Hi 1"}},
                                    ],
                                },
                                {
                                    "traceId": "tr_b",
                                    "startTimeUnixNano": "1765368000000000000",
                                    "endTimeUnixNano": "1765368020000000000",
                                    "attributes": [
                                        {"key": "conversation_id", "value": {"stringValue": "otlp_multi_2"}},
                                        {"key": "gen_ai.prompt", "value": {"stringValue": "Hi 2"}},
                                    ],
                                },
                            ]
                        }
                    ]
                }
            ]
        }
        rb_multi = json.dumps(multi).encode()
        assert (
            client.post(
                "/webhooks/pipecat/traces",
                content=rb_multi,
                headers=_sign("pipecat", rb_multi, idx=99),
            ).status_code
            == 204
        )

    by_id = {c["external_id"]: c for c in get_all_calls()}
    assert by_id["otlp_multi_1"]["duration_seconds"] == 10.0
    assert by_id["otlp_multi_2"]["duration_seconds"] == 20.0


# 8. Ultravox Auto-Hydration Failure Chaos
def test_chaos_ultravox_hydration_bad_responses(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("ULTRAVOX_API_KEY", "uv_key_chaos")
    orig_async_client = httpx.AsyncClient

    # 8a. 200 OK with invalid JSON
    t1 = httpx.MockTransport(lambda req: httpx.Response(200, content=b"not json"))
    monkeypatch.setattr(httpx, "AsyncClient", lambda *a, **kw: orig_async_client(*a, transport=t1, **kw))
    evt1 = {"event": "call.ended", "call": {"callId": "uv_chaos_badjson", "shortSummary": "Saved 1"}}
    rb1 = json.dumps(evt1).encode()
    with TestClient(app) as client:
        assert client.post("/webhooks/ultravox", content=rb1, headers=_sign("ultravox", rb1)).status_code == 204

    # 8b. 200 OK with {"results": "not_a_list"}
    t2 = httpx.MockTransport(lambda req: httpx.Response(200, json={"results": "not_a_list"}))
    monkeypatch.setattr(httpx, "AsyncClient", lambda *a, **kw: orig_async_client(*a, transport=t2, **kw))
    evt2 = {"event": "call.ended", "call": {"callId": "uv_chaos_badlist", "shortSummary": "Saved 2"}}
    rb2 = json.dumps(evt2).encode()
    with TestClient(app) as client:
        assert client.post("/webhooks/ultravox", content=rb2, headers=_sign("ultravox", rb2)).status_code == 204

    by_id = {c["external_id"]: c for c in get_all_calls()}
    assert by_id["uv_chaos_badjson"]["summary"] == "Saved 1"
    assert by_id["uv_chaos_badlist"]["summary"] == "Saved 2"
