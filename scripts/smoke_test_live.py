"""Standalone live HTTP smoke test for all 13 Voice AI connector endpoints.

Usage:
    ./venv/bin/python scripts/smoke_test_live.py --base-url http://127.0.0.1:8091
"""

import argparse
import base64
import hashlib
import hmac
import json
import os
import sys
import time
from typing import Any

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


def _hmac_hex(raw_body: bytes, secret: str) -> str:
    return hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()


def build_smoke_cases(
    telnyx_priv_key: Ed25519PrivateKey,
) -> list[tuple[str, str, dict[str, Any], dict[str, str]]]:
    """Return (platform, path, payload, signed_headers) for all 13 connectors."""
    ts = str(int(time.time()))
    ts_ms = str(int(time.time() * 1000))
    run_id = ts_ms

    retell_key = os.getenv("RETELL_API_KEY", "smoke_retell_key")
    bland_sec = os.getenv("BLAND_WEBHOOK_SECRET", "smoke_hmac_secret")
    synth_sec = os.getenv("SYNTHFLOW_WEBHOOK_SECRET", "smoke_hmac_secret")
    sarvam_sec = os.getenv("SARVAM_WEBHOOK_SECRET", "smoke_hmac_secret")
    trellus_sec = os.getenv("TRELLUS_WEBHOOK_SECRET", "smoke_hmac_secret")
    uv_sec = os.getenv("ULTRAVOX_WEBHOOK_SECRET", "smoke_hmac_secret").split(",")[0].strip()
    vf_sec = os.getenv("VOICEFLOW_WEBHOOK_SECRET", "")
    atoms_sec = os.getenv("SMALLEST_ATOMS_WEBHOOK_SECRET", "smoke_hmac_secret")
    bolna_sec = os.getenv("BOLNA_WEBHOOK_SECRET", "smoke_hmac_secret")
    ap_sec = os.getenv("AGENTPHONE_WEBHOOK_SECRET", "smoke_hmac_secret")
    bp_sec = os.getenv("BOTPRESS_WEBHOOK_SECRET", "smoke_hmac_secret")
    cart_sec = os.getenv("CARTESIA_WEBHOOK_SECRET", "smoke_hmac_secret")

    cases: list[tuple[str, str, dict[str, Any], dict[str, str]]] = []

    def add(platform: str, path: str, payload: dict[str, Any], hdr_fn) -> None:
        raw = json.dumps(payload).encode("utf-8")
        cases.append((platform, path, payload, hdr_fn(raw)))

    add(
        "retell",
        "/webhooks/retell",
        {"event": "call_ended", "call": {"call_id": f"smoke_retell_{run_id}", "call_status": "ended"}},
        lambda raw: {"X-Retell-Signature": f"v={ts_ms},d={hmac.new(retell_key.encode(), raw + ts_ms.encode(), hashlib.sha256).hexdigest()}"},
    )
    add(
        "bland",
        "/webhooks/bland",
        {"call_id": f"smoke_bland_{run_id}", "status": "completed"},
        lambda raw: {"X-Webhook-Signature": _hmac_hex(raw, bland_sec)},
    )
    add(
        "synthflow",
        "/webhooks/synthflow",
        {"call_id": f"smoke_synthflow_{run_id}", "call_status": "completed"},
        lambda raw: {"X-Synthflow-Signature": _hmac_hex(raw, synth_sec)},
    )
    add(
        "sarvam",
        "/webhooks/sarvam",
        {"event": "call.completed", "data": {"call_id": f"smoke_sarvam_{run_id}"}},
        lambda raw: {"X-Sarvam-Signature": _hmac_hex(raw, sarvam_sec)},
    )
    add(
        "telnyx",
        "/webhooks/telnyx",
        {"data": {"id": f"evt_smoke_{run_id}", "event_type": "call.hangup", "payload": {"call_control_id": f"smoke_telnyx_{run_id}"}}},
        lambda raw: {
            "telnyx-signature-ed25519": base64.b64encode(
                telnyx_priv_key.sign(f"{ts}.".encode("utf-8") + raw)
            ).decode("utf-8"),
            "telnyx-timestamp": ts,
        },
    )
    add(
        "trellus",
        "/webhooks/trellus",
        {"event": "call.completed", "data": {"call_id": f"smoke_trellus_{run_id}"}},
        lambda raw: {"X-Trellus-Signature": _hmac_hex(raw, trellus_sec)},
    )
    add(
        "ultravox",
        "/webhooks/ultravox",
        {"event": "call.ended", "call": {"callId": f"smoke_ultravox_{run_id}"}},
        lambda raw: {
            "X-Ultravox-Webhook-Signature": _hmac_hex(raw + ts.encode("utf-8"), uv_sec),
            "X-Ultravox-Webhook-Timestamp": ts,
        },
    )

    def _vf_headers(raw: bytes) -> dict[str, str]:
        key_str = vf_sec[6:] if vf_sec.startswith("whsec_") else vf_sec
        key_bytes = base64.b64decode(key_str)
        svix_id = f"msg_smoke_{run_id}"
        sig_b64 = base64.b64encode(
            hmac.new(key_bytes, f"{svix_id}.{ts}.".encode("utf-8") + raw, hashlib.sha256).digest()
        ).decode("utf-8")
        return {"svix-id": svix_id, "svix-timestamp": ts, "svix-signature": f"v1,{sig_b64}"}

    add(
        "voiceflow",
        "/webhooks/voiceflow",
        {"type": "runtime.call.end", "data": {"sessionID": f"smoke_voiceflow_{run_id}"}},
        _vf_headers,
    )
    add(
        "smallest_atoms",
        "/webhooks/smallest-atoms",
        {"event": "call.ended", "data": {"callId": f"smoke_smallest_atoms_{run_id}"}},
        lambda raw: {"X-Atoms-Signature": _hmac_hex(raw, atoms_sec)},
    )
    add(
        "bolna",
        "/webhooks/bolna",
        {"id": f"smoke_bolna_{run_id}", "status": "completed"},
        lambda raw: {"X-Bolna-Signature": _hmac_hex(raw, bolna_sec)},
    )
    add(
        "agentphone",
        "/webhooks/agentphone",
        {"event": "call.ended", "data": {"call_id": f"smoke_agentphone_{run_id}"}},
        lambda raw: {"X-AgentPhone-Signature": _hmac_hex(raw, ap_sec)},
    )
    add(
        "botpress",
        "/webhooks/botpress",
        {"type": "conversation.ended", "data": {"conversationId": f"smoke_botpress_{run_id}"}},
        lambda raw: {"X-Botpress-Signature": _hmac_hex(raw, bp_sec)},
    )
    add(
        "cartesia",
        "/webhooks/cartesia",
        {"event": "call.ended", "data": {"call_id": f"smoke_cartesia_{run_id}"}},
        lambda raw: {"X-Cartesia-Signature": _hmac_hex(raw, cart_sec)},
    )

    return cases


def main() -> int:
    parser = argparse.ArgumentParser(description="Live HTTP smoke test for all 13 connectors")
    parser.add_argument("--base-url", default="http://127.0.0.1:8091")
    args = parser.parse_args()

    # If TELNYX_PRIVATE_KEY_B64 is not set, generate an ephemeral keypair (for isolated smoke runs)
    priv_b64 = os.getenv("SMOKE_TELNYX_PRIV_B64")
    if priv_b64:
        telnyx_priv = Ed25519PrivateKey.from_private_bytes(base64.b64decode(priv_b64))
    else:
        telnyx_priv = Ed25519PrivateKey.generate()

    cases = build_smoke_cases(telnyx_priv)
    failures: list[str] = []

    with httpx.Client(base_url=args.base_url, timeout=10.0) as client:
        for platform, path, payload, headers in cases:
            raw_body = json.dumps(payload).encode("utf-8")

            r_unauth = client.post(path, content=raw_body, headers={"Content-Type": "application/json"})
            if r_unauth.status_code != 401:
                failures.append(f"{platform} unsigned expected 401, got {r_unauth.status_code}")

            signed_headers = {"Content-Type": "application/json", **headers}
            r_ok = client.post(path, content=raw_body, headers=signed_headers)
            if r_ok.status_code != 204:
                failures.append(f"{platform} signed expected 204, got {r_ok.status_code}")

            print(f"[SMOKE] {platform:15s} {path:26s} -> unsigned={r_unauth.status_code}, signed={r_ok.status_code}")

        # Give BackgroundTasks a brief moment to flush SQLite writes
        time.sleep(0.3)
        calls_resp = client.get("/calls")
        if calls_resp.status_code != 200:
            failures.append(f"GET /calls expected 200, got {calls_resp.status_code}")
            persisted_platforms = set()
        else:
            persisted_platforms = {row.get("platform") for row in calls_resp.json()}

    expected_platforms = {c[0] for c in cases}
    missing = sorted(expected_platforms - persisted_platforms)
    if missing:
        failures.append(f"Missing persisted platforms in GET /calls: {missing}")

    print(f"\nPersisted platforms ({len(persisted_platforms)}): {sorted(persisted_platforms)}")
    if failures:
        print("SMOKE TEST FAILURES:", failures)
        return 1
    print("ALL 13 CONNECTORS PASSED LIVE SMOKE TEST!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
