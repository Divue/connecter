"""End-to-end production fixture replay runner for all 17 Voice AI connectors.

Runs against a live `uvicorn main:app` server using a fresh temporary SQLite
database (by default) or an explicitly provided `--base-url`.
"""

import argparse
import base64
import hashlib
import hmac
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

ROOT_DIR = Path(__file__).resolve().parent.parent
FIXTURES_DIR = ROOT_DIR / "fixtures"

PLATFORM_ROUTES: list[tuple[str, str]] = [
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


def _hmac_hex(raw_body: bytes, secret: str) -> str:
    return hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()


def sign_request(
    platform: str,
    raw_body: bytes,
    env: dict[str, str],
    telnyx_priv: Ed25519PrivateKey,
    event_idx: int,
) -> dict[str, str]:
    ts = str(int(time.time()))
    ts_ms = str(int(time.time() * 1000))

    if platform == "retell":
        key = env["RETELL_API_KEY"]
        digest = hmac.new(
            key.encode("utf-8"),
            raw_body + ts_ms.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        return {"X-Retell-Signature": f"v={ts_ms},d={digest}"}
    if platform == "bland":
        return {"X-Webhook-Signature": _hmac_hex(raw_body, env["BLAND_WEBHOOK_SECRET"])}
    if platform == "synthflow":
        return {"X-Synthflow-Signature": _hmac_hex(raw_body, env["SYNTHFLOW_WEBHOOK_SECRET"])}
    if platform == "sarvam":
        return {"X-Sarvam-Signature": _hmac_hex(raw_body, env["SARVAM_WEBHOOK_SECRET"])}
    if platform == "telnyx":
        signed = f"{ts}|".encode("utf-8") + raw_body
        sig_b64 = base64.b64encode(telnyx_priv.sign(signed)).decode("utf-8")
        return {"telnyx-signature-ed25519": sig_b64, "telnyx-timestamp": ts}
    if platform == "trellus":
        return {"X-Trellus-Signature": _hmac_hex(raw_body, env["TRELLUS_WEBHOOK_SECRET"])}
    if platform == "ultravox":
        secret = env["ULTRAVOX_WEBHOOK_SECRET"].split(",")[0].strip()
        digest = _hmac_hex(raw_body + ts.encode("utf-8"), secret)
        return {
            "X-Ultravox-Webhook-Signature": digest,
            "X-Ultravox-Webhook-Timestamp": ts,
        }
    if platform == "voiceflow":
        sec = env["VOICEFLOW_WEBHOOK_SECRET"]
        key_bytes = base64.b64decode(sec[6:] if sec.startswith("whsec_") else sec)
        svix_id = f"msg_replay_{event_idx}_{time.time_ns()}"
        sig_b64 = base64.b64encode(
            hmac.new(key_bytes, f"{svix_id}.{ts}.".encode("utf-8") + raw_body, hashlib.sha256).digest()
        ).decode("utf-8")
        return {
            "svix-id": svix_id,
            "svix-timestamp": ts,
            "svix-signature": f"v1,{sig_b64}",
        }
    if platform == "smallest_atoms":
        return {"X-Atoms-Signature": _hmac_hex(raw_body, env["SMALLEST_ATOMS_WEBHOOK_SECRET"])}
    if platform == "bolna":
        return {"X-Bolna-Signature": _hmac_hex(raw_body, env["BOLNA_WEBHOOK_SECRET"])}
    if platform == "agentphone":
        return {"X-AgentPhone-Signature": _hmac_hex(raw_body, env["AGENTPHONE_WEBHOOK_SECRET"])}
    if platform == "botpress":
        return {"X-Botpress-Signature": _hmac_hex(raw_body, env["BOTPRESS_WEBHOOK_SECRET"])}
    if platform == "cartesia":
        return {"X-Cartesia-Signature": _hmac_hex(raw_body, env["CARTESIA_WEBHOOK_SECRET"])}
    if platform == "pipecat":
        sec = env["PIPECAT_WEBHOOK_SECRET"]
        key_bytes = base64.b64decode(sec[6:] if sec.startswith("whsec_") else sec)
        svix_id = f"msg_pc_replay_{event_idx}_{time.time_ns()}"
        sig_b64 = base64.b64encode(
            hmac.new(key_bytes, f"{svix_id}.{ts}.".encode("utf-8") + raw_body, hashlib.sha256).digest()
        ).decode("utf-8")
        return {
            "svix-id": svix_id,
            "svix-timestamp": ts,
            "svix-signature": f"v1,{sig_b64}",
        }
    if platform == "deepgram":
        return {"X-Deepgram-Signature": _hmac_hex(raw_body, env["DEEPGRAM_WEBHOOK_SECRET"])}
    if platform == "rasa":
        return {"X-Rasa-Signature": _hmac_hex(raw_body, env["RASA_WEBHOOK_SECRET"])}
    if platform == "dograh":
        return {"X-Dograh-Signature": _hmac_hex(raw_body, env["DOGRAH_WEBHOOK_SECRET"])}
    raise ValueError(f"Unsupported platform: {platform}")


def run_replay(
    base_url: str,
    env: dict[str, str],
    telnyx_priv: Ed25519PrivateKey,
) -> int:
    failures: list[str] = []
    latencies: dict[str, float] = {}

    with httpx.Client(base_url=base_url, timeout=10.0) as client:
        for platform, path in PLATFORM_ROUTES:
            fixture_path = FIXTURES_DIR / f"{platform}.json"
            fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
            events: list[dict[str, Any]] = fixture["events"]

            # 1. Unsigned/tampered request -> must return 401
            first_raw = json.dumps(events[0]).encode("utf-8")
            unauth_resp = client.post(
                path,
                content=first_raw,
                headers={"Content-Type": "application/json"},
            )
            if unauth_resp.status_code != 401:
                failures.append(f"{platform}: unsigned expected 401, got {unauth_resp.status_code}")

            # 2. Replay all lifecycle/post-call events in order -> assert 204 and <500ms
            max_lat_ms = 0.0
            for idx, event_payload in enumerate(events):
                raw_body = json.dumps(event_payload).encode("utf-8")
                headers = {
                    "Content-Type": "application/json",
                    **sign_request(platform, raw_body, env, telnyx_priv, idx),
                }
                t0 = time.perf_counter()
                resp = client.post(path, content=raw_body, headers=headers)
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                max_lat_ms = max(max_lat_ms, elapsed_ms)

                if resp.status_code != 204:
                    failures.append(
                        f"{platform} event[{idx}] expected 204, got {resp.status_code} ({resp.text})"
                    )
                if elapsed_ms >= 500.0:
                    failures.append(
                        f"{platform} event[{idx}] latency {elapsed_ms:.1f}ms >= 500ms"
                    )

            # 3. Replay last event a second time (retry deduplication) -> assert 204
            last_raw = json.dumps(events[-1]).encode("utf-8")
            retry_headers = {
                "Content-Type": "application/json",
                **sign_request(platform, last_raw, env, telnyx_priv, 99),
            }
            retry_resp = client.post(path, content=last_raw, headers=retry_headers)
            if retry_resp.status_code != 204:
                failures.append(f"{platform} retry expected 204, got {retry_resp.status_code}")

            latencies[platform] = max_lat_ms

        # Give BackgroundTasks a brief moment to commit to SQLite
        time.sleep(0.3)
        calls_resp = client.get("/calls")
        if calls_resp.status_code != 200:
            print(f"ERROR: GET /calls returned {calls_resp.status_code}")
            return 1
        rows: list[dict[str, Any]] = calls_resp.json()

    expected_count = len(PLATFORM_ROUTES)
    if len(rows) != expected_count:
        failures.append(f"Expected exactly {expected_count} rows in GET /calls, found {len(rows)}")

    by_platform = {r["platform"]: r for r in rows}

    header = (
        f"{'platform':14s} | {'external_id':22s} | {'status':10s} | "
        f"{'duration_s':10s} | {'tx_len':6s} | {'sum':3s} | {'rec':3s} | "
        f"{'meta':4s} | {'lat_ms':7s} | RESULT"
    )
    print("\n" + header)
    print("-" * len(header))

    for platform, _ in PLATFORM_ROUTES:
        row = by_platform.get(platform)
        if not row:
            failures.append(f"Missing row for platform={platform}")
            print(f"{platform:14s} | {'MISSING':22s} | {'-':10s} | {'-':10s} | {'0':6s} | {'NO':3s} | {'NO':3s} | {'0':4s} | {'-':7s} | FAIL")
            continue

        ext_id = row.get("external_id") or ""
        status = row.get("status") or ""
        dur_s = row.get("duration_seconds")
        transcript = row.get("transcript") or ""
        summary = row.get("summary") or ""
        rec_url = row.get("recording_url") or ""
        started_at = row.get("started_at") or ""
        raw_meta = row.get("raw_metadata") or {}

        checks_ok = all([
            bool(ext_id),
            row.get("platform") == platform,
            bool(status) and status != "unknown",
            bool(transcript),
            bool(summary),
            bool(rec_url),
            isinstance(dur_s, (int, float)) and dur_s > 0,
            bool(started_at),
            isinstance(raw_meta, dict) and len(raw_meta) > 0,
        ])
        if not checks_ok:
            failures.append(
                f"{platform} incomplete row: ext_id={ext_id!r}, status={status!r}, "
                f"dur_s={dur_s!r}, tx={bool(transcript)}, sum={bool(summary)}, "
                f"rec={bool(rec_url)}, started={bool(started_at)}, meta={len(raw_meta)}"
            )

        result_str = "PASS" if checks_ok else "FAIL"
        print(
            f"{platform:14s} | {ext_id[:22]:22s} | {status[:10]:10s} | "
            f"{str(dur_s):10s} | {len(transcript):6d} | "
            f"{'YES' if summary else 'NO':3s} | {'YES' if rec_url else 'NO':3s} | "
            f"{len(raw_meta):4d} | {latencies.get(platform, 0.0):7.1f} | {result_str}"
        )

    if failures:
        print("\nFAILURES:")
        for f in failures:
            print(f"  - {f}")
        return 1

    print(f"\nALL {expected_count}/{expected_count} CONNECTORS PASSED END-TO-END PRODUCTION REPLAY!")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Replay production fixtures against live server")
    parser.add_argument("--base-url", default=None, help="Existing server URL (spawns temp uvicorn if omitted)")
    parser.add_argument("--port", type=int, default=8092)
    args = parser.parse_args()

    priv = Ed25519PrivateKey.generate()
    pub_b64 = base64.b64encode(
        priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ).decode("utf-8")
    svix_secret = "whsec_" + base64.b64encode(b"replay_svix_secret_32_bytes_key!").decode("utf-8")

    env = os.environ.copy()
    env.update({
        "RETELL_API_KEY": "replay_retell_key",
        "BLAND_WEBHOOK_SECRET": "replay_hmac_secret",
        "SYNTHFLOW_WEBHOOK_SECRET": "replay_hmac_secret",
        "SARVAM_WEBHOOK_SECRET": "replay_hmac_secret",
        "TELNYX_PUBLIC_KEY": pub_b64,
        "TELNYX_WEBHOOK_SECRET": "replay_hmac_secret",
        "TRELLUS_WEBHOOK_SECRET": "replay_hmac_secret",
        "ULTRAVOX_WEBHOOK_SECRET": "replay_hmac_secret,replay_hmac_old",
        "VOICEFLOW_WEBHOOK_SECRET": svix_secret,
        "SMALLEST_ATOMS_WEBHOOK_SECRET": "replay_hmac_secret",
        "BOLNA_WEBHOOK_SECRET": "replay_hmac_secret",
        "AGENTPHONE_WEBHOOK_SECRET": "replay_hmac_secret",
        "BOTPRESS_WEBHOOK_SECRET": "replay_hmac_secret",
        "CARTESIA_WEBHOOK_SECRET": "replay_hmac_secret",
        "PIPECAT_WEBHOOK_SECRET": svix_secret,
        "DEEPGRAM_WEBHOOK_SECRET": "replay_hmac_secret",
        "RASA_WEBHOOK_SECRET": "replay_hmac_secret",
        "DOGRAH_WEBHOOK_SECRET": "replay_hmac_secret",
    })

    if args.base_url:
        return run_replay(args.base_url, env, priv)

    with tempfile.TemporaryDirectory() as tmpdir:
        env["DATABASE_PATH"] = os.path.join(tmpdir, "replay_calls.db")
        proc = subprocess.Popen(
            [
                str(ROOT_DIR / "venv" / "bin" / "uvicorn"),
                "main:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(args.port),
                "--log-level",
                "warning",
            ],
            cwd=str(ROOT_DIR),
            env=env,
        )
        base_url = f"http://127.0.0.1:{args.port}"
        try:
            for _ in range(30):
                try:
                    if httpx.get(f"{base_url}/calls", timeout=1.0).status_code == 200:
                        break
                except Exception:
                    time.sleep(0.2)
            return run_replay(base_url, env, priv)
        finally:
            proc.terminate()
            proc.wait(timeout=5)


if __name__ == "__main__":
    sys.exit(main())
