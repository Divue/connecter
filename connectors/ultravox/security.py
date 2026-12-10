from datetime import datetime, timezone
import hashlib
import hmac
import math
import os
import time
from typing import Optional


def _parse_timestamp_epoch(timestamp: str) -> Optional[float]:
    stripped = timestamp.strip()
    if not stripped:
        return None
    try:
        val = float(stripped)
        if not math.isfinite(val):
            return None
        if val > 1e12:
            val /= 1000.0
        return val
    except ValueError:
        pass
    try:
        iso = stripped[:-1] + "+00:00" if stripped.endswith("Z") else stripped
        dt = datetime.fromisoformat(iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return None


def verify_ultravox_signature(
    raw_body: bytes,
    signature: Optional[str] = None,
    timestamp: Optional[str] = None,
    secret: Optional[str] = None,
    tolerance_seconds: int = 300,
) -> bool:
    """Verify Ultravox HMAC-SHA256 webhook signature (supports timestamp + rotated secrets)."""
    raw_secret = (
        secret if secret is not None else os.getenv("ULTRAVOX_WEBHOOK_SECRET", "")
    )
    if not raw_secret or not signature:
        return False

    secrets = [s.strip() for s in raw_secret.split(",") if s.strip()]
    if not secrets:
        return False

    sig_candidates = [
        part.strip() for part in signature.split(",") if part.strip()
    ]
    if not sig_candidates:
        return False

    if timestamp is not None:
        ts_epoch = _parse_timestamp_epoch(timestamp)
        if ts_epoch is None or abs(time.time() - ts_epoch) > tolerance_seconds:
            return False
        signed_bytes = raw_body + timestamp.strip().encode("utf-8")
    else:
        signed_bytes = raw_body

    for candidate_secret in secrets:
        expected_digest = hmac.new(
            candidate_secret.encode("utf-8"),
            signed_bytes,
            hashlib.sha256,
        ).hexdigest()
        for sig_part in sig_candidates:
            clean_sig = sig_part
            if clean_sig.lower().startswith("sha256="):
                clean_sig = clean_sig[7:].strip()
            if clean_sig and hmac.compare_digest(expected_digest, clean_sig.lower()):
                return True

    return False
