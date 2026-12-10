import base64
import hashlib
import hmac
import math
import os
import time
from typing import Optional


def _verify_svix(
    raw_body: bytes,
    svix_id: str,
    svix_timestamp: str,
    svix_signature: str,
    secret: str,
    tolerance_seconds: int,
) -> bool:
    if not secret or not svix_id or not svix_timestamp or not svix_signature:
        return False

    try:
        ts_val = float(svix_timestamp.strip())
    except ValueError:
        return False

    if not math.isfinite(ts_val) or abs(time.time() - ts_val) > tolerance_seconds:
        return False

    key_str = secret.strip()
    if key_str.startswith("whsec_"):
        key_str = key_str[6:]

    try:
        key_bytes = base64.b64decode(key_str, validate=True)
    except Exception:
        return False

    signed_payload = (
        f"{svix_id.strip()}.{svix_timestamp.strip()}.".encode("utf-8") + raw_body
    )
    expected_b64 = base64.b64encode(
        hmac.new(key_bytes, signed_payload, hashlib.sha256).digest()
    ).decode("utf-8")

    for entry in svix_signature.split():
        parts = entry.split(",", 1)
        if len(parts) == 2 and parts[0] == "v1":
            if hmac.compare_digest(expected_b64, parts[1]):
                return True

    return False


def verify_voiceflow_signature(
    raw_body: bytes,
    svix_id: Optional[str] = None,
    svix_timestamp: Optional[str] = None,
    svix_signature: Optional[str] = None,
    hmac_signature: Optional[str] = None,
    secret: Optional[str] = None,
    tolerance_seconds: int = 300,
) -> bool:
    """Verify Voiceflow webhook authenticity via Svix (primary) or HMAC-SHA256 fallback."""
    webhook_secret = (
        secret if secret is not None else os.getenv("VOICEFLOW_WEBHOOK_SECRET", "")
    ).strip()
    if not webhook_secret:
        return False

    if svix_id is not None or svix_timestamp is not None or svix_signature is not None:
        if svix_id is None or svix_timestamp is None or svix_signature is None:
            return False
        return _verify_svix(
            raw_body=raw_body,
            svix_id=svix_id,
            svix_timestamp=svix_timestamp,
            svix_signature=svix_signature,
            secret=webhook_secret,
            tolerance_seconds=tolerance_seconds,
        )

    if hmac_signature is not None:
        clean_sig = hmac_signature.strip()
        if clean_sig.lower().startswith("sha256="):
            clean_sig = clean_sig[7:].strip()
        if not clean_sig:
            return False
        expected_digest = hmac.new(
            webhook_secret.encode("utf-8"),
            raw_body,
            hashlib.sha256,
        ).hexdigest()
        return hmac.compare_digest(expected_digest, clean_sig.lower())

    return False
