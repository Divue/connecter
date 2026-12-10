import base64
import hashlib
import hmac
import math
import os
import time
from typing import Optional


def _verify_svix_headers(
    raw_body: bytes,
    msg_id: str,
    timestamp: str,
    signature: str,
    secret: str,
    tolerance_seconds: int,
) -> bool:
    if not secret or not msg_id or not timestamp or not signature:
        return False

    try:
        ts_val = float(timestamp.strip())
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
        f"{msg_id.strip()}.{timestamp.strip()}.".encode("utf-8") + raw_body
    )
    expected_b64 = base64.b64encode(
        hmac.new(key_bytes, signed_payload, hashlib.sha256).digest()
    ).decode("utf-8")

    for entry in signature.split():
        parts = entry.split(",", 1)
        if len(parts) == 2 and parts[0] == "v1":
            if hmac.compare_digest(expected_b64, parts[1]):
                return True

    return False


def verify_pipecat_signature(
    raw_body: bytes,
    svix_id: Optional[str] = None,
    svix_timestamp: Optional[str] = None,
    svix_signature: Optional[str] = None,
    webhook_id: Optional[str] = None,
    webhook_timestamp: Optional[str] = None,
    webhook_signature: Optional[str] = None,
    hmac_signature: Optional[str] = None,
    webhook_secret_header: Optional[str] = None,
    authorization: Optional[str] = None,
    secret: Optional[str] = None,
    tolerance_seconds: int = 300,
) -> bool:
    """Verify Pipecat webhook via Svix/Standard Webhooks or HMAC/Bearer fallback."""
    webhook_secret = (
        secret if secret is not None else os.getenv("PIPECAT_WEBHOOK_SECRET", "")
    ).strip()
    if not webhook_secret:
        return False

    # 1a. Primary: Svix headers (svix-id, svix-timestamp, svix-signature)
    if svix_id is not None or svix_timestamp is not None or svix_signature is not None:
        if svix_id is None or svix_timestamp is None or svix_signature is None:
            return False
        return _verify_svix_headers(
            raw_body=raw_body,
            msg_id=svix_id,
            timestamp=svix_timestamp,
            signature=svix_signature,
            secret=webhook_secret,
            tolerance_seconds=tolerance_seconds,
        )

    # 1b. Primary alias: Standard Webhooks headers (webhook-id, webhook-timestamp, webhook-signature)
    if webhook_id is not None or webhook_timestamp is not None or webhook_signature is not None:
        if webhook_id is None or webhook_timestamp is None or webhook_signature is None:
            return False
        return _verify_svix_headers(
            raw_body=raw_body,
            msg_id=webhook_id,
            timestamp=webhook_timestamp,
            signature=webhook_signature,
            secret=webhook_secret,
            tolerance_seconds=tolerance_seconds,
        )

    # 2. Fallback: HMAC-SHA256 hex digest over exact raw body bytes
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

    # 3. Fallback: X-Webhook-Secret / Authorization: Bearer
    if webhook_secret_header is not None:
        return hmac.compare_digest(webhook_secret, webhook_secret_header.strip())

    if authorization is not None:
        auth_val = authorization.strip()
        if auth_val.lower().startswith("bearer "):
            token = auth_val[7:].strip()
            if token:
                return hmac.compare_digest(webhook_secret, token)

    return False
