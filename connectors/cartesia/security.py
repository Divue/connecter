import base64
import hashlib
import hmac
import math
import os
import time
from typing import Optional


def _verify_standard_webhooks(
    raw_body: bytes,
    webhook_id: str,
    webhook_timestamp: str,
    webhook_signature: str,
    secret: str,
    tolerance_seconds: int,
) -> bool:
    if not secret or not webhook_id or not webhook_timestamp or not webhook_signature:
        return False

    try:
        ts_val = float(webhook_timestamp.strip())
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
        f"{webhook_id.strip()}.{webhook_timestamp.strip()}.".encode("utf-8") + raw_body
    )
    expected_b64 = base64.b64encode(
        hmac.new(key_bytes, signed_payload, hashlib.sha256).digest()
    ).decode("utf-8")

    for entry in webhook_signature.split():
        parts = entry.split(",", 1)
        if len(parts) == 2 and parts[0] == "v1":
            if hmac.compare_digest(expected_b64, parts[1]):
                return True

    return False


def verify_cartesia_signature(
    raw_body: bytes,
    signature: Optional[str] = None,
    webhook_secret_header: Optional[str] = None,
    webhook_id: Optional[str] = None,
    webhook_timestamp: Optional[str] = None,
    webhook_signature: Optional[str] = None,
    authorization: Optional[str] = None,
    api_key_header: Optional[str] = None,
    secret: Optional[str] = None,
    tolerance_seconds: int = 300,
) -> bool:
    """Verify Cartesia webhook via x-webhook-secret, Standard Webhooks, or HMAC/API-key."""
    raw_secret = (
        secret if secret is not None else os.getenv("CARTESIA_WEBHOOK_SECRET", "")
    )
    webhook_secret = raw_secret.strip()
    if not webhook_secret:
        return False

    # 1. Standard Webhooks headers (webhook-id, webhook-timestamp, webhook-signature)
    if webhook_id is not None or webhook_timestamp is not None or webhook_signature is not None:
        if webhook_id is None or webhook_timestamp is None or webhook_signature is None:
            return False
        return _verify_standard_webhooks(
            raw_body=raw_body,
            webhook_id=webhook_id,
            webhook_timestamp=webhook_timestamp,
            webhook_signature=webhook_signature,
            secret=webhook_secret,
            tolerance_seconds=tolerance_seconds,
        )

    # 2. x-webhook-secret header
    if webhook_secret_header is not None:
        return hmac.compare_digest(webhook_secret, webhook_secret_header.strip())

    # 3. X-Cartesia-Signature / X-Webhook-Signature HMAC-SHA256 hex digest
    if signature is not None:
        clean_sig = signature.strip()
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

    # 4. X-API-Key / Authorization: Bearer fallback
    if api_key_header is not None:
        return hmac.compare_digest(webhook_secret, api_key_header.strip())

    if authorization is not None:
        auth_val = authorization.strip()
        if auth_val.lower().startswith("bearer "):
            token = auth_val[7:].strip()
            if token:
                return hmac.compare_digest(webhook_secret, token)

    return False
