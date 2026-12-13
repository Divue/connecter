import hashlib
import hmac
import os
from typing import Optional


def _safe_compare(a: str, b: str) -> bool:
    try:
        return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))
    except Exception:
        return False


def verify_dograh_signature(
    raw_body: bytes,
    signature: Optional[str] = None,
    webhook_secret_header: Optional[str] = None,
    api_key_header: Optional[str] = None,
    authorization: Optional[str] = None,
    webhook_secret: Optional[str] = None,
) -> bool:
    """Verify Dograh webhook HMAC-SHA256 signature or Webhook Node auth headers."""
    resolved_secret = (
        webhook_secret
        if webhook_secret is not None
        else os.getenv("DOGRAH_WEBHOOK_SECRET", "")
    ).strip()
    if not resolved_secret:
        return False

    if signature is not None:
        clean_sig = signature.strip()
        if clean_sig.lower().startswith("sha256="):
            clean_sig = clean_sig[7:].strip()
        if not clean_sig:
            return False
        expected_digest = hmac.new(
            resolved_secret.encode("utf-8"),
            raw_body,
            hashlib.sha256,
        ).hexdigest()
        return _safe_compare(expected_digest, clean_sig.lower())

    if webhook_secret_header is not None:
        return _safe_compare(resolved_secret, webhook_secret_header.strip())

    if api_key_header is not None:
        return _safe_compare(resolved_secret, api_key_header.strip())

    if authorization is not None and authorization.strip().lower().startswith("bearer "):
        token = authorization.strip()[7:].strip()
        if token:
            return _safe_compare(resolved_secret, token)

    return False
