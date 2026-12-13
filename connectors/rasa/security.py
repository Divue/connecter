import hashlib
import hmac
import os
from typing import Optional


def _safe_compare(a: str, b: str) -> bool:
    try:
        return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))
    except Exception:
        return False


def verify_rasa_signature(
    raw_body: bytes,
    signature: Optional[str] = None,
    webhook_secret_header: Optional[str] = None,
    rasa_token_header: Optional[str] = None,
    authorization: Optional[str] = None,
    query_token: Optional[str] = None,
    secret: Optional[str] = None,
) -> bool:
    """Verify Rasa webhook HMAC-SHA256 signature, header tokens, or ?token= auth."""
    webhook_secret = (
        secret if secret is not None else os.getenv("RASA_WEBHOOK_SECRET", "")
    ).strip()
    if not webhook_secret:
        return False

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
        return _safe_compare(expected_digest, clean_sig.lower())

    if webhook_secret_header is not None:
        return _safe_compare(webhook_secret, webhook_secret_header.strip())

    if rasa_token_header is not None:
        return _safe_compare(webhook_secret, rasa_token_header.strip())

    if authorization is not None:
        auth_val = authorization.strip()
        if auth_val.lower().startswith("bearer "):
            token = auth_val[7:].strip()
            if token:
                return _safe_compare(webhook_secret, token)

    if query_token is not None and query_token.strip():
        return _safe_compare(webhook_secret, query_token.strip())

    return False
