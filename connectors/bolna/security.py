import hashlib
import hmac
import os
from typing import Optional


def verify_bolna_signature(
    raw_body: bytes,
    signature: Optional[str] = None,
    authorization: Optional[str] = None,
    webhook_secret_header: Optional[str] = None,
    secret: Optional[str] = None,
) -> bool:
    """Verify Bolna webhook HMAC-SHA256 signature or secret token fallback."""
    webhook_secret = (
        secret if secret is not None else os.getenv("BOLNA_WEBHOOK_SECRET", "")
    ).strip()
    if not webhook_secret:
        allow_unsigned = os.getenv("BOLNA_ALLOW_UNSIGNED", "").strip().lower() == "true"
        return allow_unsigned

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

    if webhook_secret_header is not None:
        return hmac.compare_digest(webhook_secret, webhook_secret_header.strip())

    if authorization is not None:
        auth_val = authorization.strip()
        if auth_val.lower().startswith("bearer "):
            token = auth_val[7:].strip()
            if token:
                return hmac.compare_digest(webhook_secret, token)

    return False
