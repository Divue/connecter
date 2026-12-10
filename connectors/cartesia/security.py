import hashlib
import hmac
import os
from typing import Optional


def verify_cartesia_signature(
    raw_body: bytes,
    signature: Optional[str] = None,
    authorization: Optional[str] = None,
    api_key_header: Optional[str] = None,
    secret: Optional[str] = None,
) -> bool:
    """Verify Cartesia webhook HMAC-SHA256 signature or API-key/Bearer fallback."""
    webhook_secret = (
        secret if secret is not None else os.getenv("CARTESIA_WEBHOOK_SECRET", "")
    )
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
        return hmac.compare_digest(expected_digest, clean_sig.lower())

    if api_key_header is not None:
        return hmac.compare_digest(webhook_secret, api_key_header.strip())

    if authorization is not None:
        auth_val = authorization.strip()
        if auth_val.lower().startswith("bearer "):
            token = auth_val[7:].strip()
            if token:
                return hmac.compare_digest(webhook_secret, token)

    return False
