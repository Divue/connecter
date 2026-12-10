import hashlib
import hmac
import os
from typing import Optional


def verify_bland_signature(
    raw_body: bytes,
    signature: Optional[str],
    secret: Optional[str] = None,
) -> bool:
    """Verify Bland AI's X-Webhook-Signature header (HMAC-SHA256 lowercase hex digest)."""
    webhook_secret = (
        secret if secret is not None else os.getenv("BLAND_WEBHOOK_SECRET", "")
    ).strip()
    if not webhook_secret or not signature:
        return False

    expected_digest = hmac.new(
        webhook_secret.encode("utf-8"),
        raw_body,
        hashlib.sha256,
    ).hexdigest()

    return hmac.compare_digest(expected_digest, signature.strip().lower())
