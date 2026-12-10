import hashlib
import hmac
import os
from typing import Optional


def verify_synthflow_signature(
    raw_body: bytes,
    signature: Optional[str],
    secret: Optional[str] = None,
) -> bool:
    """Verify Synthflow's HMAC-SHA256 webhook signature over exact raw body bytes."""
    webhook_secret = (
        secret if secret is not None else os.getenv("SYNTHFLOW_WEBHOOK_SECRET", "")
    ).strip()
    if not webhook_secret or not signature:
        return False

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
