import base64
import hashlib
import hmac
import math
import os
import time
from typing import Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def _verify_ed25519(
    raw_body: bytes,
    signature_b64: str,
    timestamp: str,
    public_key_b64: str,
    tolerance_seconds: int,
) -> bool:
    if not public_key_b64 or not signature_b64 or not timestamp:
        return False

    try:
        ts_val = float(timestamp.strip())
    except ValueError:
        return False

    if not math.isfinite(ts_val) or abs(time.time() - ts_val) > tolerance_seconds:
        return False

    try:
        pub_bytes = base64.b64decode(public_key_b64.strip(), validate=True)
        sig_bytes = base64.b64decode(signature_b64.strip(), validate=True)
        pub_key = Ed25519PublicKey.from_public_bytes(pub_bytes)
        signed_payload = f"{timestamp.strip()}|".encode("utf-8") + raw_body
        pub_key.verify(sig_bytes, signed_payload)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False
    except Exception:
        return False


def verify_telnyx_signature(
    raw_body: bytes,
    ed25519_signature: Optional[str] = None,
    timestamp: Optional[str] = None,
    hmac_signature: Optional[str] = None,
    public_key: Optional[str] = None,
    webhook_secret: Optional[str] = None,
    tolerance_seconds: int = 300,
) -> bool:
    """Verify Telnyx webhook authenticity via Ed25519 (primary) or HMAC-SHA256 fallback."""
    if ed25519_signature is not None or timestamp is not None:
        if ed25519_signature is None or timestamp is None:
            return False
        pub_key_b64 = (
            public_key
            if public_key is not None
            else os.getenv("TELNYX_PUBLIC_KEY", "")
        ).strip()
        return _verify_ed25519(
            raw_body=raw_body,
            signature_b64=ed25519_signature,
            timestamp=timestamp,
            public_key_b64=pub_key_b64,
            tolerance_seconds=tolerance_seconds,
        )

    if hmac_signature is not None:
        secret = (
            webhook_secret
            if webhook_secret is not None
            else os.getenv("TELNYX_WEBHOOK_SECRET", "")
        ).strip()
        if not secret:
            return False
        clean_sig = hmac_signature.strip()
        if clean_sig.lower().startswith("sha256="):
            clean_sig = clean_sig[7:].strip()
        if not clean_sig:
            return False
        expected_digest = hmac.new(
            secret.encode("utf-8"),
            raw_body,
            hashlib.sha256,
        ).hexdigest()
        return hmac.compare_digest(expected_digest, clean_sig.lower())

    return False
