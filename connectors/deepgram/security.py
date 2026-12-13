import base64
import hashlib
import hmac
import os
from typing import Optional


def _safe_compare(a: str, b: str) -> bool:
    try:
        return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))
    except Exception:
        return False


def verify_deepgram_signature(
    raw_body: bytes,
    authorization: Optional[str] = None,
    signature: Optional[str] = None,
    webhook_secret_header: Optional[str] = None,
    dg_token: Optional[str] = None,
    callback_username: Optional[str] = None,
    callback_password: Optional[str] = None,
    webhook_secret: Optional[str] = None,
    api_key_id: Optional[str] = None,
) -> bool:
    """Verify Deepgram callback Basic Auth, dg-token, or HMAC/Bearer fallback."""
    resolved_key_id = (
        api_key_id if api_key_id is not None else os.getenv("DEEPGRAM_API_KEY_ID", "")
    ).strip()
    if dg_token is not None and resolved_key_id:
        if not _safe_compare(dg_token.strip(), resolved_key_id):
            return False

    # 1. Primary: Deepgram Native Callback Basic Auth
    resolved_user = (
        callback_username
        if callback_username is not None
        else os.getenv("DEEPGRAM_CALLBACK_USERNAME", "")
    ).strip()
    resolved_pass = (
        callback_password
        if callback_password is not None
        else os.getenv("DEEPGRAM_CALLBACK_PASSWORD", "")
    ).strip()

    if authorization is not None and authorization.strip().lower().startswith("basic "):
        if not resolved_user or not resolved_pass:
            return False
        b64_part = authorization.strip()[6:].strip()
        if not b64_part:
            return False
        try:
            decoded = base64.b64decode(b64_part, validate=True).decode("utf-8")
        except Exception:
            return False
        if ":" not in decoded:
            return False
        req_user, req_pass = decoded.split(":", 1)
        return _safe_compare(req_user, resolved_user) and _safe_compare(
            req_pass, resolved_pass
        )

    # 2. Secondary: Voice Agent Session Webhook / Internal Pipeline
    resolved_secret = (
        webhook_secret
        if webhook_secret is not None
        else os.getenv("DEEPGRAM_WEBHOOK_SECRET", "")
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

    if authorization is not None and authorization.strip().lower().startswith("bearer "):
        token = authorization.strip()[7:].strip()
        if token:
            return _safe_compare(resolved_secret, token)

    return False
