import os
from typing import Optional

from retell import Retell


def verify_retell_signature(
    raw_body: bytes,
    signature: Optional[str],
    api_key: Optional[str] = None,
) -> bool:
    """Verify Retell's X-Retell-Signature header over the exact raw request body."""
    key = (api_key if api_key is not None else os.getenv("RETELL_API_KEY", "")).strip()
    if not key or not signature:
        return False

    try:
        body_str = raw_body.decode("utf-8")
        client = Retell(api_key=key)
        return bool(client.verify(body_str, api_key=key, signature=signature))
    except Exception:
        return False
