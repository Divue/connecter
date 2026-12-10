import os
from typing import Optional

import httpx

from connectors.telnyx.normalizer import normalize_telnyx_call
from core.database import init_db, upsert_call
from core.models import StandardCall

DEFAULT_TELNYX_BASE_URL = "https://api.telnyx.com/v2"


async def sync_calls(
    api_key: Optional[str] = None,
    base_url: Optional[str] = None,
    page_size: int = 50,
    max_pages: int = 10,
) -> list[StandardCall]:
    """Fetch call records from Telnyx REST API, normalize, and upsert into DB."""
    key = (api_key if api_key is not None else os.getenv("TELNYX_API_KEY", "")).strip()
    if not key:
        raise ValueError("TELNYX_API_KEY is not configured")

    resolved_base_url = (
        base_url
        if base_url is not None
        else os.getenv("TELNYX_BASE_URL", DEFAULT_TELNYX_BASE_URL)
    ).rstrip("/")
    endpoint = f"{resolved_base_url}/calls"

    init_db()
    headers = {"Authorization": f"Bearer {key}"}

    all_calls: list[StandardCall] = []

    async with httpx.AsyncClient(timeout=15.0) as client:
        for page_num in range(1, max_pages + 1):
            params = {"page[number]": page_num, "page[size]": page_size}
            response = await client.get(endpoint, headers=headers, params=params)
            response.raise_for_status()
            body = response.json()

            raw_calls = (
                body.get("data", [])
                if isinstance(body, dict)
                else (body if isinstance(body, list) else [])
            )
            if not raw_calls:
                break

            for raw_call in raw_calls:
                normalized = normalize_telnyx_call(raw_call)
                if not normalized.external_id or not normalized.external_id.strip():
                    continue
                upsert_call(normalized)
                all_calls.append(normalized)

            meta = body.get("meta", {}) if isinstance(body, dict) else {}
            total_pages = meta.get("total_pages") if isinstance(meta, dict) else None
            if total_pages is None or page_num >= int(total_pages):
                break

    return all_calls
