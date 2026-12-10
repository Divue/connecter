import os
from typing import Optional

import httpx

from connectors.bland.normalizer import normalize_bland_call
from core.database import init_db, upsert_call
from core.models import StandardCall

BLAND_LIST_CALLS_URL = "https://api.bland.ai/v1/calls"


async def sync_calls(
    api_key: Optional[str] = None,
    limit: int = 50,
    max_pages: int = 10,
) -> list[StandardCall]:
    """Fetch calls from Bland AI REST API, normalize, and upsert into DB."""
    key = (api_key if api_key is not None else os.getenv("BLAND_API_KEY", "")).strip()
    if not key:
        raise ValueError("BLAND_API_KEY is not configured")

    init_db()
    headers = {"Authorization": key}

    all_calls: list[StandardCall] = []
    offset = 0

    async with httpx.AsyncClient(timeout=15.0) as client:
        for _ in range(max_pages):
            params = {"limit": limit, "offset": offset}
            response = await client.get(
                BLAND_LIST_CALLS_URL,
                headers=headers,
                params=params,
            )
            response.raise_for_status()
            data = response.json()

            raw_calls = data if isinstance(data, list) else data.get("calls", [])
            if not raw_calls:
                break

            for raw_call in raw_calls:
                normalized = normalize_bland_call(raw_call)
                if not normalized.external_id or not normalized.external_id.strip():
                    continue
                upsert_call(normalized)
                all_calls.append(normalized)

            has_more = (
                isinstance(data, dict)
                and (data.get("has_more") is True or len(raw_calls) == limit)
                and isinstance(data, dict)
                and data.get("has_more") is not False
            )
            if not isinstance(data, dict) or not data.get("has_more"):
                break

            offset += len(raw_calls)

    return all_calls
