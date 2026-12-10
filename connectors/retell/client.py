import os
from typing import Optional

import httpx

from connectors.retell.normalizer import normalize_retell_call
from core.database import init_db, upsert_call
from core.models import StandardCall

RETELL_LIST_CALLS_URL = "https://api.retellai.com/v3/list-calls"


async def sync_calls(
    api_key: Optional[str] = None,
    limit: int = 10,
    pagination_key: Optional[str] = None,
    max_pages: int = 10,
) -> list[StandardCall]:
    """Fetch recent calls from Retell AI's REST API, normalize, and persist them."""
    key = (api_key if api_key is not None else os.getenv("RETELL_API_KEY", "")).strip()
    if not key:
        raise ValueError("RETELL_API_KEY is not configured")

    init_db()
    headers = {
        "Authorization": f"Bearer {key}",
        "Content-Type": "application/json",
    }

    all_calls: list[StandardCall] = []
    next_key = pagination_key
    seen_keys: set[str] = set()

    async with httpx.AsyncClient(timeout=15.0) as client:
        for _ in range(max_pages):
            if next_key is not None:
                if next_key in seen_keys:
                    break
                seen_keys.add(next_key)
            payload: dict[str, object] = {"limit": limit}
            if next_key is not None:
                payload["pagination_key"] = next_key

            response = await client.post(
                RETELL_LIST_CALLS_URL,
                headers=headers,
                json=payload,
            )
            response.raise_for_status()
            data = response.json()

            raw_calls = data if isinstance(data, list) else data.get("calls", [])
            for raw_call in raw_calls:
                normalized = normalize_retell_call(raw_call)
                if not normalized.external_id or not normalized.external_id.strip():
                    continue
                upsert_call(normalized)
                all_calls.append(normalized)

            next_key = (
                data.get("pagination_key") if isinstance(data, dict) else None
            )
            if not next_key or not raw_calls:
                break

    return all_calls
