import os
from typing import Optional

import httpx

from connectors.cartesia.normalizer import normalize_cartesia_call
from core.database import init_db, upsert_call
from core.models import StandardCall

DEFAULT_CARTESIA_BASE_URL = "https://api.cartesia.ai"
CARTESIA_VERSION = "2025-04-16"


async def sync_calls(
    api_key: Optional[str] = None,
    base_url: Optional[str] = None,
    limit: int = 50,
    max_pages: int = 10,
) -> list[StandardCall]:
    """Fetch calls from Cartesia REST API /agents/calls, normalize, and upsert."""
    key = (api_key if api_key is not None else os.getenv("CARTESIA_API_KEY", "")).strip()
    if not key:
        raise ValueError("CARTESIA_API_KEY is not configured")

    resolved_base_url = (
        base_url
        if base_url is not None
        else os.getenv("CARTESIA_BASE_URL", DEFAULT_CARTESIA_BASE_URL)
    ).rstrip("/")
    endpoint = f"{resolved_base_url}/agents/calls"

    init_db()
    headers = {
        "X-API-Key": key,
        "Authorization": f"Bearer {key}",
        "Cartesia-Version": CARTESIA_VERSION,
    }

    all_calls: list[StandardCall] = []
    starting_after: Optional[str] = None
    seen_cursors: set[str] = set()

    async with httpx.AsyncClient(timeout=15.0) as client:
        for _ in range(max_pages):
            params: dict[str, object] = {"limit": limit}
            if starting_after is not None:
                if starting_after in seen_cursors:
                    break
                seen_cursors.add(starting_after)
                params["starting_after"] = starting_after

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
                normalized = normalize_cartesia_call(raw_call)
                if not normalized.external_id or not normalized.external_id.strip():
                    continue
                upsert_call(normalized)
                all_calls.append(normalized)

            has_more = isinstance(body, dict) and bool(body.get("has_more"))
            next_page = body.get("next_page") if isinstance(body, dict) else None
            if not has_more and not next_page:
                break

            starting_after = str(next_page) if next_page else str(
                raw_calls[-1].get("id") or raw_calls[-1].get("call_id") or ""
            )
            if not starting_after:
                break

    return all_calls
