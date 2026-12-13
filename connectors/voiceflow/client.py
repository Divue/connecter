import os
from typing import Optional
from urllib.parse import quote

import httpx

from connectors.voiceflow.normalizer import normalize_voiceflow_call
from core.database import init_db, upsert_call
from core.models import StandardCall

DEFAULT_VOICEFLOW_BASE_URL = "https://api.voiceflow.com"


async def sync_calls(
    api_key: Optional[str] = None,
    project_id: Optional[str] = None,
    base_url: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
    max_pages: int = 10,
) -> list[StandardCall]:
    """Fetch transcripts from Voiceflow REST API, normalize, and upsert into DB."""
    key = (api_key if api_key is not None else os.getenv("VOICEFLOW_API_KEY", "")).strip()
    if not key:
        raise ValueError("VOICEFLOW_API_KEY is not configured")

    pid = project_id if project_id is not None else os.getenv("VOICEFLOW_PROJECT_ID", "")
    if not pid:
        raise ValueError("VOICEFLOW_PROJECT_ID is not configured")

    resolved_base_url = (
        base_url
        if base_url is not None
        else os.getenv("VOICEFLOW_BASE_URL", DEFAULT_VOICEFLOW_BASE_URL)
    ).rstrip("/")
    if any(bad in pid for bad in ("..", "/", "\\", "?", "#")):
        raise ValueError("Invalid project_id path segment")
    endpoint = f"{resolved_base_url}/v2/transcripts/{quote(pid, safe='')}"

    init_db()
    headers = {"Authorization": key}

    all_calls: list[StandardCall] = []
    current_offset = offset

    async with httpx.AsyncClient(timeout=15.0) as client:
        for _ in range(max_pages):
            params = {"limit": limit, "offset": current_offset}
            response = await client.get(endpoint, headers=headers, params=params)
            response.raise_for_status()
            data = response.json()

            raw_items = (
                data
                if isinstance(data, list)
                else (data.get("transcripts", []) if isinstance(data, dict) else [])
            )
            if not raw_items:
                break

            for raw_item in raw_items:
                item_dict = dict(raw_item)
                item_dict.setdefault("projectID", pid)
                normalized = normalize_voiceflow_call(item_dict)
                if not normalized.external_id or not normalized.external_id.strip():
                    continue
                upsert_call(normalized)
                all_calls.append(normalized)

            if len(raw_items) < limit:
                break
            current_offset += len(raw_items)

    return all_calls
