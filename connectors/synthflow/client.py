import os
from typing import Optional

import httpx

from connectors.synthflow.normalizer import normalize_synthflow_call
from core.database import init_db, upsert_call
from core.models import StandardCall

DEFAULT_SYNTHFLOW_BASE_URL = "https://api.synthflow.ai/v2"


async def sync_calls(
    api_key: Optional[str] = None,
    base_url: Optional[str] = None,
    model_id: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
    max_pages: int = 10,
) -> list[StandardCall]:
    """Fetch calls from Synthflow REST API, normalize, and upsert into DB."""
    key = (api_key if api_key is not None else os.getenv("SYNTHFLOW_API_KEY", "")).strip()
    if not key:
        raise ValueError("SYNTHFLOW_API_KEY is not configured")

    resolved_base_url = (
        base_url
        if base_url is not None
        else os.getenv("SYNTHFLOW_BASE_URL", DEFAULT_SYNTHFLOW_BASE_URL)
    ).rstrip("/")
    endpoint = f"{resolved_base_url}/calls"

    init_db()
    headers = {"Authorization": f"Bearer {key}"}

    all_calls: list[StandardCall] = []
    current_offset = offset

    async with httpx.AsyncClient(timeout=15.0) as client:
        for _ in range(max_pages):
            params: dict[str, object] = {"limit": limit, "offset": current_offset}
            if model_id is not None:
                params["model_id"] = model_id

            response = await client.get(endpoint, headers=headers, params=params)
            response.raise_for_status()
            data = response.json()

            resp_obj = (
                data.get("response", {})
                if isinstance(data, dict) and isinstance(data.get("response"), dict)
                else data
            )
            raw_calls = (
                resp_obj.get("calls", [])
                if isinstance(resp_obj, dict)
                else (resp_obj if isinstance(resp_obj, list) else [])
            )
            if not raw_calls:
                break

            for raw_call in raw_calls:
                normalized = normalize_synthflow_call(raw_call)
                if not normalized.external_id or not normalized.external_id.strip():
                    continue
                upsert_call(normalized)
                all_calls.append(normalized)

            pagination = (
                resp_obj.get("pagination", {}) if isinstance(resp_obj, dict) else {}
            )
            has_more = (
                bool(pagination.get("has_more"))
                if isinstance(pagination, dict) and "has_more" in pagination
                else False
            )
            if not has_more:
                break

            current_offset += len(raw_calls)

    return all_calls
