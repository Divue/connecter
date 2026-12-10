import os
from typing import Any, Optional

import httpx

from connectors.sarvam.normalizer import normalize_sarvam_call
from core.database import init_db, upsert_call
from core.models import StandardCall

DEFAULT_SARVAM_BASE_URL = "https://api.sarvam.ai/v1"


def _extract_calls_list(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    if isinstance(data, dict):
        for key in ("calls", "call_logs", "data", "items", "results"):
            val = data.get(key)
            if isinstance(val, list):
                return [item for item in val if isinstance(item, dict)]
            if isinstance(val, dict):
                nested = val.get("calls") or val.get("call_logs") or val.get("items")
                if isinstance(nested, list):
                    return [item for item in nested if isinstance(item, dict)]
    return []


async def sync_calls(
    api_key: Optional[str] = None,
    base_url: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
    max_pages: int = 10,
) -> list[StandardCall]:
    """Fetch call logs from Sarvam REST API, normalize, and upsert into DB."""
    key = (api_key if api_key is not None else os.getenv("SARVAM_API_KEY", "")).strip()
    if not key:
        raise ValueError("SARVAM_API_KEY is not configured")

    resolved_base_url = (
        base_url
        if base_url is not None
        else os.getenv("SARVAM_BASE_URL", DEFAULT_SARVAM_BASE_URL)
    ).rstrip("/")
    endpoint = f"{resolved_base_url}/call-logs"

    init_db()
    headers = {
        "api-subscription-key": key,
        "Authorization": f"Bearer {key}",
    }

    all_calls: list[StandardCall] = []
    current_offset = offset

    async with httpx.AsyncClient(timeout=15.0) as client:
        for _ in range(max_pages):
            params = {"limit": limit, "offset": current_offset}
            response = await client.get(endpoint, headers=headers, params=params)
            response.raise_for_status()
            data = response.json()

            raw_calls = _extract_calls_list(data)
            if not raw_calls:
                break

            for raw_call in raw_calls:
                normalized = normalize_sarvam_call(raw_call)
                if not normalized.external_id or not normalized.external_id.strip():
                    continue
                upsert_call(normalized)
                all_calls.append(normalized)

            has_more = (
                isinstance(data, dict)
                and bool(
                    data.get("has_more")
                    or (isinstance(data.get("pagination"), dict) and data["pagination"].get("has_more"))
                )
            )
            if not has_more:
                break

            current_offset += len(raw_calls)

    return all_calls
