import os
from typing import Any, Optional
from urllib.parse import quote

import httpx

from connectors.bolna.normalizer import normalize_bolna_call
from core.database import init_db, upsert_call
from core.models import StandardCall

DEFAULT_BOLNA_BASE_URL = "https://api.bolna.ai"


def _extract_executions_list(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    if isinstance(data, dict):
        for key in ("data", "executions", "results"):
            val = data.get(key)
            if isinstance(val, list):
                return [item for item in val if isinstance(item, dict)]
    return []


async def sync_calls(
    api_key: Optional[str] = None,
    agent_id: Optional[str] = None,
    base_url: Optional[str] = None,
    page_size: int = 50,
    max_pages: int = 10,
) -> list[StandardCall]:
    """Fetch executions from Bolna REST API, normalize, and upsert into DB."""
    key = (api_key if api_key is not None else os.getenv("BOLNA_API_KEY", "")).strip()
    if not key:
        raise ValueError("BOLNA_API_KEY is not configured")

    resolved_agent = agent_id if agent_id is not None else os.getenv("BOLNA_AGENT_ID", "")
    resolved_base_url = (
        base_url
        if base_url is not None
        else os.getenv("BOLNA_BASE_URL", DEFAULT_BOLNA_BASE_URL)
    ).rstrip("/")

    if resolved_agent:
        if any(bad in resolved_agent for bad in ("..", "/", "\\", "?", "#")):
            raise ValueError("Invalid agent_id path segment")
        endpoint = f"{resolved_base_url}/agent/{quote(resolved_agent, safe='')}/executions"
    else:
        endpoint = f"{resolved_base_url}/executions"

    init_db()
    headers = {"Authorization": f"Bearer {key}"}

    all_calls: list[StandardCall] = []

    async with httpx.AsyncClient(timeout=15.0) as client:
        for page_num in range(1, max_pages + 1):
            params = {"page_number": page_num, "page_size": page_size}
            response = await client.get(endpoint, headers=headers, params=params)
            response.raise_for_status()
            data = response.json()

            raw_calls = _extract_executions_list(data)
            if not raw_calls:
                break

            for raw_call in raw_calls:
                normalized = normalize_bolna_call(raw_call)
                if not normalized.external_id or not normalized.external_id.strip():
                    continue
                upsert_call(normalized)
                all_calls.append(normalized)

            has_more = (
                isinstance(data, dict)
                and bool(data.get("has_more"))
            )
            if not has_more:
                break

    return all_calls
