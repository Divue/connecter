import os
from typing import Any, Optional
from urllib.parse import quote

import httpx

from connectors.dograh.normalizer import normalize_dograh_call
from core.database import init_db, upsert_call
from core.models import StandardCall

DEFAULT_DOGRAH_BASE_URL = "https://app.dograh.com/api/v1"


def _extract_runs_list(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    if isinstance(data, dict):
        for key in ("runs", "workflow_runs", "data", "results", "items"):
            val = data.get(key)
            if isinstance(val, list):
                return [item for item in val if isinstance(item, dict)]
    return []


def _extract_next_cursor(data: Any) -> Optional[str]:
    if not isinstance(data, dict):
        return None
    for key in ("next_cursor", "nextCursor", "cursor"):
        val = data.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    meta = data.get("pagination") or data.get("meta")
    if isinstance(meta, dict):
        for key in ("next_cursor", "nextCursor", "cursor"):
            val = meta.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    return None


async def sync_calls(
    api_key: Optional[str] = None,
    workflow_id: Optional[str] = None,
    base_url: Optional[str] = None,
    limit: int = 50,
    max_pages: int = 10,
) -> list[StandardCall]:
    """Fetch workflow runs from Dograh REST API, normalize, and upsert into DB."""
    key = (api_key if api_key is not None else os.getenv("DOGRAH_API_KEY", "")).strip()
    if not key:
        raise ValueError("DOGRAH_API_KEY is not configured")

    resolved_workflow_id = (
        workflow_id if workflow_id is not None else os.getenv("DOGRAH_WORKFLOW_ID", "")
    ).strip()

    resolved_base_url = (
        base_url
        if base_url is not None
        else os.getenv("DOGRAH_BASE_URL", DEFAULT_DOGRAH_BASE_URL)
    ).rstrip("/")

    if resolved_workflow_id:
        if any(bad in resolved_workflow_id for bad in ("..", "/", "\\", "?", "#")):
            raise ValueError("Invalid workflow_id path segment")
        endpoint = f"{resolved_base_url}/workflow/{quote(resolved_workflow_id, safe='')}/runs"
    else:
        endpoint = f"{resolved_base_url}/workflow/runs"

    init_db()
    headers = {
        "Authorization": f"Bearer {key}",
        "X-API-Key": key,
    }

    all_calls: list[StandardCall] = []
    seen_ids: set[str] = set()
    seen_cursors: set[str] = set()
    cursor: Optional[str] = None

    async with httpx.AsyncClient(timeout=15.0) as client:
        for page in range(1, max_pages + 1):
            params: dict[str, Any] = {"page": page, "limit": limit}
            if cursor is not None:
                params["cursor"] = cursor

            resp = await client.get(endpoint, headers=headers, params=params)
            resp.raise_for_status()
            data = resp.json()

            runs = _extract_runs_list(data)
            if not runs:
                break

            new_on_page = 0
            for raw_run in runs:
                normalized = normalize_dograh_call(raw_run)
                if not normalized.external_id or not normalized.external_id.strip():
                    continue
                clean_id = normalized.external_id.strip()
                if clean_id in seen_ids:
                    continue
                seen_ids.add(clean_id)
                new_on_page += 1

                upsert_call(normalized)
                all_calls.append(normalized)

            next_cursor = _extract_next_cursor(data)
            if next_cursor:
                if next_cursor in seen_cursors:
                    break
                seen_cursors.add(next_cursor)
                cursor = next_cursor
            else:
                if new_on_page == 0 or len(runs) < limit:
                    break

    return all_calls
