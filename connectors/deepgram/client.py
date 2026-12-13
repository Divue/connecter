import os
from typing import Any, Optional
from urllib.parse import quote

import httpx

from connectors.deepgram.normalizer import normalize_deepgram_call
from core.database import init_db, upsert_call
from core.models import StandardCall

DEFAULT_DEEPGRAM_BASE_URL = "https://api.deepgram.com/v1"


def _extract_requests_list(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    if isinstance(data, dict):
        for key in ("requests", "data", "results"):
            val = data.get(key)
            if isinstance(val, list):
                return [item for item in val if isinstance(item, dict)]
    return []


async def sync_calls(
    api_key: Optional[str] = None,
    project_id: Optional[str] = None,
    base_url: Optional[str] = None,
    start: Optional[str] = None,
    end: Optional[str] = None,
    status: Optional[str] = None,
    include_details: bool = False,
    limit: int = 100,
    max_pages: int = 10,
) -> list[StandardCall]:
    """Fetch request logs from Deepgram Management API, normalize, and upsert."""
    key = (api_key if api_key is not None else os.getenv("DEEPGRAM_API_KEY", "")).strip()
    if not key:
        raise ValueError("DEEPGRAM_API_KEY is not configured")

    pid = (
        project_id if project_id is not None else os.getenv("DEEPGRAM_PROJECT_ID", "")
    ).strip()
    if not pid:
        raise ValueError("DEEPGRAM_PROJECT_ID is not configured")

    if any(bad in pid for bad in ("..", "/", "\\", "?", "#")):
        raise ValueError("Invalid project_id path segment")

    resolved_base_url = (
        base_url
        if base_url is not None
        else os.getenv("DEEPGRAM_BASE_URL", DEFAULT_DEEPGRAM_BASE_URL)
    ).rstrip("/")
    list_endpoint = f"{resolved_base_url}/projects/{quote(pid, safe='')}/requests"

    init_db()
    headers = {"Authorization": f"Token {key}"}

    all_calls: list[StandardCall] = []
    seen_request_ids: set[str] = set()

    async with httpx.AsyncClient(timeout=15.0) as client:
        for page in range(1, max_pages + 1):
            params: dict[str, object] = {"page": page, "limit": limit}
            if start is not None:
                params["start"] = start
            if end is not None:
                params["end"] = end
            if status is not None:
                params["status"] = status

            response = await client.get(list_endpoint, headers=headers, params=params)
            response.raise_for_status()
            data = response.json()

            raw_requests = _extract_requests_list(data)
            if not raw_requests:
                break

            new_on_page = 0
            for raw_req in raw_requests:
                req_dict = dict(raw_req)
                req_id = req_dict.get("request_id")
                if isinstance(req_id, str) and req_id.strip():
                    clean_req_id = req_id.strip()
                    if clean_req_id in seen_request_ids:
                        continue
                    seen_request_ids.add(clean_req_id)
                    new_on_page += 1
                    if (
                        include_details
                        and not any(bad in clean_req_id for bad in ("..", "/", "\\", "?", "#"))
                    ):
                        det_resp = await client.get(
                            f"{list_endpoint}/{quote(clean_req_id, safe='')}",
                            headers=headers,
                        )
                        det_resp.raise_for_status()
                        det_data = det_resp.json()
                        if isinstance(det_data, dict):
                            req_dict.update(det_data)

                normalized = normalize_deepgram_call(req_dict)
                if not normalized.external_id or not normalized.external_id.strip():
                    continue
                upsert_call(normalized)
                all_calls.append(normalized)

            if new_on_page == 0 or len(raw_requests) < limit:
                break

    return all_calls
