import os
from typing import Any, Optional
from urllib.parse import quote

import httpx

from connectors.pipecat.normalizer import normalize_pipecat_call
from core.database import init_db, upsert_call
from core.models import StandardCall

DEFAULT_PIPECAT_BASE_URL = "https://api.pipecat.daily.co/v1"


def _extract_sessions_list(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    if isinstance(data, dict):
        for key in ("sessions", "data", "results"):
            val = data.get(key)
            if isinstance(val, list):
                return [item for item in val if isinstance(item, dict)]
    return []


async def sync_calls(
    api_key: Optional[str] = None,
    agent_name: Optional[str] = None,
    base_url: Optional[str] = None,
    include_details: bool = False,
    limit: int = 50,
    max_pages: int = 10,
) -> list[StandardCall]:
    """Fetch sessions from Pipecat Cloud REST API, optionally hydrate details, and upsert."""
    key = (api_key if api_key is not None else os.getenv("PIPECAT_API_KEY", "")).strip()
    if not key:
        raise ValueError("PIPECAT_API_KEY is not configured")

    resolved_agent = (
        agent_name if agent_name is not None else os.getenv("PIPECAT_AGENT_NAME", "")
    ).strip()
    if not resolved_agent:
        raise ValueError("PIPECAT_AGENT_NAME is not configured")

    if any(bad in resolved_agent for bad in ("..", "/", "\\", "?", "#")):
        raise ValueError("Invalid agent_name path segment")

    resolved_base_url = (
        base_url
        if base_url is not None
        else os.getenv("PIPECAT_BASE_URL", DEFAULT_PIPECAT_BASE_URL)
    ).rstrip("/")
    list_endpoint = f"{resolved_base_url}/agents/{quote(resolved_agent, safe='')}/sessions"

    init_db()
    headers = {"Authorization": f"Bearer {key}"}

    all_calls: list[StandardCall] = []
    cursor: Optional[str] = None
    seen_cursors: set[str] = set()

    async with httpx.AsyncClient(timeout=15.0) as client:
        for page in range(1, max_pages + 1):
            params: dict[str, object] = {"limit": limit}
            if cursor is not None:
                if cursor in seen_cursors:
                    break
                seen_cursors.add(cursor)
                params["cursor"] = cursor
            else:
                params["page"] = page

            response = await client.get(list_endpoint, headers=headers, params=params)
            response.raise_for_status()
            data = response.json()

            raw_sessions = _extract_sessions_list(data)
            if not raw_sessions:
                break

            for raw_sess in raw_sessions:
                sess_dict = dict(raw_sess)
                sess_dict.setdefault("agent_name", resolved_agent)
                session_id = sess_dict.get("sessionId") or sess_dict.get("session_id")
                if (
                    include_details
                    and isinstance(session_id, str)
                    and session_id.strip()
                    and not any(bad in session_id for bad in ("..", "/", "\\", "?", "#"))
                ):
                    detail_resp = await client.get(
                        f"{list_endpoint}/{quote(session_id.strip(), safe='')}",
                        headers=headers,
                    )
                    detail_resp.raise_for_status()
                    detail_data = detail_resp.json()
                    if isinstance(detail_data, dict):
                        inner = detail_data.get("data") if isinstance(detail_data.get("data"), dict) else detail_data
                        sess_dict.update(inner)

                normalized = normalize_pipecat_call(sess_dict)
                if not normalized.external_id or not normalized.external_id.strip():
                    continue
                upsert_call(normalized)
                all_calls.append(normalized)

            next_cursor = data.get("next_cursor") if isinstance(data, dict) else None
            has_more = (
                isinstance(data, dict)
                and bool(
                    next_cursor
                    or data.get("has_more")
                    or (isinstance(data.get("pagination"), dict) and data["pagination"].get("has_more"))
                )
            )
            if not has_more:
                break

            if next_cursor:
                cursor = str(next_cursor)

    return all_calls
