import os
from typing import Any, Optional
from urllib.parse import quote

import httpx

from connectors.rasa.normalizer import normalize_rasa_call
from core.database import init_db, upsert_call
from core.models import StandardCall

DEFAULT_RASA_BASE_URL = "http://localhost:5005"


async def sync_calls(
    api_token: Optional[str] = None,
    base_url: Optional[str] = None,
    conversation_ids: Optional[list[str]] = None,
    user_id: Optional[str] = None,
    include_events: str = "ALL",
    max_pages: int = 10,
) -> list[StandardCall]:
    """Fetch conversation trackers from Rasa HTTP API, normalize, and upsert."""
    token = (
        api_token if api_token is not None else os.getenv("RASA_API_TOKEN", "")
    ).strip()
    if not token:
        raise ValueError("RASA_API_TOKEN is not configured")

    resolved_cids = conversation_ids
    if resolved_cids is None:
        env_cids = os.getenv("RASA_CONVERSATION_IDS", "").strip()
        if env_cids:
            resolved_cids = [c.strip() for c in env_cids.split(",") if c.strip()]

    resolved_user_id = (
        user_id if user_id is not None else os.getenv("RASA_USER_ID", "")
    ).strip()

    if not resolved_cids and not resolved_user_id:
        raise ValueError("Either conversation_ids or user_id must be provided for Rasa sync")

    resolved_base_url = (
        base_url
        if base_url is not None
        else os.getenv("RASA_BASE_URL", DEFAULT_RASA_BASE_URL)
    ).rstrip("/")

    init_db()
    headers = {"Authorization": f"Bearer {token}"}
    all_calls: list[StandardCall] = []
    seen_ids: set[str] = set()

    async with httpx.AsyncClient(timeout=15.0) as client:
        if resolved_cids:
            for cid in resolved_cids:
                clean_cid = cid.strip()
                if (
                    not clean_cid
                    or clean_cid in seen_ids
                    or any(bad in clean_cid for bad in ("..", "/", "\\", "?", "#"))
                ):
                    continue
                seen_ids.add(clean_cid)
                resp = await client.get(
                    f"{resolved_base_url}/conversations/{quote(clean_cid, safe='')}/tracker",
                    headers=headers,
                    params={"include_events": include_events, "token": token},
                )
                resp.raise_for_status()
                data = resp.json()
                if isinstance(data, dict):
                    normalized = normalize_rasa_call(data)
                    if normalized.external_id and normalized.external_id.strip():
                        upsert_call(normalized)
                        all_calls.append(normalized)
        else:
            if any(bad in resolved_user_id for bad in ("..", "/", "\\", "?", "#")):
                raise ValueError("Invalid user_id path segment")
            for page in range(1, max_pages + 1):
                resp = await client.get(
                    f"{resolved_base_url}/users/{quote(resolved_user_id, safe='')}/trackers",
                    headers=headers,
                    params={"include_events": include_events, "page": page, "token": token},
                )
                resp.raise_for_status()
                data = resp.json()
                trackers: list[dict[str, Any]] = (
                    data
                    if isinstance(data, list)
                    else (data.get("trackers", []) if isinstance(data, dict) else [])
                )
                if not trackers:
                    break

                new_on_page = 0
                for tr in trackers:
                    if not isinstance(tr, dict):
                        continue
                    normalized = normalize_rasa_call(tr)
                    clean_id = normalized.external_id.strip() if normalized.external_id else ""
                    if not clean_id or clean_id in seen_ids:
                        continue
                    seen_ids.add(clean_id)
                    new_on_page += 1
                    upsert_call(normalized)
                    all_calls.append(normalized)

                if new_on_page == 0:
                    break

    return all_calls
