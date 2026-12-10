import os
from typing import Optional

import httpx

from connectors.ultravox.normalizer import normalize_ultravox_call
from core.database import init_db, upsert_call
from core.models import StandardCall

DEFAULT_ULTRAVOX_BASE_URL = "https://api.ultravox.ai/api"


async def sync_calls(
    api_key: Optional[str] = None,
    base_url: Optional[str] = None,
    include_messages: bool = False,
    max_pages: int = 10,
) -> list[StandardCall]:
    """Fetch calls from Ultravox REST API, optionally hydrate messages, and upsert."""
    key = (api_key if api_key is not None else os.getenv("ULTRAVOX_API_KEY", "")).strip()
    if not key:
        raise ValueError("ULTRAVOX_API_KEY is not configured")

    resolved_base_url = (
        base_url
        if base_url is not None
        else os.getenv("ULTRAVOX_BASE_URL", DEFAULT_ULTRAVOX_BASE_URL)
    ).rstrip("/")
    next_url: Optional[str] = f"{resolved_base_url}/calls"

    init_db()
    headers = {"X-API-Key": key}
    all_calls: list[StandardCall] = []
    seen_urls: set[str] = set()

    async with httpx.AsyncClient(timeout=15.0) as client:
        for _ in range(max_pages):
            if not next_url or next_url in seen_urls:
                break
            seen_urls.add(next_url)

            response = await client.get(next_url, headers=headers)
            response.raise_for_status()
            data = response.json()

            raw_calls = (
                data.get("results", [])
                if isinstance(data, dict)
                else (data if isinstance(data, list) else [])
            )
            if not raw_calls:
                break

            for raw_call in raw_calls:
                call_dict = dict(raw_call)
                call_id = call_dict.get("callId") or call_dict.get("call_id")
                if include_messages and call_id:
                    msg_resp = await client.get(
                        f"{resolved_base_url}/calls/{call_id}/messages",
                        headers=headers,
                    )
                    msg_resp.raise_for_status()
                    msg_data = msg_resp.json()
                    call_dict["messages"] = (
                        msg_data.get("results", [])
                        if isinstance(msg_data, dict)
                        else msg_data
                    )

                normalized = normalize_ultravox_call(call_dict)
                if not normalized.external_id or not normalized.external_id.strip():
                    continue
                upsert_call(normalized)
                all_calls.append(normalized)

            next_val = data.get("next") if isinstance(data, dict) else None
            if isinstance(next_val, str) and next_val.strip():
                if next_val.startswith("http"):
                    next_url = next_val
                else:
                    next_url = f"{resolved_base_url}/calls?cursor={next_val}"
            else:
                next_url = None

    return all_calls
