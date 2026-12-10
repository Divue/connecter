import os
from typing import Optional

import httpx

from connectors.botpress.normalizer import normalize_botpress_call
from core.database import init_db, upsert_call
from core.models import StandardCall

DEFAULT_BOTPRESS_BASE_URL = "https://api.botpress.cloud"


async def sync_calls(
    api_key: Optional[str] = None,
    bot_id: Optional[str] = None,
    base_url: Optional[str] = None,
    include_messages: bool = False,
    max_pages: int = 10,
) -> list[StandardCall]:
    """Fetch conversations from Botpress Chat API, optionally hydrate messages, and upsert."""
    key = (api_key if api_key is not None else os.getenv("BOTPRESS_API_KEY", "")).strip()
    if not key:
        raise ValueError("BOTPRESS_API_KEY is not configured")

    resolved_bot_id = bot_id if bot_id is not None else os.getenv("BOTPRESS_BOT_ID", "")
    resolved_base_url = (
        base_url
        if base_url is not None
        else os.getenv("BOTPRESS_BASE_URL", DEFAULT_BOTPRESS_BASE_URL)
    ).rstrip("/")
    conv_endpoint = f"{resolved_base_url}/v1/chat/conversations"
    msg_endpoint = f"{resolved_base_url}/v1/chat/messages"

    init_db()
    headers = {"Authorization": f"Bearer {key}"}
    if resolved_bot_id:
        headers["x-bot-id"] = resolved_bot_id

    all_calls: list[StandardCall] = []
    next_token: Optional[str] = None
    seen_tokens: set[str] = set()

    async with httpx.AsyncClient(timeout=15.0) as client:
        for _ in range(max_pages):
            params: dict[str, object] = {}
            if next_token:
                if next_token in seen_tokens:
                    break
                seen_tokens.add(next_token)
                params["nextToken"] = next_token

            response = await client.get(conv_endpoint, headers=headers, params=params)
            response.raise_for_status()
            data = response.json()

            conversations = (
                data.get("conversations", [])
                if isinstance(data, dict)
                else (data if isinstance(data, list) else [])
            )
            if not conversations:
                break

            for conv in conversations:
                conv_dict = dict(conv)
                conv_id = conv_dict.get("id") or conv_dict.get("conversationId")
                if include_messages and conv_id:
                    msg_resp = await client.get(
                        msg_endpoint,
                        headers=headers,
                        params={"conversationId": conv_id},
                    )
                    msg_resp.raise_for_status()
                    msg_data = msg_resp.json()
                    conv_dict["messages"] = (
                        msg_data.get("messages", [])
                        if isinstance(msg_data, dict)
                        else msg_data
                    )

                normalized = normalize_botpress_call(conv_dict)
                if not normalized.external_id or not normalized.external_id.strip():
                    continue
                upsert_call(normalized)
                all_calls.append(normalized)

            meta = data.get("meta", {}) if isinstance(data, dict) else {}
            next_token = meta.get("nextToken") if isinstance(meta, dict) else None
            if not next_token:
                break

    return all_calls
