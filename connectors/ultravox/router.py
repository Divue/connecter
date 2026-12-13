import json
import os
from typing import Any
from urllib.parse import quote

from fastapi import APIRouter, BackgroundTasks, HTTPException, Request, Response
import httpx

from connectors.ultravox.normalizer import normalize_ultravox_call
from connectors.ultravox.security import verify_ultravox_signature
from core.database import record_webhook_event, upsert_call
from core.models import StandardCall

router = APIRouter()

DEFAULT_ULTRAVOX_BASE_URL = "https://api.ultravox.ai/api"


async def process_ultravox_webhook_event(event_type: str, call: StandardCall) -> None:
    """Deduplicate, optionally hydrate transcript messages, and persist Ultravox call."""
    if not call.external_id:
        return
    if not record_webhook_event(event_type, call.external_id, platform="ultravox"):
        return

    api_key = os.getenv("ULTRAVOX_API_KEY", "").strip()
    if (
        event_type in ("call.ended", "call.billed")
        and not call.transcript
        and api_key
        and not any(bad in call.external_id for bad in ("..", "/", "\\", "?", "#"))
    ):
        base_url = os.getenv(
            "ULTRAVOX_BASE_URL", DEFAULT_ULTRAVOX_BASE_URL
        ).rstrip("/")
        safe_id = quote(call.external_id.strip(), safe="")
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.get(
                    f"{base_url}/calls/{safe_id}/messages",
                    headers={"X-API-Key": api_key},
                )
                resp.raise_for_status()
                msg_data = resp.json()
                items = (
                    msg_data.get("results", [])
                    if isinstance(msg_data, dict)
                    else (msg_data if isinstance(msg_data, list) else [])
                )
                lines: list[str] = []
                tool_calls: list[dict[str, Any]] = []
                for msg in items:
                    if not isinstance(msg, dict):
                        continue
                    role = str(msg.get("role") or msg.get("speaker") or "unknown")
                    if "tool" in role.lower() or msg.get("toolName") or msg.get("invocationId"):
                        tool_calls.append(msg)
                    text = msg.get("text") or msg.get("content")
                    if isinstance(text, str) and text.strip():
                        lines.append(f"{role}: {text}")
                if lines:
                    call.transcript = "\n".join(lines)
                if tool_calls:
                    call.raw_metadata["tool_calls"] = tool_calls
        except Exception:
            pass

    upsert_call(call)


def _derive_event_type(payload: dict[str, Any], call: StandardCall) -> str:
    if payload.get("event_id"):
        return str(payload["event_id"])
    if payload.get("event"):
        return str(payload["event"])
    return call.status or "webhook"


@router.post("/webhooks/ultravox")
async def handle_ultravox_webhook(
    request: Request,
    background_tasks: BackgroundTasks,
) -> Response:
    """Handle incoming Ultravox webhook lifecycle events."""
    # 1. Read exact raw request bytes before parsing JSON
    raw_body = await request.body()

    # 2. Verify HMAC-SHA256 signature (with optional X-Ultravox-Webhook-Timestamp)
    signature = request.headers.get("x-ultravox-webhook-signature") or request.headers.get(
        "x-webhook-signature"
    )
    timestamp = request.headers.get("x-ultravox-webhook-timestamp")
    if not verify_ultravox_signature(raw_body, signature=signature, timestamp=timestamp):
        raise HTTPException(status_code=401, detail="Invalid signature")

    # 3. Parse JSON safely
    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=400, detail="Invalid JSON payload") from exc

    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Invalid JSON payload")

    normalized_call = normalize_ultravox_call(payload)
    event_type = _derive_event_type(payload, normalized_call)

    # 4. Enqueue deduplication + hydration + non-destructive DB upsert into BackgroundTasks
    background_tasks.add_task(
        process_ultravox_webhook_event, event_type, normalized_call
    )

    # 5. Return 204 No Content immediately
    return Response(status_code=204)
