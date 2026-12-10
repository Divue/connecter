import json
from typing import Any

from fastapi import APIRouter, BackgroundTasks, HTTPException, Request, Response

from connectors.ultravox.normalizer import normalize_ultravox_call
from connectors.ultravox.security import verify_ultravox_signature
from core.database import record_webhook_event, upsert_call
from core.models import StandardCall

router = APIRouter()


def process_ultravox_webhook_event(event_type: str, call: StandardCall) -> None:
    """Deduplicate and persist a normalized Ultravox call in the background."""
    if not call.external_id:
        return
    if not record_webhook_event(event_type, call.external_id, platform="ultravox"):
        return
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

    # 4. Enqueue deduplication + non-destructive DB upsert into BackgroundTasks
    background_tasks.add_task(
        process_ultravox_webhook_event, event_type, normalized_call
    )

    # 5. Return 204 No Content immediately
    return Response(status_code=204)
