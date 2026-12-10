import json
from typing import Any

from fastapi import APIRouter, BackgroundTasks, HTTPException, Request, Response

from connectors.cartesia.normalizer import normalize_cartesia_call
from connectors.cartesia.security import verify_cartesia_signature
from core.database import record_webhook_event, upsert_call
from core.models import StandardCall

router = APIRouter()


def process_cartesia_webhook_event(event_type: str, call: StandardCall) -> None:
    """Deduplicate and persist a normalized Cartesia call in the background."""
    if not call.external_id:
        return
    if not record_webhook_event(event_type, call.external_id, platform="cartesia"):
        return
    upsert_call(call)


def _derive_event_type(payload: dict[str, Any], call: StandardCall) -> str:
    if payload.get("event_id"):
        return str(payload["event_id"])
    if payload.get("event"):
        return str(payload["event"])
    return call.status or "webhook"


@router.post("/webhooks/cartesia")
async def handle_cartesia_webhook(
    request: Request,
    background_tasks: BackgroundTasks,
) -> Response:
    """Handle incoming Cartesia Line Voice Agent webhook events."""
    # 1. Read exact raw request bytes before parsing JSON
    raw_body = await request.body()

    # 2. Verify signature or API-key/Bearer fallback
    signature = request.headers.get("x-cartesia-signature") or request.headers.get(
        "x-webhook-signature"
    )
    authorization = request.headers.get("authorization")
    api_key_header = request.headers.get("x-api-key")
    if not verify_cartesia_signature(
        raw_body,
        signature=signature,
        authorization=authorization,
        api_key_header=api_key_header,
    ):
        raise HTTPException(status_code=401, detail="Invalid signature")

    # 3. Parse JSON safely
    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=400, detail="Invalid JSON payload") from exc

    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Invalid JSON payload")

    normalized_call = normalize_cartesia_call(payload)
    event_type = _derive_event_type(payload, normalized_call)

    # 4. Enqueue deduplication + non-destructive DB upsert into BackgroundTasks
    background_tasks.add_task(
        process_cartesia_webhook_event, event_type, normalized_call
    )

    # 5. Return 204 No Content immediately
    return Response(status_code=204)
