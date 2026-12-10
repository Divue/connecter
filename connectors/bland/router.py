import json
from typing import Any

from fastapi import APIRouter, BackgroundTasks, HTTPException, Request, Response

from connectors.bland.normalizer import normalize_bland_call
from connectors.bland.security import verify_bland_signature
from core.database import record_webhook_event, upsert_call
from core.models import StandardCall

router = APIRouter()


def process_bland_webhook_event(event_type: str, call: StandardCall) -> None:
    """Deduplicate and persist a normalized Bland AI call in the background."""
    if not call.external_id:
        return
    if not record_webhook_event(event_type, call.external_id, platform="bland"):
        return
    upsert_call(call)


def _derive_event_type(payload: dict[str, Any], call: StandardCall) -> str:
    if payload.get("event_id"):
        return str(payload["event_id"])
    if payload.get("event_type"):
        return str(payload["event_type"])
    if payload.get("category"):
        return str(payload["category"])
    if payload.get("event"):
        return str(payload["event"])
    return call.status or "post_call"


@router.post("/webhooks/bland")
async def handle_bland_webhook(
    request: Request,
    background_tasks: BackgroundTasks,
) -> Response:
    """Handle incoming Bland AI post-call webhook events."""
    # 1. Read exact raw request bytes before parsing JSON
    raw_body = await request.body()

    # 2. Verify X-Webhook-Signature
    signature = request.headers.get("x-webhook-signature")
    if not verify_bland_signature(raw_body, signature):
        raise HTTPException(status_code=401, detail="Invalid signature")

    # 3. Parse JSON safely
    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=400, detail="Invalid JSON payload") from exc

    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Invalid JSON payload")

    normalized_call = normalize_bland_call(payload)
    event_type = _derive_event_type(payload, normalized_call)

    # 4. Enqueue normalization + idempotent DB upsert into BackgroundTasks
    background_tasks.add_task(process_bland_webhook_event, event_type, normalized_call)

    # 5. Return 204 No Content immediately
    return Response(status_code=204)
