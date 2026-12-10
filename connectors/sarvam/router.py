import json
from typing import Any

from fastapi import APIRouter, BackgroundTasks, HTTPException, Request, Response

from connectors.sarvam.normalizer import normalize_sarvam_call
from connectors.sarvam.security import verify_sarvam_signature
from core.database import record_webhook_event, upsert_call
from core.models import StandardCall

router = APIRouter()


def process_sarvam_webhook_event(event_type: str, call: StandardCall) -> None:
    """Deduplicate and persist a normalized Sarvam call in the background."""
    if not call.external_id:
        return
    if not record_webhook_event(event_type, call.external_id, platform="sarvam"):
        return
    upsert_call(call)


def _derive_event_type(payload: dict[str, Any], call: StandardCall) -> str:
    if payload.get("event_id"):
        return str(payload["event_id"])
    if payload.get("event"):
        return str(payload["event"])
    if payload.get("event_type"):
        return str(payload["event_type"])
    return call.status or "webhook"


@router.post("/webhooks/sarvam")
async def handle_sarvam_webhook(
    request: Request,
    background_tasks: BackgroundTasks,
) -> Response:
    """Handle incoming Sarvam conversational agent / call webhook events."""
    # 1. Read exact raw request bytes before parsing JSON
    raw_body = await request.body()

    # 2. Verify signature or secret token fallback
    signature = request.headers.get("x-sarvam-signature") or request.headers.get(
        "x-webhook-signature"
    )
    authorization = request.headers.get("authorization")
    webhook_secret_header = request.headers.get("x-webhook-secret")
    if not verify_sarvam_signature(
        raw_body,
        signature=signature,
        authorization=authorization,
        webhook_secret_header=webhook_secret_header,
    ):
        raise HTTPException(status_code=401, detail="Invalid signature")

    # 3. Parse JSON safely
    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=400, detail="Invalid JSON payload") from exc

    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Invalid JSON payload")

    normalized_call = normalize_sarvam_call(payload)
    event_type = _derive_event_type(payload, normalized_call)

    # 4. Enqueue deduplication + non-destructive DB upsert into BackgroundTasks
    background_tasks.add_task(process_sarvam_webhook_event, event_type, normalized_call)

    # 5. Return 204 No Content immediately
    return Response(status_code=204)
