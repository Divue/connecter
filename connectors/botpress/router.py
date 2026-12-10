import json
from typing import Any

from fastapi import APIRouter, BackgroundTasks, HTTPException, Request, Response

from connectors.botpress.normalizer import normalize_botpress_call
from connectors.botpress.security import verify_botpress_signature
from core.database import record_webhook_event, upsert_call
from core.models import StandardCall

router = APIRouter()


def process_botpress_webhook_event(event_type: str, call: StandardCall) -> None:
    """Deduplicate and persist a normalized Botpress conversation in the background."""
    if not call.external_id:
        return
    if not record_webhook_event(event_type, call.external_id, platform="botpress"):
        return
    upsert_call(call)


def _derive_event_type(payload: dict[str, Any], call: StandardCall) -> str:
    if payload.get("event_id"):
        return str(payload["event_id"])
    if payload.get("type"):
        return str(payload["type"])
    return call.status or "webhook"


@router.post("/webhooks/botpress")
async def handle_botpress_webhook(
    request: Request,
    background_tasks: BackgroundTasks,
) -> Response:
    """Handle incoming Botpress conversation / call webhook events."""
    # 1. Read exact raw request bytes before parsing JSON
    raw_body = await request.body()

    # 2. Verify signature or secret token fallback
    signature = request.headers.get("x-botpress-signature") or request.headers.get(
        "x-webhook-signature"
    )
    authorization = request.headers.get("authorization")
    webhook_secret_header = request.headers.get("x-webhook-secret")
    if not verify_botpress_signature(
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

    normalized_call = normalize_botpress_call(payload)
    event_type = _derive_event_type(payload, normalized_call)

    # 4. Enqueue deduplication + non-destructive DB upsert into BackgroundTasks
    background_tasks.add_task(
        process_botpress_webhook_event, event_type, normalized_call
    )

    # 5. Return 204 No Content immediately
    return Response(status_code=204)
