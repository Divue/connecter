import json
from typing import Any

from fastapi import APIRouter, BackgroundTasks, HTTPException, Request, Response

from connectors.synthflow.normalizer import normalize_synthflow_call
from connectors.synthflow.security import verify_synthflow_signature
from core.database import record_webhook_event, upsert_call
from core.models import StandardCall

router = APIRouter()


def process_synthflow_webhook_event(event_type: str, call: StandardCall) -> None:
    """Deduplicate and persist a normalized Synthflow call in the background."""
    if not call.external_id:
        return
    if not record_webhook_event(event_type, call.external_id, platform="synthflow"):
        return
    upsert_call(call)


def _derive_event_type(payload: dict[str, Any], call: StandardCall) -> str:
    if payload.get("event_id"):
        return str(payload["event_id"])
    if payload.get("event"):
        return str(payload["event"])
    return call.status or "webhook"


@router.post("/webhooks/synthflow")
async def handle_synthflow_webhook(
    request: Request,
    background_tasks: BackgroundTasks,
) -> Response:
    """Handle incoming Synthflow post-call webhook events."""
    # 1. Read exact raw request bytes before parsing JSON
    raw_body = await request.body()

    # 2. Verify Synthflow HMAC-SHA256 signature (case-insensitive header lookup)
    signature = request.headers.get("x-synthflow-signature") or request.headers.get(
        "http_synthflow_signature"
    )
    if not verify_synthflow_signature(raw_body, signature):
        raise HTTPException(status_code=401, detail="Invalid signature")

    # 3. Parse JSON safely
    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=400, detail="Invalid JSON payload") from exc

    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Invalid JSON payload")

    raw_call = (
        payload.get("call") if isinstance(payload.get("call"), dict) else payload
    )
    normalized_call = normalize_synthflow_call(raw_call)
    event_type = _derive_event_type(payload, normalized_call)

    # 4. Enqueue normalization + idempotent DB upsert into BackgroundTasks
    background_tasks.add_task(
        process_synthflow_webhook_event, event_type, normalized_call
    )

    # 5. Return 204 No Content immediately
    return Response(status_code=204)
