import json
from typing import Any

from fastapi import APIRouter, BackgroundTasks, HTTPException, Request, Response

from connectors.telnyx.normalizer import normalize_telnyx_call
from connectors.telnyx.security import verify_telnyx_signature
from core.database import record_webhook_event, upsert_call
from core.models import StandardCall

router = APIRouter()


def process_telnyx_webhook_event(event_key: str, call: StandardCall) -> None:
    """Deduplicate and persist a normalized Telnyx call in the background."""
    if not call.external_id:
        return
    if not record_webhook_event(event_key, call.external_id, platform="telnyx"):
        return
    upsert_call(call)


def _derive_event_key(payload: dict[str, Any], call: StandardCall) -> str:
    data_obj = payload.get("data")
    if isinstance(data_obj, dict):
        if data_obj.get("id"):
            return str(data_obj["id"])
        if data_obj.get("event_type"):
            return str(data_obj["event_type"])
    if payload.get("event_id"):
        return str(payload["event_id"])
    if payload.get("event_type"):
        return str(payload["event_type"])
    return call.status or "webhook"


@router.post("/webhooks/telnyx")
async def handle_telnyx_webhook(
    request: Request,
    background_tasks: BackgroundTasks,
) -> Response:
    """Handle incoming Telnyx Voice / AI Assistant webhook events."""
    # 1. Read exact raw request bytes before parsing JSON
    raw_body = await request.body()

    # 2. Verify Ed25519 signature or HMAC-SHA256 fallback
    ed25519_sig = request.headers.get("telnyx-signature-ed25519")
    timestamp = request.headers.get("telnyx-timestamp")
    hmac_sig = request.headers.get("x-telnyx-signature") or request.headers.get(
        "x-webhook-signature"
    )
    if not verify_telnyx_signature(
        raw_body=raw_body,
        ed25519_signature=ed25519_sig,
        timestamp=timestamp,
        hmac_signature=hmac_sig,
    ):
        raise HTTPException(status_code=401, detail="Invalid signature")

    # 3. Parse JSON safely
    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=400, detail="Invalid JSON payload") from exc

    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Invalid JSON payload")

    data_obj = payload.get("data")
    if isinstance(data_obj, dict) and data_obj.get("event_type") == "call.transcription":
        inner_payload = data_obj.get("payload")
        if isinstance(inner_payload, dict) and (
            inner_payload.get("is_final") is False
            or inner_payload.get("final") is False
        ):
            return Response(status_code=204)

    normalized_call = normalize_telnyx_call(payload)
    event_key = _derive_event_key(payload, normalized_call)

    # 4. Enqueue deduplication + non-destructive DB upsert into BackgroundTasks
    background_tasks.add_task(
        process_telnyx_webhook_event, event_key, normalized_call
    )

    # 5. Return 204 No Content immediately
    return Response(status_code=204)
