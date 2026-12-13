import json
from typing import Any, Optional

from fastapi import APIRouter, BackgroundTasks, HTTPException, Request, Response

from connectors.pipecat.normalizer import (
    normalize_pipecat_call,
    normalize_pipecat_otlp_traces,
)
from connectors.pipecat.security import verify_pipecat_signature
from core.database import record_webhook_event, upsert_call
from core.models import StandardCall

router = APIRouter()


def process_pipecat_webhook_event(event_type: str, call: StandardCall) -> None:
    """Deduplicate and persist a normalized Pipecat session/call in the background."""
    if not call.external_id:
        return
    if not record_webhook_event(event_type, call.external_id, platform="pipecat"):
        return
    upsert_call(call)


def _derive_event_type(
    msg_id: Optional[str],
    payload: dict[str, Any],
    call: StandardCall,
) -> str:
    if msg_id and msg_id.strip():
        return msg_id.strip()
    if payload.get("event_id"):
        return str(payload["event_id"])
    if payload.get("event_type"):
        return str(payload["event_type"])
    if payload.get("event"):
        return str(payload["event"])
    return call.status or "webhook"


@router.post("/webhooks/pipecat")
async def handle_pipecat_webhook(
    request: Request,
    background_tasks: BackgroundTasks,
) -> Response:
    """Handle incoming Pipecat Cloud or self-hosted Pipecat webhook events."""
    # 1. Read exact raw request bytes before parsing JSON
    raw_body = await request.body()

    # 2. Verify Svix / Standard Webhooks or HMAC / Bearer fallback
    svix_id = request.headers.get("svix-id")
    svix_timestamp = request.headers.get("svix-timestamp")
    svix_signature = request.headers.get("svix-signature")
    webhook_id = request.headers.get("webhook-id")
    webhook_timestamp = request.headers.get("webhook-timestamp")
    webhook_signature = request.headers.get("webhook-signature")
    hmac_sig = request.headers.get("x-pipecat-signature") or request.headers.get(
        "x-webhook-signature"
    )
    webhook_secret_header = request.headers.get("x-webhook-secret")
    authorization = request.headers.get("authorization")

    if not verify_pipecat_signature(
        raw_body=raw_body,
        svix_id=svix_id,
        svix_timestamp=svix_timestamp,
        svix_signature=svix_signature,
        webhook_id=webhook_id,
        webhook_timestamp=webhook_timestamp,
        webhook_signature=webhook_signature,
        hmac_signature=hmac_sig,
        webhook_secret_header=webhook_secret_header,
        authorization=authorization,
    ):
        raise HTTPException(status_code=401, detail="Invalid signature")

    # 3. Parse JSON safely
    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=400, detail="Invalid JSON payload") from exc

    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="JSON payload must be an object")

    webhook_test = request.headers.get("webhook-test")
    normalized_call = normalize_pipecat_call(payload, webhook_test=webhook_test)
    msg_id = svix_id or webhook_id
    event_type = _derive_event_type(msg_id, payload, normalized_call)

    # 4. Enqueue deduplication + non-destructive DB upsert into BackgroundTasks
    background_tasks.add_task(
        process_pipecat_webhook_event, event_type, normalized_call
    )

    # 5. Return 204 No Content immediately
    return Response(status_code=204)


def process_pipecat_otlp_traces(
    msg_id: Optional[str],
    calls: list[StandardCall],
) -> None:
    """Deduplicate and upsert OTLP trace-derived Pipecat calls in the background."""
    for call in calls:
        if not call.external_id:
            continue
        event_key = msg_id.strip() if msg_id and msg_id.strip() else "otlp_trace"
        if record_webhook_event(event_key, call.external_id, platform="pipecat"):
            upsert_call(call)


@router.post("/webhooks/pipecat/traces")
async def handle_pipecat_otlp_traces(
    request: Request,
    background_tasks: BackgroundTasks,
) -> Response:
    """Handle OpenTelemetry OTLP/HTTP JSON trace payloads from pipecat-ai[tracing]."""
    raw_body = await request.body()

    svix_id = request.headers.get("svix-id")
    svix_timestamp = request.headers.get("svix-timestamp")
    svix_signature = request.headers.get("svix-signature")
    webhook_id = request.headers.get("webhook-id")
    webhook_timestamp = request.headers.get("webhook-timestamp")
    webhook_signature = request.headers.get("webhook-signature")
    hmac_sig = request.headers.get("x-pipecat-signature") or request.headers.get(
        "x-webhook-signature"
    )
    webhook_secret_header = request.headers.get("x-webhook-secret")
    authorization = request.headers.get("authorization")

    if not verify_pipecat_signature(
        raw_body=raw_body,
        svix_id=svix_id,
        svix_timestamp=svix_timestamp,
        svix_signature=svix_signature,
        webhook_id=webhook_id,
        webhook_timestamp=webhook_timestamp,
        webhook_signature=webhook_signature,
        hmac_signature=hmac_sig,
        webhook_secret_header=webhook_secret_header,
        authorization=authorization,
    ):
        raise HTTPException(status_code=401, detail="Invalid signature")

    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=400, detail="Invalid JSON payload") from exc

    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="JSON payload must be an object")

    calls = normalize_pipecat_otlp_traces(payload)
    msg_id = svix_id or webhook_id
    background_tasks.add_task(process_pipecat_otlp_traces, msg_id, calls)
    return Response(status_code=204)
