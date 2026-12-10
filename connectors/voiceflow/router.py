import json
from typing import Any, Optional

from fastapi import APIRouter, BackgroundTasks, HTTPException, Request, Response

from connectors.voiceflow.normalizer import normalize_voiceflow_call
from connectors.voiceflow.security import verify_voiceflow_signature
from core.database import record_webhook_event, upsert_call
from core.models import StandardCall

router = APIRouter()


def process_voiceflow_webhook_event(event_key: str, call: StandardCall) -> None:
    """Deduplicate and persist a normalized Voiceflow call in the background."""
    if not call.external_id:
        return
    if not record_webhook_event(event_key, call.external_id, platform="voiceflow"):
        return
    upsert_call(call)


def _derive_event_key(
    svix_id: Optional[str],
    payload: dict[str, Any],
    call: StandardCall,
) -> str:
    if svix_id and svix_id.strip():
        return svix_id.strip()
    if payload.get("type"):
        return str(payload["type"])
    return call.status or "webhook"


@router.post("/webhooks/voiceflow")
async def handle_voiceflow_webhook(
    request: Request,
    background_tasks: BackgroundTasks,
) -> Response:
    """Handle incoming Voiceflow monitoring / lifecycle webhook events."""
    # 1. Read exact raw request bytes before parsing JSON
    raw_body = await request.body()

    # 2. Verify Svix signature or HMAC-SHA256 fallback
    svix_id = request.headers.get("svix-id")
    svix_timestamp = request.headers.get("svix-timestamp")
    svix_signature = request.headers.get("svix-signature")
    hmac_sig = request.headers.get("x-voiceflow-signature") or request.headers.get(
        "x-webhook-signature"
    )
    if not verify_voiceflow_signature(
        raw_body=raw_body,
        svix_id=svix_id,
        svix_timestamp=svix_timestamp,
        svix_signature=svix_signature,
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

    normalized_call = normalize_voiceflow_call(payload)
    event_key = _derive_event_key(svix_id, payload, normalized_call)

    # 4. Enqueue deduplication + non-destructive DB upsert into BackgroundTasks
    background_tasks.add_task(
        process_voiceflow_webhook_event, event_key, normalized_call
    )

    # 5. Return 204 No Content immediately
    return Response(status_code=204)
