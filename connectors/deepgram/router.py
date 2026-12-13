import json
from typing import Any, Optional

from fastapi import APIRouter, BackgroundTasks, HTTPException, Query, Request, Response

from connectors.deepgram.normalizer import normalize_deepgram_call
from connectors.deepgram.security import verify_deepgram_signature
from core.database import record_webhook_event, upsert_call
from core.models import StandardCall

router = APIRouter()


def process_deepgram_webhook_event(event_type: str, call: StandardCall) -> None:
    """Deduplicate and persist a normalized Deepgram call in the background."""
    if not call.external_id or not call.external_id.strip():
        return
    if not record_webhook_event(event_type, call.external_id, platform="deepgram"):
        return
    upsert_call(call)


def _derive_event_type(payload: dict[str, Any], call: StandardCall) -> str:
    if payload.get("event_id"):
        return str(payload["event_id"])
    if payload.get("event_type"):
        return str(payload["event_type"])
    if payload.get("event"):
        return str(payload["event"])
    if payload.get("type"):
        return str(payload["type"])
    if isinstance(payload.get("results"), dict):
        return "callback"
    return call.status or "webhook"


async def _handle_deepgram_request(
    request: Request,
    background_tasks: BackgroundTasks,
    agent_name: Optional[str],
) -> Response:
    # 1. Read exact raw request bytes before parsing JSON
    raw_body = await request.body()

    # 2. Verify Basic Auth, dg-token, or HMAC/Bearer fallback
    authorization = request.headers.get("authorization")
    signature = request.headers.get("x-deepgram-signature") or request.headers.get(
        "x-webhook-signature"
    )
    webhook_secret_header = request.headers.get("x-webhook-secret")
    dg_token = request.headers.get("dg-token")

    if not verify_deepgram_signature(
        raw_body=raw_body,
        authorization=authorization,
        signature=signature,
        webhook_secret_header=webhook_secret_header,
        dg_token=dg_token,
    ):
        raise HTTPException(status_code=401, detail="Invalid signature")

    # 3. Parse JSON safely
    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=400, detail="Invalid JSON payload") from exc

    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="JSON payload must be an object")

    normalized_call = normalize_deepgram_call(payload, agent_name=agent_name)
    event_type = _derive_event_type(payload, normalized_call)

    # 4. Enqueue deduplication + non-destructive DB upsert into BackgroundTasks
    background_tasks.add_task(
        process_deepgram_webhook_event, event_type, normalized_call
    )

    # 5. Return 204 No Content immediately
    return Response(status_code=204)


@router.post("/webhooks/deepgram")
async def handle_deepgram_post(
    request: Request,
    background_tasks: BackgroundTasks,
    agent_name: Optional[str] = Query(default=None),
) -> Response:
    """Handle incoming Deepgram POST webhooks/callbacks."""
    return await _handle_deepgram_request(request, background_tasks, agent_name)


@router.put("/webhooks/deepgram")
async def handle_deepgram_put(
    request: Request,
    background_tasks: BackgroundTasks,
    agent_name: Optional[str] = Query(default=None),
) -> Response:
    """Handle incoming Deepgram PUT callbacks (callback_method=put)."""
    return await _handle_deepgram_request(request, background_tasks, agent_name)
