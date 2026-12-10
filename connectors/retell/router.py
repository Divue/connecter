import json

from fastapi import APIRouter, BackgroundTasks, HTTPException, Request, Response

from connectors.retell.normalizer import normalize_retell_call
from connectors.retell.security import verify_retell_signature
from core.database import record_webhook_event, upsert_call
from core.models import StandardCall

router = APIRouter()


def process_retell_webhook_event(event_type: str, call: StandardCall) -> None:
    """Deduplicate and persist a normalized Retell call in the background."""
    if not call.external_id:
        return
    if not record_webhook_event(event_type, call.external_id, platform="retell"):
        return
    upsert_call(call)


@router.post("/webhooks/retell")
async def handle_retell_webhook(
    request: Request,
    background_tasks: BackgroundTasks,
) -> Response:
    """Handle incoming Retell AI webhook events."""
    # 1. Read exact raw request bytes before parsing JSON
    raw_body = await request.body()

    # 2. Verify X-Retell-Signature
    signature = request.headers.get("x-retell-signature")
    if not verify_retell_signature(raw_body, signature):
        raise HTTPException(status_code=401, detail="Invalid signature")

    # 3. Parse JSON safely
    try:
        post_data = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=400, detail="Invalid JSON payload") from exc

    if not isinstance(post_data, dict):
        raise HTTPException(status_code=400, detail="Invalid JSON payload")

    event_type = str(post_data.get("event") or "unknown")
    raw_call = post_data.get("call")
    if not isinstance(raw_call, dict):
        raw_call = {}

    normalized_call = normalize_retell_call(raw_call)

    # 4. Enqueue processing + DB upsert in background
    background_tasks.add_task(process_retell_webhook_event, event_type, normalized_call)

    # 5. Return 204 No Content immediately
    return Response(status_code=204)
