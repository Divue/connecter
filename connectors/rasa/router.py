import json
from typing import Any, Optional

from fastapi import APIRouter, BackgroundTasks, HTTPException, Query, Request, Response

from connectors.rasa.normalizer import _parse_datetime, normalize_rasa_call
from connectors.rasa.security import verify_rasa_signature
from core.database import (
    _DB_WRITE_LOCK,
    _get_connection,
    _sanitize_json_value,
    record_webhook_event,
    upsert_call,
)
from core.models import StandardCall

router = APIRouter()


def process_rasa_webhook_event(
    event_type: str,
    call: StandardCall,
    is_incremental: bool = False,
) -> None:
    """Deduplicate, accumulate incremental broker turns if needed, and upsert."""
    clean_id = call.external_id.strip() if isinstance(call.external_id, str) else ""
    if not clean_id:
        return
    if not record_webhook_event(event_type, clean_id, platform="rasa"):
        return

    if is_incremental:
        with _DB_WRITE_LOCK:
            with _get_connection() as conn:
                existing = conn.execute(
                    "SELECT transcript, started_at, ended_at, raw_metadata FROM calls WHERE platform = ? AND external_id = ?",
                    ("rasa", clean_id),
                ).fetchone()

                if existing:
                    # Preserve original started_at across incremental events
                    if existing["started_at"]:
                        call.started_at = None

                    # Append incremental transcript line without overwriting earlier turns
                    existing_tx = existing["transcript"]
                    if call.transcript:
                        if existing_tx:
                            call.transcript = f"{existing_tx}\n{call.transcript}"

                    # Accumulate tool_calls & actions in raw_metadata
                    if existing["raw_metadata"]:
                        try:
                            old_meta = _sanitize_json_value(json.loads(existing["raw_metadata"]))
                            if isinstance(old_meta, dict):
                                for list_key in ("tool_calls", "actions"):
                                    old_items = old_meta.get(list_key)
                                    new_items = call.raw_metadata.get(list_key)
                                    if isinstance(old_items, list) and isinstance(new_items, list):
                                        call.raw_metadata[list_key] = old_items + new_items
                        except (json.JSONDecodeError, TypeError):
                            pass

                    # Compute duration if ended_at arrived after an earlier started_at
                    if (
                        call.duration_seconds is None
                        and call.ended_at
                        and existing["started_at"]
                    ):
                        st_dt = _parse_datetime(existing["started_at"])
                        en_dt = _parse_datetime(call.ended_at)
                        if st_dt is not None and en_dt is not None:
                            diff = (en_dt - st_dt).total_seconds()
                            if diff >= 0:
                                call.duration_seconds = round(diff, 3)
                                call.duration_ms = int(round(diff * 1000))

            upsert_call(call)
    else:
        upsert_call(call)


def _derive_event_type(payload: dict[str, Any], call: StandardCall) -> str:
    inner: dict[str, Any] = payload
    for wrapper_key in ("data", "tracker"):
        candidate = payload.get(wrapper_key)
        if isinstance(candidate, dict):
            inner = candidate
            break

    event_id = inner.get("event_id") or payload.get("event_id")
    if event_id:
        return str(event_id)
    message_id = inner.get("message_id") or payload.get("message_id")
    if message_id:
        return str(message_id)
    ev = (
        inner.get("event")
        or inner.get("event_type")
        or payload.get("event")
        or payload.get("event_type")
    )
    ts = inner.get("timestamp") if inner.get("timestamp") is not None else payload.get("timestamp")
    if ev and ts is not None:
        return f"{ev}:{ts}"
    if ev:
        return str(ev)
    return call.status or "webhook"


@router.post("/webhooks/rasa")
async def handle_rasa_webhook(
    request: Request,
    background_tasks: BackgroundTasks,
    agent_name: Optional[str] = Query(default=None),
    token: Optional[str] = Query(default=None),
) -> Response:
    """Handle incoming Rasa Pro / Mantle event broker or tracker payloads."""
    # 1. Read exact raw request bytes before parsing JSON
    raw_body = await request.body()

    # 2. Verify HMAC, header token, Bearer, or ?token=
    signature = request.headers.get("x-rasa-signature") or request.headers.get(
        "x-webhook-signature"
    )
    webhook_secret_header = request.headers.get("x-webhook-secret")
    rasa_token_header = request.headers.get("x-rasa-token")
    authorization = request.headers.get("authorization")

    if not verify_rasa_signature(
        raw_body=raw_body,
        signature=signature,
        webhook_secret_header=webhook_secret_header,
        rasa_token_header=rasa_token_header,
        authorization=authorization,
        query_token=token,
    ):
        raise HTTPException(status_code=401, detail="Invalid signature")

    # 3. Parse JSON safely
    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=400, detail="Invalid JSON payload") from exc

    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="JSON payload must be an object")

    inner = payload.get("data") if isinstance(payload.get("data"), dict) else payload
    is_incremental = bool(
        (inner.get("event") or inner.get("event_type") or payload.get("event") or payload.get("event_type"))
        and not isinstance(inner.get("events"), list)
        and not isinstance(payload.get("events"), list)
    )

    normalized_call = normalize_rasa_call(payload, agent_name=agent_name)
    event_type = _derive_event_type(payload, normalized_call)

    # 4. Enqueue deduplication + incremental accumulation + upsert in BackgroundTasks
    background_tasks.add_task(
        process_rasa_webhook_event, event_type, normalized_call, is_incremental
    )

    # 5. Return 204 No Content immediately
    return Response(status_code=204)
