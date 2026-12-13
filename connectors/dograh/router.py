import ipaddress
import json
import os
import socket
from typing import Any, Optional
from urllib.parse import urlparse

import httpx
from fastapi import APIRouter, BackgroundTasks, HTTPException, Query, Request, Response

from connectors.dograh.normalizer import format_dograh_messages, normalize_dograh_call
from connectors.dograh.security import verify_dograh_signature
from core.database import record_webhook_event, upsert_call
from core.models import StandardCall

router = APIRouter()

_MAX_TRANSCRIPT_BYTES = 2 * 1024 * 1024  # 2 MB cap


def _is_forbidden_ip(ip: ipaddress._BaseAddress) -> bool:
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_unspecified
        or ip.is_reserved
    )


def _is_safe_public_url(url: str) -> bool:
    """Validate http/https URL and block loopback/private/link-local/metadata hosts."""
    try:
        parsed = urlparse(url)
    except Exception:
        return False
    if parsed.scheme.lower() not in ("http", "https"):
        return False
    hostname = parsed.hostname
    if not hostname:
        return False
    clean_host = hostname.strip().rstrip(".").lower()
    if not clean_host or clean_host in ("localhost", "metadata.google.internal"):
        return False

    try:
        ip_obj = ipaddress.ip_address(clean_host)
        return not _is_forbidden_ip(ip_obj)
    except ValueError:
        pass

    try:
        addr_infos = socket.getaddrinfo(clean_host, None)
    except OSError:
        return False

    if not addr_infos:
        return False
    for info in addr_infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        ip_str = sockaddr[0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            return False
        if _is_forbidden_ip(ip_obj):
            return False
    return True


async def _hydrate_transcript_from_url(transcript_url: str) -> Optional[str]:
    """Fetch transcript text/JSON from transcript_url safely with SSRF and size guards."""
    if not _is_safe_public_url(transcript_url):
        return None
    try:
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
            async with client.stream("GET", transcript_url) as resp:
                resp.raise_for_status()
                chunks: list[bytes] = []
                total = 0
                async for chunk in resp.aiter_bytes():
                    total += len(chunk)
                    if total > _MAX_TRANSCRIPT_BYTES:
                        return None
                    chunks.append(chunk)
                raw_bytes = b"".join(chunks)
                raw_text = raw_bytes.decode("utf-8", errors="replace")

                content_type = resp.headers.get("content-type", "").lower()
                if "json" in content_type or raw_text.lstrip().startswith(("{", "[")):
                    try:
                        data = json.loads(raw_text)
                        if isinstance(data, dict):
                            if isinstance(data.get("transcript"), str) and data["transcript"].strip():
                                return data["transcript"].strip()
                            for key in ("messages", "turns", "conversation"):
                                formatted = format_dograh_messages(data.get(key))
                                if formatted:
                                    return formatted
                        elif isinstance(data, list):
                            formatted = format_dograh_messages(data)
                            if formatted:
                                return formatted
                    except Exception:
                        pass
                text = raw_text.strip()
                return text if text else None
    except Exception:
        return None


async def process_dograh_webhook_event(event_type: str, call: StandardCall) -> None:
    """Deduplicate, optionally hydrate transcript_url, and upsert Dograh call."""
    clean_id = call.external_id.strip() if isinstance(call.external_id, str) else ""
    if not clean_id:
        return
    if not record_webhook_event(event_type, clean_id, platform="dograh"):
        return

    tx_url = call.raw_metadata.get("transcript_url")
    should_fetch = os.getenv("DOGRAH_FETCH_TRANSCRIPT_URL", "").strip().lower() == "true"
    if not call.transcript and isinstance(tx_url, str) and tx_url and should_fetch:
        hydrated = await _hydrate_transcript_from_url(tx_url)
        if hydrated:
            call.transcript = hydrated

    upsert_call(call)


def _derive_event_type(payload: dict[str, Any], call: StandardCall) -> str:
    if payload.get("event_id"):
        return str(payload["event_id"])
    if payload.get("event"):
        return str(payload["event"])
    if payload.get("event_type"):
        return str(payload["event_type"])
    return call.status or "webhook"


@router.post("/webhooks/dograh")
async def handle_dograh_webhook(
    request: Request,
    background_tasks: BackgroundTasks,
    agent_name: Optional[str] = Query(default=None),
) -> Response:
    """Handle incoming Dograh Webhook Node payloads."""
    # 1. Read exact raw request bytes before parsing JSON
    raw_body = await request.body()

    # 2. Verify HMAC-SHA256 or Webhook Node auth headers
    signature = request.headers.get("x-dograh-signature") or request.headers.get(
        "x-webhook-signature"
    )
    webhook_secret_header = request.headers.get("x-webhook-secret")
    api_key_header = request.headers.get("x-api-key")
    authorization = request.headers.get("authorization")

    if not verify_dograh_signature(
        raw_body=raw_body,
        signature=signature,
        webhook_secret_header=webhook_secret_header,
        api_key_header=api_key_header,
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

    normalized_call = normalize_dograh_call(payload, agent_name=agent_name)
    event_type = _derive_event_type(payload, normalized_call)

    # 4. Enqueue deduplication + optional hydration + upsert in BackgroundTasks
    background_tasks.add_task(
        process_dograh_webhook_event, event_type, normalized_call
    )

    # 5. Return 204 No Content immediately
    return Response(status_code=204)
