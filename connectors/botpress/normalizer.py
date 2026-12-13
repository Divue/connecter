from datetime import datetime, timezone
import math
from typing import Any, Optional
from urllib.parse import urlparse

from core.models import StandardCall

_BOTPRESS_METADATA_KEYS = (
    "type",
    "integration",
    "channel",
    "userId",
    "tags",
    "state",
    "metadata",
)

_STATUS_MAP = {
    "conversation.started": "in_progress",
    "in_progress": "in_progress",
    "conversation.ended": "completed",
    "call.ended": "completed",
    "closed": "completed",
    "completed": "completed",
}


def _parse_iso(value: Any) -> Optional[datetime]:
    if not isinstance(value, str) or not value.strip():
        return None
    stripped = value.strip()
    try:
        iso = stripped[:-1] + "+00:00" if stripped.endswith("Z") else stripped
        dt = datetime.fromisoformat(iso)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _extract_transcript(data_obj: dict[str, Any]) -> Optional[str]:
    transcript = data_obj.get("transcript")
    if isinstance(transcript, str) and transcript.strip():
        return transcript

    messages = data_obj.get("messages")
    if isinstance(messages, list) and messages:
        lines: list[str] = []
        for msg in messages:
            if not isinstance(msg, dict):
                continue
            payload = msg.get("payload")
            text = (
                (payload.get("text") if isinstance(payload, dict) else None)
                or msg.get("text")
                or msg.get("content")
            )
            if not isinstance(text, str) or not text.strip():
                continue
            speaker = (
                msg.get("direction")
                or msg.get("role")
                or msg.get("userId")
                or "unknown"
            )
            lines.append(f"{speaker}: {text}")
        if lines:
            return "\n".join(lines)

    return None


def _extract_summary(data_obj: dict[str, Any]) -> Optional[str]:
    summary = data_obj.get("summary")
    if isinstance(summary, str) and summary.strip():
        return summary
    for container_key in ("tags", "metadata"):
        container = data_obj.get(container_key)
        if isinstance(container, dict):
            val = container.get("summary")
            if isinstance(val, str) and val.strip():
                return val
    return None


def _safe_url(val: Any) -> Optional[str]:
    if isinstance(val, str):
        s = val.strip()
        if s and not any(ord(c) < 32 or ord(c) == 127 for c in s):
            p = urlparse(s)
            if p.scheme.lower() in ("http", "https") and bool(p.netloc):
                return s
    return None


def _extract_recording_url(data_obj: dict[str, Any]) -> Optional[str]:
    for key in ("recording_url", "recordingUrl"):
        u = _safe_url(data_obj.get(key))
        if u is not None:
            return u
    tags = data_obj.get("tags")
    if isinstance(tags, dict):
        u = _safe_url(tags.get("recording_url") or tags.get("recordingUrl"))
        if u is not None:
            return u
    return None


def _extract_durations(
    data_obj: dict[str, Any],
    start_raw: Any,
    end_raw: Any,
) -> tuple[Optional[float], Optional[int]]:
    for key in ("duration", "duration_seconds"):
        val = data_obj.get(key)
        if val is not None and not isinstance(val, bool):
            try:
                f_val = float(val)
                if math.isfinite(f_val):
                    seconds = round(f_val, 2)
                    return seconds, int(round(f_val * 1000))
            except (TypeError, ValueError, OverflowError):
                pass

    start_dt = _parse_iso(start_raw)
    end_dt = _parse_iso(end_raw)
    if start_dt is not None and end_dt is not None:
        diff = max(0.0, (end_dt - start_dt).total_seconds())
        return round(diff, 2), int(round(diff * 1000))

    return None, None


def normalize_botpress_call(raw_payload: dict[str, Any]) -> StandardCall:
    """Map a Botpress webhook or REST /v1/chat/conversations object into StandardCall."""
    event_type = raw_payload.get("type")
    event_str = (
        str(event_type) if isinstance(event_type, str) and event_type.strip() else None
    )
    data_obj = (
        raw_payload.get("data")
        if isinstance(raw_payload.get("data"), dict)
        else raw_payload
    )

    external_id = str(
        data_obj.get("conversationId")
        or data_obj.get("call_id")
        or data_obj.get("id")
        or ""
    )
    raw_agent = data_obj.get("botId") or data_obj.get("bot_id") or data_obj.get("agent_id")
    agent_id = str(raw_agent) if raw_agent is not None else None

    start_raw = data_obj.get("createdAt") or data_obj.get("startedAt")
    end_raw = data_obj.get("endedAt") or data_obj.get("updatedAt")
    duration_seconds, duration_ms = _extract_durations(data_obj, start_raw, end_raw)

    raw_status = event_str or data_obj.get("status")
    if isinstance(raw_status, str) and raw_status.strip():
        cleaned = raw_status.strip().lower()
        status = _STATUS_MAP.get(cleaned, cleaned)
    else:
        status = "unknown"

    merged_meta = dict(data_obj)
    if event_str is not None:
        merged_meta.setdefault("type", event_str)

    raw_metadata = {
        key: merged_meta.get(key)
        for key in _BOTPRESS_METADATA_KEYS
        if merged_meta.get(key) is not None
    }

    return StandardCall(
        external_id=external_id,
        platform="botpress",
        agent_id=agent_id,
        transcript=_extract_transcript(data_obj),
        summary=_extract_summary(data_obj),
        recording_url=_extract_recording_url(data_obj),
        duration_ms=duration_ms,
        duration_seconds=duration_seconds,
        status=status,
        started_at=str(start_raw) if isinstance(start_raw, str) and start_raw.strip() else None,
        ended_at=str(end_raw) if isinstance(end_raw, str) and end_raw.strip() else None,
        raw_metadata=raw_metadata,
    )
