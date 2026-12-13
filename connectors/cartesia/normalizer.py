from datetime import datetime, timezone
import math
from typing import Any, Optional
from urllib.parse import urlparse

from core.models import StandardCall

_CARTESIA_METADATA_KEYS = (
    "event",
    "voice_id",
    "model_id",
    "language",
    "from_number",
    "to_number",
    "direction",
    "end_reason",
    "metrics",
    "latency",
    "metadata",
)

_STATUS_MAP = {
    "call.started": "in_progress",
    "active": "in_progress",
    "in_progress": "in_progress",
    "call.ended": "completed",
    "call.analyzed": "completed",
    "completed": "completed",
}


def _unwrap_payload(raw_payload: dict[str, Any]) -> tuple[dict[str, Any], Optional[str]]:
    event_name = raw_payload.get("event") or raw_payload.get("event_type")
    event_str = (
        str(event_name) if isinstance(event_name, str) and event_name.strip() else None
    )
    if isinstance(raw_payload.get("data"), dict):
        return raw_payload["data"], event_str
    return raw_payload, event_str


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


def _extract_transcript(call_obj: dict[str, Any]) -> Optional[str]:
    transcript = call_obj.get("transcript")
    if isinstance(transcript, str) and transcript.strip():
        return transcript

    for key in ("messages", "turns"):
        items = call_obj.get(key)
        if isinstance(items, list) and items:
            lines: list[str] = []
            for turn in items:
                if not isinstance(turn, dict):
                    continue
                text = turn.get("content") or turn.get("text") or turn.get("message")
                if not isinstance(text, str) or not text.strip():
                    continue
                role = turn.get("role") or turn.get("speaker") or "unknown"
                lines.append(f"{role}: {text}")
            if lines:
                return "\n".join(lines)

    return None


def _extract_summary(call_obj: dict[str, Any]) -> Optional[str]:
    summary = call_obj.get("summary") or call_obj.get("call_summary")
    if isinstance(summary, str) and summary.strip():
        return summary
    analysis = call_obj.get("analysis")
    if isinstance(analysis, dict):
        nested = analysis.get("summary")
        if isinstance(nested, str) and nested.strip():
            return nested
    return None


def _extract_durations(
    call_obj: dict[str, Any],
    start_raw: Any,
    end_raw: Any,
) -> tuple[Optional[float], Optional[int]]:
    for key in ("duration_seconds", "duration"):
        val = call_obj.get(key)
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


def normalize_cartesia_call(raw_payload: dict[str, Any]) -> StandardCall:
    """Map a Cartesia Line Voice Agent webhook or REST /agents/calls object into StandardCall."""
    call_obj, event_name = _unwrap_payload(raw_payload)

    external_id = str(
        call_obj.get("call_id")
        or call_obj.get("id")
        or call_obj.get("session_id")
        or ""
    )
    raw_agent = call_obj.get("agent_id")
    agent_id = str(raw_agent) if raw_agent is not None else None

    start_raw = call_obj.get("start_time") or call_obj.get("started_at")
    end_raw = call_obj.get("end_time") or call_obj.get("ended_at")
    duration_seconds, duration_ms = _extract_durations(call_obj, start_raw, end_raw)

    raw_status = call_obj.get("status") or event_name
    if isinstance(raw_status, str) and raw_status.strip():
        cleaned = raw_status.strip().lower()
        status = _STATUS_MAP.get(cleaned, cleaned)
    else:
        status = "unknown"

    merged_meta = dict(call_obj)
    if event_name is not None:
        merged_meta.setdefault("event", event_name)

    raw_metadata = {
        key: merged_meta.get(key)
        for key in _CARTESIA_METADATA_KEYS
        if merged_meta.get(key) is not None
    }

    raw_rec = call_obj.get("recording_url") or call_obj.get("audio_url")
    recording_url: Optional[str] = None
    if isinstance(raw_rec, str):
        s = raw_rec.strip()
        if s and not any(ord(c) < 32 or ord(c) == 127 for c in s):
            p = urlparse(s)
            if p.scheme.lower() in ("http", "https") and bool(p.netloc):
                recording_url = s

    return StandardCall(
        external_id=external_id,
        platform="cartesia",
        agent_id=agent_id,
        transcript=_extract_transcript(call_obj),
        summary=_extract_summary(call_obj),
        recording_url=recording_url,
        duration_ms=duration_ms,
        duration_seconds=duration_seconds,
        status=status,
        started_at=str(start_raw) if isinstance(start_raw, str) and start_raw.strip() else None,
        ended_at=str(end_raw) if isinstance(end_raw, str) and end_raw.strip() else None,
        raw_metadata=raw_metadata,
    )
