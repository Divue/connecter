from datetime import datetime, timezone
import math
import re
from typing import Any, Optional
from urllib.parse import urlparse

from core.models import StandardCall

_ULTRAVOX_METADATA_KEYS = (
    "event",
    "endReason",
    "billedDuration",
    "model",
    "voice",
    "temperature",
    "systemPrompt",
    "metadata",
    "sipDetails",
    "medium",
)

_STATUS_MAP = {
    "call.started": "in_progress",
    "call.joined": "in_progress",
    "call.ended": "completed",
    "call.billed": "completed",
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


def _parse_duration_value(val: Any) -> Optional[float]:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        f_val = float(val)
        return f_val if math.isfinite(f_val) else None
    if isinstance(val, str):
        s = val.strip().lower()
        if not s:
            return None
        # Handle protobuf-style duration like "45s", "45.5s", "1m30s"
        match = re.fullmatch(r"(?:(\d+(?:\.\d+)?)m)?(?:(\d+(?:\.\d+)?)s)?", s)
        if match and (match.group(1) or match.group(2)):
            mins = float(match.group(1) or 0.0)
            secs = float(match.group(2) or 0.0)
            res = mins * 60.0 + secs
            return res if math.isfinite(res) else None
        try:
            f_val = float(s)
            return f_val if math.isfinite(f_val) else None
        except (ValueError, OverflowError):
            return None
    return None


def _extract_transcript(call_obj: dict[str, Any]) -> Optional[str]:
    transcript = call_obj.get("transcript")
    if isinstance(transcript, str) and transcript.strip():
        return transcript

    messages = call_obj.get("messages")
    if isinstance(messages, list) and messages:
        lines: list[str] = []
        for msg in messages:
            if not isinstance(msg, dict):
                continue
            text = msg.get("text") or msg.get("content")
            if not isinstance(text, str) or not text.strip():
                continue
            role = msg.get("role") or msg.get("speaker") or "unknown"
            lines.append(f"{role}: {text}")
        if lines:
            return "\n".join(lines)

    return None


def _extract_durations(
    call_obj: dict[str, Any],
    started_raw: Any,
    ended_raw: Any,
) -> tuple[Optional[float], Optional[int]]:
    for key in ("billedDuration", "duration"):
        parsed = _parse_duration_value(call_obj.get(key))
        if parsed is not None:
            return round(parsed, 2), int(round(parsed * 1000))

    start_dt = _parse_iso(started_raw)
    end_dt = _parse_iso(ended_raw)
    if start_dt is not None and end_dt is not None:
        diff = max(0.0, (end_dt - start_dt).total_seconds())
        return round(diff, 2), int(round(diff * 1000))

    return None, None


def _extract_status(call_obj: dict[str, Any], event_name: Optional[str]) -> str:
    if isinstance(event_name, str) and event_name.strip():
        cleaned = event_name.strip().lower()
        if cleaned in _STATUS_MAP:
            return _STATUS_MAP[cleaned]

    if call_obj.get("endReason") or call_obj.get("ended"):
        return "completed"

    raw_status = call_obj.get("status")
    if isinstance(raw_status, str) and raw_status.strip():
        return raw_status.strip().lower()

    if call_obj.get("joined") or call_obj.get("created"):
        return "in_progress"

    return "unknown"


def normalize_ultravox_call(raw_payload: dict[str, Any]) -> StandardCall:
    """Map an Ultravox webhook lifecycle envelope or REST call object into StandardCall."""
    event_name = raw_payload.get("event")
    event_str = (
        str(event_name) if isinstance(event_name, str) and event_name.strip() else None
    )
    call_obj = (
        raw_payload.get("call")
        if isinstance(raw_payload.get("call"), dict)
        else raw_payload
    )

    external_id = str(
        call_obj.get("callId")
        or call_obj.get("call_id")
        or call_obj.get("id")
        or ""
    )
    raw_agent = call_obj.get("agentId") or call_obj.get("agent_id")
    agent_id = str(raw_agent) if raw_agent is not None else None

    started_raw = call_obj.get("created") or call_obj.get("joined")
    ended_raw = call_obj.get("ended")
    duration_seconds, duration_ms = _extract_durations(
        call_obj, started_raw, ended_raw
    )

    raw_summary = call_obj.get("summary") or call_obj.get("shortSummary")
    summary = raw_summary if isinstance(raw_summary, str) and raw_summary.strip() else None
    raw_rec = call_obj.get("recordingUrl") or call_obj.get("recording_url")
    recording_url: Optional[str] = None
    if isinstance(raw_rec, str):
        s = raw_rec.strip()
        if s and not any(ord(c) < 32 or ord(c) == 127 for c in s):
            p = urlparse(s)
            if p.scheme.lower() in ("http", "https") and bool(p.netloc):
                recording_url = s

    merged_meta_source = dict(call_obj)
    if event_str is not None:
        merged_meta_source.setdefault("event", event_str)

    raw_metadata = {
        key: merged_meta_source.get(key)
        for key in _ULTRAVOX_METADATA_KEYS
        if merged_meta_source.get(key) is not None
    }

    return StandardCall(
        external_id=external_id,
        platform="ultravox",
        agent_id=agent_id,
        transcript=_extract_transcript(call_obj),
        summary=summary,
        recording_url=recording_url,
        duration_ms=duration_ms,
        duration_seconds=duration_seconds,
        status=_extract_status(call_obj, event_str),
        started_at=str(started_raw) if isinstance(started_raw, str) and started_raw.strip() else None,
        ended_at=str(ended_raw) if isinstance(ended_raw, str) and ended_raw.strip() else None,
        raw_metadata=raw_metadata,
    )
