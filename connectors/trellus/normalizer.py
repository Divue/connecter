from datetime import datetime, timezone
import math
import re
from typing import Any, Optional
from urllib.parse import urlparse

from core.models import StandardCall

_TRELLUS_METADATA_KEYS = (
    "disposition",
    "outcome",
    "prospect_phone",
    "prospect_name",
    "rep_email",
    "coaching_insights",
    "objections_detected",
    "talk_ratio",
    "sentiment",
    "scorecard",
    "crm_sync_status",
    "metadata",
    "contact_name",
    "target_number",
    "purpose",
    "rep",
)

_STATUS_MAP = {
    "call.started": "in_progress",
    "started": "in_progress",
    "in_progress": "in_progress",
    "call.completed": "completed",
    "call.ended": "completed",
    "call.analyzed": "completed",
    "completed": "completed",
    "ended": "completed",
    "analyzed": "completed",
}


def _unwrap_payload(raw_payload: dict[str, Any]) -> tuple[dict[str, Any], Optional[str]]:
    event_name = raw_payload.get("event") or raw_payload.get("event_type")
    event_str = (
        str(event_name) if isinstance(event_name, str) and event_name.strip() else None
    )

    if isinstance(raw_payload.get("data"), dict):
        return raw_payload["data"], event_str
    if isinstance(raw_payload.get("call"), dict):
        return raw_payload["call"], event_str
    return raw_payload, event_str


_SPEAKER_TS_RE = re.compile(
    r"^(Rep|Contact|Prospect)\s*\(\d+(?:\.\d+)?\s*-\s*\d+(?:\.\d+)?\)\s*:\s*",
    re.MULTILINE,
)


def _clean_speaker_timestamps(text: str) -> str:
    return _SPEAKER_TS_RE.sub(r"\1: ", text)


def _extract_transcript(call_obj: dict[str, Any]) -> Optional[str]:
    transcript = call_obj.get("transcript")
    if isinstance(transcript, str) and transcript.strip():
        return _clean_speaker_timestamps(transcript)

    for key in ("utterances", "transcript_segments", "messages"):
        items = call_obj.get(key)
        if isinstance(items, list) and items:
            lines: list[str] = []
            for turn in items:
                if not isinstance(turn, dict):
                    continue
                text = turn.get("text") or turn.get("content") or turn.get("message")
                if not isinstance(text, str) or not text.strip():
                    continue
                speaker = (
                    turn.get("speaker")
                    or turn.get("role")
                    or turn.get("user")
                    or "unknown"
                )
                lines.append(f"{speaker}: {text}")
            if lines:
                return "\n".join(lines)

    return None


def _extract_summary(call_obj: dict[str, Any]) -> Optional[str]:
    for key in ("summary", "call_summary", "notes", "ai_summary"):
        val = call_obj.get(key)
        if isinstance(val, str) and val.strip():
            return val
    return None


def _extract_durations(call_obj: dict[str, Any]) -> tuple[Optional[float], Optional[int]]:
    sec_val = call_obj.get("duration_seconds")
    if sec_val is None:
        sec_val = call_obj.get("duration")

    if sec_val is not None and not isinstance(sec_val, bool):
        try:
            val = float(sec_val)
            if math.isfinite(val):
                seconds = round(val, 2)
                ms = int(round(val * 1000))
                return seconds, ms
        except (TypeError, ValueError, OverflowError):
            pass

    ms_val = call_obj.get("duration_ms")
    if ms_val is not None and not isinstance(ms_val, bool):
        try:
            val = float(ms_val)
            if math.isfinite(val):
                ms = int(round(val))
                seconds = round(ms / 1000.0, 2)
                return seconds, ms
        except (TypeError, ValueError, OverflowError):
            pass

    return None, None


def _extract_status(call_obj: dict[str, Any], event_name: Optional[str]) -> str:
    raw_status = (
        call_obj.get("status")
        or call_obj.get("call_status")
        or event_name
        or call_obj.get("disposition")
    )
    if isinstance(raw_status, str) and raw_status.strip():
        cleaned = raw_status.strip().lower()
        return _STATUS_MAP.get(cleaned, cleaned)
    return "unknown"


def _format_timestamp(value: Any) -> Optional[str]:
    if value is None or isinstance(value, bool):
        return None

    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return None
        if not stripped.isdigit():
            return stripped
        num_val = float(stripped)
    elif isinstance(value, (int, float)):
        num_val = float(value)
    else:
        return None

    try:
        if num_val > 1e12:
            num_val /= 1000.0
        return (
            datetime.fromtimestamp(num_val, tz=timezone.utc)
            .isoformat()
            .replace("+00:00", "Z")
        )
    except (ValueError, OverflowError, OSError):
        return None


def normalize_trellus_call(raw_payload: dict[str, Any]) -> StandardCall:
    """Map a Trellus webhook or REST call object into StandardCall."""
    call_obj, event_name = _unwrap_payload(raw_payload)

    external_id = str(
        call_obj.get("session_id")
        or call_obj.get("unique_id")
        or call_obj.get("custom_id")
        or call_obj.get("call_id")
        or call_obj.get("id")
        or ""
    )
    raw_agent = (
        call_obj.get("agent_id")
        or call_obj.get("user_id")
        or call_obj.get("rep_id")
    )
    agent_id = str(raw_agent) if raw_agent is not None else None

    duration_seconds, duration_ms = _extract_durations(call_obj)

    started_raw = (
        call_obj.get("started_at")
        or call_obj.get("start_time")
        or call_obj.get("created_at")
    )
    ended_raw = call_obj.get("ended_at") or call_obj.get("end_time")

    raw_metadata = {
        key: call_obj.get(key)
        for key in _TRELLUS_METADATA_KEYS
        if call_obj.get(key) is not None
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
        platform="trellus",
        agent_id=agent_id,
        transcript=_extract_transcript(call_obj),
        summary=_extract_summary(call_obj),
        recording_url=recording_url,
        duration_ms=duration_ms,
        duration_seconds=duration_seconds,
        status=_extract_status(call_obj, event_name),
        started_at=_format_timestamp(started_raw),
        ended_at=_format_timestamp(ended_raw),
        raw_metadata=raw_metadata,
    )
