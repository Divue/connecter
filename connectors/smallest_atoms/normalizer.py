from datetime import datetime, timezone
import math
from typing import Any, Optional
from urllib.parse import urlparse

from core.models import StandardCall

_ATOMS_METADATA_KEYS = (
    "disconnectionReason",
    "fromNumber",
    "toNumber",
    "direction",
    "variables",
    "post_call_analysis",
    "metrics",
    "cost",
    "language",
    "voice_id",
    "conversationType",
    "toolCallPayloadsOmitted",
    "delivery_id",
    "callData",
    "metadata",
)

_STATUS_MAP = {
    "call.started": "in_progress",
    "started": "in_progress",
    "in_progress": "in_progress",
    "call.ended": "completed",
    "call.completed": "completed",
    "ended": "completed",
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


def _extract_transcript(call_obj: dict[str, Any]) -> Optional[str]:
    transcript = call_obj.get("transcript")
    if isinstance(transcript, str) and transcript.strip():
        return transcript
    if isinstance(transcript, list) and transcript:
        lines: list[str] = []
        for turn in transcript:
            if not isinstance(turn, dict):
                continue
            text = turn.get("content") or turn.get("text") or turn.get("message")
            if not isinstance(text, str) or not text.strip():
                continue
            role = turn.get("role") or turn.get("speaker") or "unknown"
            lines.append(f"{role}: {text}")
        if lines:
            return "\n".join(lines)

    for key in ("messages", "conversation"):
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
    pca = call_obj.get("post_call_analysis")
    if isinstance(pca, dict):
        nested = pca.get("summary") or pca.get("call_summary")
        if isinstance(nested, str) and nested.strip():
            return nested
    return None


def _extract_durations(
    call_obj: dict[str, Any], call_data: dict[str, Any]
) -> tuple[Optional[float], Optional[int]]:
    sec_val = call_obj.get("duration")
    if sec_val is None:
        sec_val = call_obj.get("duration_seconds")
    if sec_val is None:
        sec_val = call_data.get("callDuration")

    if sec_val is not None and not isinstance(sec_val, bool):
        try:
            val = float(sec_val)
            if math.isfinite(val):
                seconds = round(val, 2)
                return seconds, int(round(val * 1000))
        except (TypeError, ValueError, OverflowError):
            pass

    ms_val = call_obj.get("duration_ms")
    if ms_val is not None and not isinstance(ms_val, bool):
        try:
            val = float(ms_val)
            if math.isfinite(val):
                ms = int(round(val))
                return round(ms / 1000.0, 2), ms
        except (TypeError, ValueError, OverflowError):
            pass

    return None, None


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


def normalize_smallest_atoms_call(raw_payload: dict[str, Any]) -> StandardCall:
    """Map a Smallest AI Atoms webhook or REST call object into StandardCall."""
    call_obj, event_name = _unwrap_payload(raw_payload)
    meta = call_obj.get("metadata") if isinstance(call_obj.get("metadata"), dict) else {}
    call_data = call_obj.get("callData") if isinstance(call_obj.get("callData"), dict) else {}

    external_id = str(
        meta.get("callId")
        or call_obj.get("callId")
        or call_obj.get("call_id")
        or call_obj.get("conversation_id")
        or call_obj.get("id")
        or ""
    )
    raw_agent = (
        call_obj.get("agentId")
        or call_obj.get("agent_id")
        or call_obj.get("workflow_id")
    )
    agent_id = str(raw_agent) if raw_agent is not None else None

    duration_seconds, duration_ms = _extract_durations(call_obj, call_data)

    raw_status = (
        call_data.get("callStatus")
        or call_obj.get("status")
        or call_obj.get("call_status")
        or event_name
    )
    if isinstance(raw_status, str) and raw_status.strip():
        cleaned = raw_status.strip().lower()
        status = _STATUS_MAP.get(cleaned, cleaned)
    else:
        status = "unknown"

    started_raw = (
        call_data.get("answerTime")
        or call_obj.get("startTime")
        or call_obj.get("started_at")
        or call_obj.get("createdAt")
    )
    ended_raw = (
        call_data.get("endTime")
        or call_obj.get("endTime")
        or call_obj.get("ended_at")
    )

    raw_metadata = {
        key: call_obj.get(key)
        for key in _ATOMS_METADATA_KEYS
        if call_obj.get(key) is not None
    }
    if call_data:
        for src_key, meta_key in (
            ("callDirection", "direction"),
            ("fromNumber", "fromNumber"),
            ("toNumber", "toNumber"),
        ):
            if call_data.get(src_key) is not None and meta_key not in raw_metadata:
                raw_metadata[meta_key] = call_data[src_key]

    raw_rec = (
        call_data.get("recordingUrl")
        or call_obj.get("recordingUrl")
        or call_obj.get("recording_url")
        or call_obj.get("audio_url")
    )
    recording_url: Optional[str] = None
    if isinstance(raw_rec, str):
        s = raw_rec.strip()
        if s and not any(ord(c) < 32 or ord(c) == 127 for c in s):
            p = urlparse(s)
            if p.scheme.lower() in ("http", "https") and bool(p.netloc):
                recording_url = s

    return StandardCall(
        external_id=external_id,
        platform="smallest_atoms",
        agent_id=agent_id,
        transcript=_extract_transcript(call_obj),
        summary=_extract_summary(call_obj),
        recording_url=recording_url,
        duration_ms=duration_ms,
        duration_seconds=duration_seconds,
        status=status,
        started_at=_format_timestamp(started_raw),
        ended_at=_format_timestamp(ended_raw),
        raw_metadata=raw_metadata,
    )
