import math
from typing import Any, Optional
from urllib.parse import urlparse

from core.models import StandardCall

_BOLNA_METADATA_KEYS = (
    "telephony_data",
    "extracted_data",
    "context_details",
    "total_cost",
    "cost_breakdown",
    "answered_by_voice_mail",
    "error_message",
    "provider",
    "hangup_by",
    "hangup_reason",
    "termination_reason",
    "smart_status",
    "node_extracted_data",
    "time_to_first_audio",
    "interruption_stats",
    "tool_call_logs",
)

_IN_PROGRESS_STATUSES = {"initiated", "ringing", "in-progress", "in_progress", "queued"}


def _extract_transcript(raw_call: dict[str, Any]) -> Optional[str]:
    transcript = raw_call.get("transcript")
    if isinstance(transcript, str) and transcript.strip():
        return transcript

    for key in ("messages", "conversation_history"):
        items = raw_call.get(key)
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


def _extract_summary(raw_call: dict[str, Any]) -> Optional[str]:
    summary = raw_call.get("summary") or raw_call.get("call_summary")
    if isinstance(summary, str) and summary.strip():
        return summary

    extracted = raw_call.get("extracted_data")
    if isinstance(extracted, dict):
        nested = extracted.get("summary") or extracted.get("call_summary")
        if isinstance(nested, str) and nested.strip():
            return nested

    return None


def _safe_url(val: Any) -> Optional[str]:
    if isinstance(val, str):
        s = val.strip()
        if s and not any(ord(c) < 32 or ord(c) == 127 for c in s):
            p = urlparse(s)
            if p.scheme.lower() in ("http", "https") and bool(p.netloc):
                return s
    return None


def _extract_recording_url(raw_call: dict[str, Any]) -> Optional[str]:
    telephony = raw_call.get("telephony_data")
    if isinstance(telephony, dict):
        u = _safe_url(telephony.get("recording_url"))
        if u is not None:
            return u
    return _safe_url(raw_call.get("recording_url"))


def _extract_durations(raw_call: dict[str, Any]) -> tuple[Optional[float], Optional[int]]:
    telephony = raw_call.get("telephony_data")
    tel_dur = telephony.get("duration") if isinstance(telephony, dict) else None
    for val in (raw_call.get("conversation_duration"), tel_dur, raw_call.get("duration")):
        if val is not None and not isinstance(val, bool):
            try:
                f_val = float(val)
                if math.isfinite(f_val):
                    seconds = round(f_val, 2)
                    return seconds, int(round(f_val * 1000))
            except (TypeError, ValueError, OverflowError):
                continue
    return None, None


def _extract_status(raw_call: dict[str, Any]) -> str:
    raw_status = raw_call.get("status")
    if isinstance(raw_status, str) and raw_status.strip():
        cleaned = raw_status.strip().lower()
        if cleaned in _IN_PROGRESS_STATUSES:
            return "in_progress"
        if cleaned == "error":
            return "failed"
        if cleaned == "stopped":
            return "completed"
        return cleaned
    return "unknown"


def normalize_bolna_call(raw_call: dict[str, Any]) -> StandardCall:
    """Map a Bolna execution webhook or REST /executions object into StandardCall."""
    external_id = str(
        raw_call.get("id")
        or raw_call.get("execution_id")
        or raw_call.get("call_id")
        or ""
    )
    raw_agent = raw_call.get("agent_id")
    agent_id = str(raw_agent) if raw_agent is not None else None

    duration_seconds, duration_ms = _extract_durations(raw_call)
    started_at = (
        raw_call.get("initiated_at")
        or raw_call.get("created_at")
        or raw_call.get("created_at_str")
    )
    ended_at = raw_call.get("updated_at") or raw_call.get("ended_at")

    raw_metadata = {
        key: raw_call.get(key)
        for key in _BOLNA_METADATA_KEYS
        if raw_call.get(key) is not None
    }

    return StandardCall(
        external_id=external_id,
        platform="bolna",
        agent_id=agent_id,
        transcript=_extract_transcript(raw_call),
        summary=_extract_summary(raw_call),
        recording_url=_extract_recording_url(raw_call),
        duration_ms=duration_ms,
        duration_seconds=duration_seconds,
        status=_extract_status(raw_call),
        started_at=str(started_at) if isinstance(started_at, str) and started_at.strip() else None,
        ended_at=str(ended_at) if isinstance(ended_at, str) and ended_at.strip() else None,
        raw_metadata=raw_metadata,
    )
