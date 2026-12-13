from datetime import datetime, timezone
import math
from typing import Any, Optional
from urllib.parse import urlparse

from core.models import StandardCall

_SYNTHFLOW_METADATA_KEYS = (
    "end_call_reason",
    "type_of_call",
    "lead_phone_number",
    "phone_number_from",
    "phone_number_to",
    "lead_name",
    "executed_actions",
    "all_executed_actions",
    "collected_variables",
    "telephony_disconnect_reason",
    "telephony_rtp_mos",
    "judge_results",
)


def _extract_transcript(raw_call: dict[str, Any]) -> Optional[str]:
    transcript = raw_call.get("transcript")
    if isinstance(transcript, str) and transcript.strip():
        return transcript

    for key in ("messages", "turns", "conversation", "transcripts"):
        items = raw_call.get(key)
        if isinstance(items, list) and items:
            lines: list[str] = []
            for turn in items:
                if not isinstance(turn, dict):
                    continue
                text = (
                    turn.get("text")
                    or turn.get("content")
                    or turn.get("message")
                )
                if not isinstance(text, str) or not text.strip():
                    continue
                speaker = (
                    turn.get("role")
                    or turn.get("speaker")
                    or turn.get("user")
                    or "unknown"
                )
                lines.append(f"{speaker}: {text}")
            if lines:
                return "\n".join(lines)

    return None


def _extract_summary(raw_call: dict[str, Any]) -> Optional[str]:
    summary = raw_call.get("summary") or raw_call.get("call_summary")
    if isinstance(summary, str) and summary.strip():
        return summary

    analysis = raw_call.get("analysis")
    if isinstance(analysis, dict):
        nested = analysis.get("summary") or analysis.get("call_summary")
        if isinstance(nested, str) and nested.strip():
            return nested

    return None


def _extract_durations(raw_call: dict[str, Any]) -> tuple[Optional[float], Optional[int]]:
    duration = raw_call.get("duration")
    if duration is None or isinstance(duration, bool):
        return None, None
    try:
        val = float(duration)
        if not math.isfinite(val):
            return None, None
        seconds = round(val, 2)
        ms = int(round(val * 1000))
        return seconds, ms
    except (TypeError, ValueError, OverflowError):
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
        # Handle millisecond epoch timestamps (e.g. 1761150177868)
        if num_val > 1e12:
            num_val /= 1000.0
        return (
            datetime.fromtimestamp(num_val, tz=timezone.utc)
            .isoformat()
            .replace("+00:00", "Z")
        )
    except (ValueError, OverflowError, OSError):
        return None


def normalize_synthflow_call(raw_call: dict[str, Any]) -> StandardCall:
    """Map a Synthflow webhook or /v2/calls object into StandardCall."""
    external_id = str(raw_call.get("call_id") or raw_call.get("id") or "")
    raw_agent = raw_call.get("model_id") or raw_call.get("agent_id")
    agent_id = str(raw_agent) if raw_agent is not None else None

    duration_seconds, duration_ms = _extract_durations(raw_call)

    raw_status = raw_call.get("call_status") or raw_call.get("status")
    status = (
        raw_status.strip().lower()
        if isinstance(raw_status, str) and raw_status.strip()
        else "unknown"
    )

    raw_metadata = {
        key: raw_call.get(key)
        for key in _SYNTHFLOW_METADATA_KEYS
        if raw_call.get(key) is not None
    }

    raw_rec = raw_call.get("recording_url")
    recording_url: Optional[str] = None
    if isinstance(raw_rec, str):
        s = raw_rec.strip()
        if s and not any(ord(c) < 32 or ord(c) == 127 for c in s):
            p = urlparse(s)
            if p.scheme.lower() in ("http", "https") and bool(p.netloc):
                recording_url = s

    return StandardCall(
        external_id=external_id,
        platform="synthflow",
        agent_id=agent_id,
        transcript=_extract_transcript(raw_call),
        summary=_extract_summary(raw_call),
        recording_url=recording_url,
        duration_ms=duration_ms,
        duration_seconds=duration_seconds,
        status=status,
        started_at=_format_timestamp(raw_call.get("start_time")),
        ended_at=_format_timestamp(raw_call.get("end_time")),
        raw_metadata=raw_metadata,
    )
