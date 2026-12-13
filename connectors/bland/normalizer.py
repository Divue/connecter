import math
from typing import Any, Optional
from urllib.parse import urlparse

from core.models import StandardCall

_BLAND_METADATA_KEYS = (
    "variables",
    "pathway_logs",
    "price",
    "to",
    "from",
    "answered_by",
    "analysis",
    "error_message",
)


def _extract_transcript(raw_call: dict[str, Any]) -> Optional[str]:
    concat = raw_call.get("concatenated_transcript")
    if isinstance(concat, str) and concat.strip():
        return concat

    turns = raw_call.get("transcripts")
    if isinstance(turns, list) and turns:
        lines: list[str] = []
        for turn in turns:
            if not isinstance(turn, dict):
                continue
            text = turn.get("text")
            if not isinstance(text, str) or not text.strip():
                continue
            speaker = turn.get("user") or "unknown"
            lines.append(f"{speaker}: {text}")
        if lines:
            return "\n".join(lines)

    return None


def _extract_duration_seconds(raw_call: dict[str, Any]) -> Optional[float]:
    call_length = raw_call.get("call_length")
    if call_length is not None and not isinstance(call_length, bool):
        try:
            val = float(call_length)
            if math.isfinite(val):
                return round(val * 60.0, 2)
        except (TypeError, ValueError, OverflowError):
            pass

    corrected = raw_call.get("corrected_duration")
    if corrected is not None and not isinstance(corrected, bool):
        try:
            val = float(corrected)
            if math.isfinite(val):
                return round(val, 2)
        except (TypeError, ValueError, OverflowError):
            pass

    return None


def _extract_status(raw_call: dict[str, Any]) -> str:
    err_msg = raw_call.get("error_message")
    if isinstance(err_msg, str) and err_msg.strip():
        return "failed"

    raw_status = raw_call.get("status")
    if isinstance(raw_status, str) and raw_status.strip():
        return raw_status.strip().lower()

    completed = raw_call.get("completed")
    if completed is True:
        return "completed"

    queue_status = raw_call.get("queue_status")
    if isinstance(queue_status, str) and queue_status.strip():
        return queue_status.strip().lower()

    if completed is False:
        return "in_progress"

    return "unknown"


def normalize_bland_call(raw_call: dict[str, Any]) -> StandardCall:
    """Map a Bland AI webhook or /v1/calls object into StandardCall."""
    external_id = str(raw_call.get("call_id") or raw_call.get("c_id") or "")
    duration_seconds = _extract_duration_seconds(raw_call)
    duration_ms = (
        int(round(duration_seconds * 1000)) if duration_seconds is not None else None
    )

    started_at = raw_call.get("created_at")
    ended_at = raw_call.get("end_at")

    raw_metadata = {
        key: raw_call.get(key)
        for key in _BLAND_METADATA_KEYS
        if raw_call.get(key) is not None
    }

    raw_agent = raw_call.get("pathway_id") or raw_call.get("agent_id")
    agent_id = str(raw_agent) if isinstance(raw_agent, (str, int)) and not isinstance(raw_agent, bool) else None
    raw_summary = raw_call.get("summary")
    summary = raw_summary if isinstance(raw_summary, str) and raw_summary.strip() else None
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
        platform="bland",
        agent_id=agent_id,
        transcript=_extract_transcript(raw_call),
        summary=summary,
        recording_url=recording_url,
        duration_ms=duration_ms,
        duration_seconds=duration_seconds,
        status=_extract_status(raw_call),
        started_at=str(started_at) if isinstance(started_at, str) and started_at.strip() else None,
        ended_at=str(ended_at) if isinstance(ended_at, str) and ended_at.strip() else None,
        raw_metadata=raw_metadata,
    )
