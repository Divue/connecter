import math
from datetime import datetime, timezone
from typing import Any, Optional
from urllib.parse import urlparse

from core.models import StandardCall

_COMPLETED_STATUSES = {
    "completed",
    "ended",
    "done",
    "succeeded",
    "success",
    "workflow_run.completed",
    "call.completed",
}
_FAILED_STATUSES = {
    "failed",
    "error",
    "cancelled",
    "canceled",
    "workflow_run.failed",
    "call.failed",
}
_IN_PROGRESS_STATUSES = {
    "running",
    "in_progress",
    "in-progress",
    "started",
    "queued",
    "pending",
    "initiated",
    "workflow_run.started",
}


def _clean_str(val: Any) -> Optional[str]:
    if isinstance(val, str):
        s = val.strip()
        return s if s else None
    return None


def _clean_id(val: Any) -> Optional[str]:
    if isinstance(val, bool):
        return None
    if isinstance(val, int):
        return str(val)
    if isinstance(val, str):
        s = val.strip()
        return s if s else None
    return None


def _safe_float(val: Any) -> Optional[float]:
    if val is None or isinstance(val, bool):
        return None
    try:
        num = float(val)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(num):
        return None
    return num


def _safe_url(val: Any) -> Optional[str]:
    s = _clean_str(val)
    if not s:
        return None
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in s):
        return None
    try:
        parsed = urlparse(s)
    except Exception:
        return None
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        return None
    return s


def _parse_datetime(val: Any) -> Optional[datetime]:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        num = _safe_float(val)
        if num is None:
            return None
        if abs(num) > 1e11:
            num = num / 1000.0
        try:
            return datetime.fromtimestamp(num, tz=timezone.utc)
        except (OSError, OverflowError, ValueError):
            return None
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return None
        num = _safe_float(s)
        if num is not None:
            if abs(num) > 1e11:
                num = num / 1000.0
            try:
                return datetime.fromtimestamp(num, tz=timezone.utc)
            except (OSError, OverflowError, ValueError):
                return None
        try:
            dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except ValueError:
            return None
    return None


def _format_timestamp(val: Any) -> Optional[str]:
    dt = _parse_datetime(val)
    if dt is not None:
        return dt.isoformat()
    return None


def format_dograh_messages(messages: Any) -> Optional[str]:
    """Format Dograh messages/turns/conversation list into transcript lines."""
    if not isinstance(messages, list):
        return None
    lines: list[str] = []
    for item in messages:
        if not isinstance(item, dict):
            continue
        role = _clean_str(item.get("role") or item.get("speaker")) or "speaker"
        text = _clean_str(item.get("content") or item.get("text") or item.get("message"))
        if text:
            lines.append(f"{role}: {text}")
    return "\n".join(lines) if lines else None


def _map_status(raw_status: Any, event_name: Optional[str]) -> str:
    for candidate in (raw_status, event_name):
        s = _clean_str(candidate)
        if not s:
            continue
        low = s.lower()
        if low in _COMPLETED_STATUSES:
            return "completed"
        if low in _FAILED_STATUSES:
            return "failed"
        if low in _IN_PROGRESS_STATUSES:
            return "in_progress"
        return low
    return "unknown"


def normalize_dograh_call(
    payload: dict[str, Any],
    agent_name: Optional[str] = None,
) -> StandardCall:
    """Normalize Dograh Webhook Node payloads and Workflow Run REST objects."""
    if not isinstance(payload, dict):
        return StandardCall(external_id="", platform="dograh")

    inner: dict[str, Any] = payload
    for wrapper_key in ("data", "workflow_run", "run", "call"):
        candidate = payload.get(wrapper_key)
        if isinstance(candidate, dict):
            inner = candidate
            break

    external_id = ""
    for id_key in ("workflow_run_id", "run_id", "call_id", "id"):
        cid = _clean_id(inner.get(id_key)) or _clean_id(payload.get(id_key))
        if cid:
            external_id = cid
            break

    clean_agent_param = _clean_str(agent_name)
    agent_id = (
        _clean_id(inner.get("workflow_id"))
        or _clean_id(payload.get("workflow_id"))
        or _clean_id(inner.get("agent_id"))
        or _clean_id(payload.get("agent_id"))
        or _clean_str(inner.get("agent_name"))
        or _clean_str(payload.get("agent_name"))
        or _clean_str(inner.get("workflow_name"))
        or _clean_str(payload.get("workflow_name"))
        or clean_agent_param
    )

    gathered_context = (
        inner.get("gathered_context")
        if isinstance(inner.get("gathered_context"), dict)
        else payload.get("gathered_context")
        if isinstance(payload.get("gathered_context"), dict)
        else None
    )
    analysis = (
        inner.get("analysis")
        if isinstance(inner.get("analysis"), dict)
        else payload.get("analysis")
        if isinstance(payload.get("analysis"), dict)
        else None
    )
    cost_info = (
        inner.get("cost_info")
        if isinstance(inner.get("cost_info"), dict)
        else payload.get("cost_info")
        if isinstance(payload.get("cost_info"), dict)
        else None
    )

    transcript = _clean_str(inner.get("transcript")) or _clean_str(payload.get("transcript"))
    if not transcript:
        for list_key in ("messages", "turns", "conversation", "transcript_messages"):
            formatted = format_dograh_messages(inner.get(list_key) or payload.get(list_key))
            if formatted:
                transcript = formatted
                break
    if not transcript and gathered_context is not None:
        transcript = _clean_str(gathered_context.get("transcript"))

    summary = _clean_str(inner.get("summary")) or _clean_str(inner.get("call_summary"))
    if not summary:
        summary = _clean_str(payload.get("summary")) or _clean_str(payload.get("call_summary"))
    if not summary and gathered_context is not None:
        summary = _clean_str(gathered_context.get("summary")) or _clean_str(
            gathered_context.get("call_summary")
        )
    if not summary and analysis is not None:
        summary = _clean_str(analysis.get("summary"))

    recording_url = None
    for rec_key in ("recording_url", "recordingUrl", "audio_url", "public_recording_url"):
        recording_url = _safe_url(inner.get(rec_key)) or _safe_url(payload.get(rec_key))
        if recording_url:
            break

    raw_started = (
        inner.get("started_at")
        or inner.get("created_at")
        or inner.get("start_time")
        or payload.get("started_at")
        or payload.get("created_at")
        or payload.get("start_time")
    )
    raw_ended = (
        inner.get("ended_at")
        or inner.get("completed_at")
        or inner.get("end_time")
        or payload.get("ended_at")
        or payload.get("completed_at")
        or payload.get("end_time")
    )
    started_at = _format_timestamp(raw_started)
    ended_at = _format_timestamp(raw_ended)

    duration_seconds: Optional[float] = None
    duration_ms: Optional[int] = None

    if cost_info is not None:
        dur_val = _safe_float(cost_info.get("call_duration_seconds"))
        if dur_val is not None and dur_val >= 0:
            duration_seconds = dur_val
            duration_ms = int(round(dur_val * 1000))

    if duration_seconds is None:
        for sec_key in ("duration_seconds", "call_duration_seconds", "duration"):
            val = _safe_float(inner.get(sec_key))
            if val is None:
                val = _safe_float(payload.get(sec_key))
            if val is not None and val >= 0:
                duration_seconds = val
                duration_ms = int(round(val * 1000))
                break

    if duration_seconds is None:
        ms_val = _safe_float(inner.get("duration_ms"))
        if ms_val is None:
            ms_val = _safe_float(payload.get("duration_ms"))
        if ms_val is not None and ms_val >= 0:
            duration_ms = int(round(ms_val))
            duration_seconds = round(ms_val / 1000.0, 3)

    if duration_seconds is None:
        st_dt = _parse_datetime(raw_started)
        en_dt = _parse_datetime(raw_ended)
        if st_dt is not None and en_dt is not None:
            diff = (en_dt - st_dt).total_seconds()
            if math.isfinite(diff) and diff >= 0:
                duration_seconds = round(diff, 3)
                duration_ms = int(round(diff * 1000))

    event_name = _clean_str(payload.get("event") or payload.get("event_type") or inner.get("event"))
    raw_status = (
        inner.get("status")
        or inner.get("state")
        or inner.get("call_status")
        or payload.get("status")
        or payload.get("state")
        or payload.get("call_status")
    )
    status = _map_status(raw_status, event_name)

    raw_metadata: dict[str, Any] = {}
    meta_keys = (
        "workflow_id",
        "workflow_name",
        "workflow_run_name",
        "mode",
        "initial_context",
        "gathered_context",
        "cost_info",
        "usage_info",
        "logs",
        "call_type",
        "phone_number",
        "from_number",
        "to_number",
        "disconnection_reason",
        "metadata",
    )
    for key in meta_keys:
        val = inner.get(key) if inner.get(key) is not None else payload.get(key)
        if val is not None:
            raw_metadata[key] = val

    safe_tx_url = _safe_url(inner.get("transcript_url")) or _safe_url(payload.get("transcript_url"))
    if safe_tx_url:
        raw_metadata["transcript_url"] = safe_tx_url

    if clean_agent_param:
        raw_metadata["agent_name"] = clean_agent_param

    return StandardCall(
        external_id=external_id,
        platform="dograh",
        agent_id=agent_id,
        transcript=transcript,
        summary=summary,
        recording_url=recording_url,
        duration_ms=duration_ms,
        duration_seconds=duration_seconds,
        status=status,
        started_at=started_at,
        ended_at=ended_at,
        raw_metadata=raw_metadata,
    )
