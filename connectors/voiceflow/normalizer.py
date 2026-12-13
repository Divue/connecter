from datetime import datetime, timezone
import math
from typing import Any, Optional
from urllib.parse import urlparse

from core.models import StandardCall

_VOICEFLOW_METADATA_KEYS = (
    "type",
    "environmentID",
    "versionID",
    "userID",
    "transcriptID",
    "sessionID",
    "endReason",
    "platform",
    "metadata",
    "evaluation",
)

_STATUS_MAP = {
    "runtime.call.start": "in_progress",
    "runtime.session.start": "in_progress",
    "runtime.call.end": "completed",
    "runtime.session.end": "completed",
    "transcript.evaluated": "completed",
}


def _parse_datetime(value: Any) -> Optional[datetime]:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        ts = float(value)
        if ts > 1e12:
            ts /= 1000.0
        try:
            return datetime.fromtimestamp(ts, tz=timezone.utc)
        except (ValueError, OverflowError, OSError):
            return None
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return None
        if stripped.isdigit():
            return _parse_datetime(float(stripped))
        try:
            iso = stripped[:-1] + "+00:00" if stripped.endswith("Z") else stripped
            dt = datetime.fromisoformat(iso)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            return None
    return None


def _format_timestamp(value: Any) -> Optional[str]:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, str) and value.strip() and not value.strip().isdigit():
        return value.strip()
    dt = _parse_datetime(value)
    if dt is not None:
        return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    return None


def _extract_transcript(data_obj: dict[str, Any]) -> Optional[str]:
    transcript = data_obj.get("transcript")
    if isinstance(transcript, str) and transcript.strip():
        return transcript

    for key in ("turns", "messages", "logs"):
        items = data_obj.get(key)
        if isinstance(items, list) and items:
            lines: list[str] = []
            for item in items:
                if not isinstance(item, dict):
                    continue
                payload = item.get("payload")
                text = (
                    item.get("text")
                    or item.get("content")
                    or item.get("message")
                    or (payload.get("message") if isinstance(payload, dict) else None)
                    or (payload.get("text") if isinstance(payload, dict) else None)
                )
                if not isinstance(text, str) or not text.strip():
                    continue
                speaker = (
                    item.get("role")
                    or item.get("speaker")
                    or item.get("type")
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
    evaluation = data_obj.get("evaluation")
    if isinstance(evaluation, dict):
        eval_summary = evaluation.get("summary")
        if isinstance(eval_summary, str) and eval_summary.strip():
            return eval_summary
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
    for key in ("recordingUrl", "recording_url"):
        u = _safe_url(data_obj.get(key))
        if u is not None:
            return u
    meta = data_obj.get("metadata")
    if isinstance(meta, dict):
        for key in ("recordingUrl", "recording_url"):
            u = _safe_url(meta.get(key))
            if u is not None:
                return u
    return None


def _extract_durations(
    data_obj: dict[str, Any],
    start_raw: Any,
    end_raw: Any,
) -> tuple[Optional[float], Optional[int]]:
    dur = data_obj.get("duration")
    if dur is not None and not isinstance(dur, bool):
        try:
            val = float(dur)
            if math.isfinite(val):
                seconds = round(val, 2)
                return seconds, int(round(val * 1000))
        except (TypeError, ValueError, OverflowError):
            pass

    start_dt = _parse_datetime(start_raw)
    end_dt = _parse_datetime(end_raw)
    if start_dt is not None and end_dt is not None:
        diff = max(0.0, (end_dt - start_dt).total_seconds())
        return round(diff, 2), int(round(diff * 1000))

    return None, None


def normalize_voiceflow_call(raw_payload: dict[str, Any]) -> StandardCall:
    """Map a Voiceflow lifecycle webhook or REST Transcript object into StandardCall."""
    event_type = raw_payload.get("type")
    event_str = (
        str(event_type) if isinstance(event_type, str) and event_type.strip() else None
    )
    data_obj = (
        raw_payload.get("data")
        if isinstance(raw_payload.get("data"), dict)
        else raw_payload
    )

    meta = data_obj.get("metadata") if isinstance(data_obj.get("metadata"), dict) else {}

    external_id = str(
        meta.get("callSid")
        or data_obj.get("sessionID")
        or data_obj.get("transcriptID")
        or data_obj.get("id")
        or data_obj.get("_id")
        or ""
    )

    raw_agent = (
        data_obj.get("projectID")
        or raw_payload.get("projectID")
        or data_obj.get("versionID")
    )
    agent_id = str(raw_agent) if raw_agent is not None else None

    start_raw = data_obj.get("startTime") or data_obj.get("createdAt")
    end_raw = data_obj.get("endTime")
    duration_seconds, duration_ms = _extract_durations(data_obj, start_raw, end_raw)

    if event_str and event_str.strip().lower() in _STATUS_MAP:
        status = _STATUS_MAP[event_str.strip().lower()]
    elif data_obj.get("endReason") or end_raw is not None:
        status = "completed"
    elif isinstance(data_obj.get("status"), str) and data_obj["status"].strip():
        status = data_obj["status"].strip().lower()
    else:
        status = "unknown"

    merged_meta = dict(data_obj)
    if event_str is not None:
        merged_meta.setdefault("type", event_str)

    raw_metadata = {
        key: merged_meta.get(key)
        for key in _VOICEFLOW_METADATA_KEYS
        if merged_meta.get(key) is not None
    }

    return StandardCall(
        external_id=external_id,
        platform="voiceflow",
        agent_id=agent_id,
        transcript=_extract_transcript(data_obj),
        summary=_extract_summary(data_obj),
        recording_url=_extract_recording_url(data_obj),
        duration_ms=duration_ms,
        duration_seconds=duration_seconds,
        status=status,
        started_at=_format_timestamp(start_raw),
        ended_at=_format_timestamp(end_raw),
        raw_metadata=raw_metadata,
    )
