import base64
from datetime import datetime, timezone
import json
import math
from typing import Any, Optional
from urllib.parse import urlparse

from core.models import StandardCall

_TELNYX_METADATA_KEYS = (
    "event_type",
    "event_id",
    "call_leg_id",
    "call_session_id",
    "direction",
    "from",
    "to",
    "hangup_cause",
    "hangup_source",
    "sip_hangup_cause",
    "client_state",
    "custom_headers",
    "ai_insights",
)

_STATUS_MAP = {
    "call.initiated": "in_progress",
    "call.answered": "in_progress",
    "initiated": "in_progress",
    "answered": "in_progress",
    "active": "in_progress",
    "in_progress": "in_progress",
    "call.hangup": "completed",
    "call.recording.saved": "completed",
    "call.ai_gather.ended": "completed",
    "call.conversation.ended": "completed",
    "hangup": "completed",
    "completed": "completed",
    "ended": "completed",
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


def _extract_transcript(payload: dict[str, Any]) -> Optional[str]:
    transcript = payload.get("transcript")
    if isinstance(transcript, str) and transcript.strip():
        return transcript

    tdata = payload.get("transcription_data")
    if isinstance(tdata, dict):
        t_str = tdata.get("transcript")
        if isinstance(t_str, str) and t_str.strip():
            return t_str

    for key in ("messages", "transcription_data", "turns", "conversation"):
        items = payload.get(key)
        if isinstance(items, list) and items:
            lines: list[str] = []
            for turn in items:
                if not isinstance(turn, dict):
                    continue
                text = (
                    turn.get("content")
                    or turn.get("text")
                    or turn.get("transcript")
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


def _extract_summary(payload: dict[str, Any]) -> Optional[str]:
    summary = payload.get("summary") or payload.get("ai_summary")
    if isinstance(summary, str) and summary.strip():
        return summary
    analysis = payload.get("analysis")
    if isinstance(analysis, dict):
        nested = analysis.get("summary") or analysis.get("ai_summary")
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


def _extract_recording_url(payload: dict[str, Any]) -> Optional[str]:
    rec_urls = payload.get("recording_urls")
    if isinstance(rec_urls, dict):
        url = _safe_url(rec_urls.get("mp3") or rec_urls.get("wav"))
        if url is not None:
            return url
    return _safe_url(payload.get("recording_url"))


def _extract_durations(
    payload: dict[str, Any],
    start_raw: Any,
    end_raw: Any,
) -> tuple[Optional[float], Optional[int]]:
    sec_val = payload.get("duration_secs")
    if sec_val is None:
        sec_val = payload.get("duration_sec")
    if sec_val is None:
        sec_val = payload.get("duration")

    if sec_val is not None and not isinstance(sec_val, bool):
        try:
            val = float(sec_val)
            if math.isfinite(val):
                seconds = round(val, 2)
                ms = int(round(val * 1000))
                return seconds, ms
        except (TypeError, ValueError, OverflowError):
            pass

    start_dt = _parse_datetime(start_raw)
    end_dt = _parse_datetime(end_raw)
    if start_dt is not None and end_dt is not None:
        diff = max(0.0, (end_dt - start_dt).total_seconds())
        return round(diff, 2), int(round(diff * 1000))

    return None, None


def normalize_telnyx_call(raw_data: dict[str, Any]) -> StandardCall:
    """Map a Telnyx Voice/AI webhook envelope or REST call object into StandardCall."""
    data_obj = raw_data.get("data")
    if isinstance(data_obj, dict):
        event_type = data_obj.get("event_type")
        event_id = data_obj.get("id")
        occurred_at = data_obj.get("occurred_at")
        payload = (
            data_obj.get("payload")
            if isinstance(data_obj.get("payload"), dict)
            else data_obj
        )
    else:
        event_type = raw_data.get("event_type")
        event_id = raw_data.get("event_id")
        occurred_at = raw_data.get("occurred_at")
        payload = raw_data

    external_id = str(
        payload.get("call_control_id")
        or payload.get("call_session_id")
        or payload.get("conversation_id")
        or payload.get("id")
        or ""
    )

    raw_agent = (
        payload.get("assistant_id")
        or payload.get("connection_id")
        or payload.get("app_id")
    )
    agent_id = str(raw_agent) if raw_agent is not None else None

    is_start_event = isinstance(event_type, str) and event_type.strip().lower() in (
        "call.initiated",
        "call.answered",
    )
    start_raw = payload.get("start_time") or (occurred_at if is_start_event else None)
    end_raw = payload.get("end_time")
    duration_seconds, duration_ms = _extract_durations(payload, start_raw, end_raw)

    raw_status = event_type or payload.get("state") or payload.get("status")
    if isinstance(raw_status, str) and raw_status.strip():
        cleaned_status = raw_status.strip().lower()
        status = _STATUS_MAP.get(cleaned_status, cleaned_status)
    else:
        status = "unknown"

    merged_source = dict(payload)
    if event_type is not None:
        merged_source.setdefault("event_type", event_type)
    if event_id is not None:
        merged_source.setdefault("event_id", event_id)

    raw_metadata = {
        key: merged_source.get(key)
        for key in _TELNYX_METADATA_KEYS
        if merged_source.get(key) is not None
    }

    client_state = merged_source.get("client_state")
    if isinstance(client_state, str) and client_state.strip():
        try:
            decoded_bytes = base64.b64decode(client_state.strip(), validate=True)
            decoded_json = json.loads(decoded_bytes.decode("utf-8"))
            if isinstance(decoded_json, (dict, list)):
                raw_metadata["decoded_client_state"] = decoded_json
        except Exception:
            pass

    messages = payload.get("messages")
    if isinstance(messages, list):
        tool_calls = [
            m["tool_calls"]
            for m in messages
            if isinstance(m, dict) and m.get("tool_calls")
        ]
        if tool_calls:
            raw_metadata["tool_calls"] = tool_calls

    return StandardCall(
        external_id=external_id,
        platform="telnyx",
        agent_id=agent_id,
        transcript=_extract_transcript(payload),
        summary=_extract_summary(payload),
        recording_url=_extract_recording_url(payload),
        duration_ms=duration_ms,
        duration_seconds=duration_seconds,
        status=status,
        started_at=_format_timestamp(start_raw),
        ended_at=_format_timestamp(end_raw),
        raw_metadata=raw_metadata,
    )
