from datetime import datetime, timezone
import math
from typing import Any, Optional
from urllib.parse import urlparse

from core.models import StandardCall

_RASA_METADATA_KEYS = (
    "user_id",
    "current_session_id",
    "input_channel",
    "slots",
    "latest_message",
    "paused",
    "followup_action",
    "metadata",
)

_STATUS_MAP = {
    "session_ended": "completed",
    "conversation_ended": "completed",
    "conversation_inactive": "completed",
    "completed": "completed",
    "ended": "completed",
    "session_started": "in_progress",
    "user": "in_progress",
    "bot": "in_progress",
    "action": "in_progress",
    "tool_call": "in_progress",
    "tool": "in_progress",
    "in_progress": "in_progress",
    "started": "in_progress",
    "error": "failed",
    "failed": "failed",
    "action_execution_rejected": "failed",
}


def _opt_str(val: Any) -> Optional[str]:
    return val.strip() if isinstance(val, str) and val.strip() else None


def _safe_url(val: Any) -> Optional[str]:
    if isinstance(val, str):
        s = val.strip()
        if s and not any(ord(c) < 32 or ord(c) == 127 for c in s):
            p = urlparse(s)
            if p.scheme.lower() in ("http", "https") and bool(p.netloc):
                return s
    return None


def _parse_datetime(value: Any) -> Optional[datetime]:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        f_val = float(value)
        if not math.isfinite(f_val):
            return None
        if f_val > 1e12:
            f_val /= 1000.0
        try:
            return datetime.fromtimestamp(f_val, tz=timezone.utc)
        except (ValueError, OverflowError, OSError):
            return None
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return None
        try:
            num_val = float(stripped)
            return _parse_datetime(num_val)
        except ValueError:
            pass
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
    if isinstance(value, str) and value.strip():
        try:
            float(value.strip())
        except ValueError:
            return value.strip()
    dt = _parse_datetime(value)
    if dt is not None:
        return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    return None


def _safe_duration(val: Any) -> Optional[float]:
    if val is None or isinstance(val, bool):
        return None
    try:
        f_val = float(val)
        if math.isfinite(f_val) and f_val >= 0:
            return round(f_val, 3)
    except (TypeError, ValueError, OverflowError):
        pass
    return None


def _unwrap_payload(raw_payload: dict[str, Any]) -> dict[str, Any]:
    for key in ("data", "tracker"):
        inner = raw_payload.get(key)
        if isinstance(inner, dict):
            return inner
    return raw_payload


def normalize_rasa_call(
    raw_payload: dict[str, Any],
    agent_name: Optional[str] = None,
) -> StandardCall:
    """Map Rasa Event Broker, Tracker Snapshot, or Agnost/Mantle payloads into StandardCall."""
    inner = _unwrap_payload(raw_payload)
    raw_metadata: dict[str, Any] = {}

    external_id = (
        _opt_str(inner.get("sender_id"))
        or _opt_str(inner.get("conversation_id"))
        or _opt_str(inner.get("session_id"))
        or _opt_str(inner.get("id"))
        or _opt_str(raw_payload.get("sender_id"))
        or _opt_str(raw_payload.get("conversation_id"))
        or _opt_str(raw_payload.get("session_id"))
        or _opt_str(raw_payload.get("id"))
        or ""
    )

    agent_id = (
        _opt_str(inner.get("agent_name"))
        or _opt_str(inner.get("assistant_id"))
        or _opt_str(inner.get("model_id"))
        or _opt_str(inner.get("bot_id"))
        or _opt_str(raw_payload.get("agent_name"))
        or _opt_str(raw_payload.get("assistant_id"))
        or _opt_str(raw_payload.get("model_id"))
        or _opt_str(raw_payload.get("bot_id"))
    )
    if agent_name and agent_name.strip():
        clean_an = agent_name.strip()
        raw_metadata["agent_name"] = clean_an
        if not agent_id:
            agent_id = clean_an

    events = inner.get("events") if isinstance(inner.get("events"), list) else raw_payload.get("events")
    single_event = _opt_str(inner.get("event")) or _opt_str(inner.get("event_type")) or _opt_str(raw_payload.get("event")) or _opt_str(raw_payload.get("event_type"))

    transcript: Optional[str] = _opt_str(inner.get("transcript"))
    started_at: Optional[str] = _format_timestamp(inner.get("started_at") or inner.get("start_time"))
    ended_at: Optional[str] = _format_timestamp(inner.get("ended_at") or inner.get("end_time"))
    status = "unknown"

    tool_calls: list[dict[str, Any]] = []
    actions: list[str] = []

    if isinstance(events, list):
        # Shape B: Full Rasa Tracker Snapshot
        lines: list[str] = []
        valid_ts: list[float] = []
        turn_latencies_ms: list[float] = []
        pending_user_ts: Optional[float] = None
        last_bot_ts: Optional[float] = None
        has_terminal_event = False
        has_error_event = False

        for ev in events:
            if not isinstance(ev, dict):
                continue
            ev_name = str(ev.get("event") or "").strip().lower()
            ev_ts_dt = _parse_datetime(ev.get("timestamp"))
            ev_ts = ev_ts_dt.timestamp() if ev_ts_dt is not None else None
            if ev_ts is not None:
                valid_ts.append(ev_ts)

            if ev_name == "user":
                if pending_user_ts is not None and last_bot_ts is not None and last_bot_ts >= pending_user_ts:
                    turn_latencies_ms.append(round((last_bot_ts - pending_user_ts) * 1000.0, 2))
                pending_user_ts = ev_ts
                last_bot_ts = None
                txt = _opt_str(ev.get("text"))
                if txt:
                    lines.append(f"user: {txt}")
                parse_data = ev.get("parse_data")
                if isinstance(parse_data, dict) and isinstance(parse_data.get("intent"), dict):
                    raw_metadata["intent"] = parse_data["intent"]
                if _opt_str(ev.get("input_channel")):
                    raw_metadata.setdefault("input_channel", ev["input_channel"])
            elif ev_name == "bot":
                if ev_ts is not None:
                    last_bot_ts = ev_ts
                txt = _opt_str(ev.get("text"))
                if txt:
                    lines.append(f"assistant: {txt}")
            elif ev_name == "action":
                act_name = _opt_str(ev.get("name"))
                if act_name == "action_listen":
                    if pending_user_ts is not None and last_bot_ts is not None and last_bot_ts >= pending_user_ts:
                        turn_latencies_ms.append(round((last_bot_ts - pending_user_ts) * 1000.0, 2))
                        pending_user_ts = None
                        last_bot_ts = None
                elif act_name:
                    actions.append(act_name)
            elif ev_name in ("tool_call", "tool"):
                tool_calls.append({
                    k: ev.get(k)
                    for k in ("name", "error", "latency_ms", "input", "output")
                    if ev.get(k) is not None
                })
            elif ev_name in ("session_ended", "conversation_ended", "conversation_inactive"):
                has_terminal_event = True
            elif ev_name in ("error", "action_execution_rejected"):
                has_error_event = True

        if pending_user_ts is not None and last_bot_ts is not None and last_bot_ts >= pending_user_ts:
            turn_latencies_ms.append(round((last_bot_ts - pending_user_ts) * 1000.0, 2))

        if not transcript and lines:
            transcript = "\n".join(lines)
        if turn_latencies_ms:
            raw_metadata["turn_latencies_ms"] = turn_latencies_ms

        if not started_at and valid_ts:
            started_at = _format_timestamp(min(valid_ts))
        if not ended_at:
            if valid_ts:
                ended_at = _format_timestamp(max(valid_ts))
            elif inner.get("latest_event_time") is not None:
                ended_at = _format_timestamp(inner.get("latest_event_time"))

        explicit_status = _opt_str(inner.get("status"))
        if explicit_status:
            status = _STATUS_MAP.get(explicit_status.lower(), explicit_status.lower())
        elif has_error_event:
            status = "failed"
        elif has_terminal_event and inner.get("current_session_id") is None:
            status = "completed"
        elif has_terminal_event:
            status = "completed"
        elif events:
            status = "in_progress"

    elif single_event:
        # Shape A: Single Event Broker Payload
        ev_lower = single_event.lower()
        ev_ts = _format_timestamp(inner.get("timestamp") or raw_payload.get("timestamp"))
        if ev_lower == "user":
            txt = _opt_str(inner.get("text"))
            if txt and not transcript:
                transcript = f"user: {txt}"
            parse_data = inner.get("parse_data")
            if isinstance(parse_data, dict) and isinstance(parse_data.get("intent"), dict):
                raw_metadata["intent"] = parse_data["intent"]
            if ev_ts and not started_at:
                started_at = ev_ts
        elif ev_lower == "bot":
            txt = _opt_str(inner.get("text"))
            if txt and not transcript:
                transcript = f"assistant: {txt}"
            if ev_ts and not started_at:
                started_at = ev_ts
        elif ev_lower == "action":
            act_name = _opt_str(inner.get("name"))
            if act_name and act_name != "action_listen":
                actions.append(act_name)
        elif ev_lower in ("tool_call", "tool"):
            tool_calls.append({
                k: inner.get(k)
                for k in ("name", "error", "latency_ms", "input", "output")
                if inner.get(k) is not None
            })
        elif ev_lower in ("session_ended", "conversation_ended", "conversation_inactive"):
            if ev_ts and not ended_at:
                ended_at = ev_ts
        elif ev_lower == "session_started":
            if ev_ts and not started_at:
                started_at = ev_ts

        explicit_status = _opt_str(inner.get("status"))
        if explicit_status:
            status = _STATUS_MAP.get(explicit_status.lower(), explicit_status.lower())
        else:
            status = _STATUS_MAP.get(ev_lower, ev_lower)

    else:
        # Shape C: Agnost / Mantle Turn Summary or flat payload
        if not transcript:
            in_txt = _opt_str(inner.get("input"))
            out_txt = _opt_str(inner.get("output"))
            turn_lines: list[str] = []
            if in_txt:
                turn_lines.append(f"user: {in_txt}")
            if out_txt:
                turn_lines.append(f"assistant: {out_txt}")
            if not turn_lines:
                for list_key in ("messages", "turns"):
                    items = inner.get(list_key)
                    if isinstance(items, list):
                        for item in items:
                            if not isinstance(item, dict):
                                continue
                            t = item.get("text") or item.get("content")
                            if isinstance(t, str) and t.strip():
                                r = item.get("role") or item.get("speaker") or "unknown"
                                turn_lines.append(f"{r}: {t.strip()}")
                        if turn_lines:
                            break
            if turn_lines:
                transcript = "\n".join(turn_lines)

        explicit_status = _opt_str(inner.get("status"))
        if explicit_status:
            status = _STATUS_MAP.get(explicit_status.lower(), explicit_status.lower())

    # Merge explicit tool_calls list if provided (Shape C)
    if isinstance(inner.get("tool_calls"), list):
        for tc in inner["tool_calls"]:
            if isinstance(tc, dict):
                tool_calls.append(tc)

    if tool_calls:
        raw_metadata["tool_calls"] = tool_calls
    if actions:
        raw_metadata["actions"] = actions

    # Duration calculation (preserving 0.0)
    duration_seconds: Optional[float] = None
    for cand in (inner.get("duration_seconds"), inner.get("duration")):
        d = _safe_duration(cand)
        if d is not None:
            duration_seconds = d
            break

    if duration_seconds is None:
        for ms_key in ("duration_ms", "latency_ms"):
            ms_cand = inner.get(ms_key)
            if ms_cand is not None and not isinstance(ms_cand, bool):
                try:
                    f_ms = float(ms_cand)
                    if math.isfinite(f_ms) and f_ms >= 0:
                        duration_seconds = round(f_ms / 1000.0, 3)
                        break
                except (TypeError, ValueError, OverflowError):
                    pass

    if duration_seconds is None and started_at and ended_at:
        st_dt = _parse_datetime(started_at)
        en_dt = _parse_datetime(ended_at)
        if st_dt is not None and en_dt is not None:
            diff = (en_dt - st_dt).total_seconds()
            if diff >= 0:
                duration_seconds = round(diff, 3)

    duration_ms = int(round(duration_seconds * 1000)) if duration_seconds is not None else None

    for mk in _RASA_METADATA_KEYS:
        val = inner.get(mk) if inner.get(mk) is not None else raw_payload.get(mk)
        if val is not None:
            raw_metadata.setdefault(mk, val)

    summary = _opt_str(inner.get("summary")) or _opt_str(raw_payload.get("summary"))
    recording_url = (
        _safe_url(inner.get("recording_url"))
        or _safe_url(inner.get("recordingUrl"))
        or _safe_url(raw_payload.get("recording_url"))
    )

    return StandardCall(
        external_id=external_id,
        platform="rasa",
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
