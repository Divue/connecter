from datetime import datetime, timezone
import math
from typing import Any, Optional
from urllib.parse import urlparse

from core.models import StandardCall

_STATUS_MAP = {
    "succeeded": "completed",
    "completed": "completed",
    "ended": "completed",
    "session.ended": "completed",
    "call.ended": "completed",
    "failed": "failed",
    "error": "failed",
    "session.failed": "failed",
    "call.failed": "failed",
    "pending": "in_progress",
    "in_progress": "in_progress",
    "active": "in_progress",
    "started": "in_progress",
    "session.started": "in_progress",
    "call.started": "in_progress",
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


def _unwrap_payload(raw_payload: dict[str, Any]) -> tuple[dict[str, Any], Optional[str]]:
    event_name = raw_payload.get("event_type") or raw_payload.get("event") or raw_payload.get("type")
    event_str = event_name.strip() if isinstance(event_name, str) and event_name.strip() else None
    for key in ("data", "session", "call"):
        inner = raw_payload.get(key)
        if isinstance(inner, dict):
            return inner, event_str
    return raw_payload, event_str


def _extract_callback_transcript(results: dict[str, Any]) -> Optional[str]:
    utterances = results.get("utterances")
    if isinstance(utterances, list) and utterances:
        lines: list[str] = []
        for utt in utterances:
            if not isinstance(utt, dict):
                continue
            tx = utt.get("transcript")
            if isinstance(tx, str) and tx.strip():
                spk = utt.get("speaker")
                speaker_label = f"speaker_{spk}" if isinstance(spk, int) and not isinstance(spk, bool) else "speaker"
                lines.append(f"{speaker_label}: {tx.strip()}")
        if lines:
            return "\n".join(lines)

    channels = results.get("channels")
    if isinstance(channels, list) and channels and isinstance(channels[0], dict):
        alts = channels[0].get("alternatives")
        if isinstance(alts, list) and alts and isinstance(alts[0], dict):
            alt0 = alts[0]
            paragraphs = alt0.get("paragraphs")
            if isinstance(paragraphs, dict):
                p_tx = _opt_str(paragraphs.get("transcript"))
                if p_tx is not None:
                    return p_tx
            a_tx = _opt_str(alt0.get("transcript"))
            if a_tx is not None:
                return a_tx

    return None


def normalize_deepgram_call(
    raw_payload: dict[str, Any],
    agent_name: Optional[str] = None,
) -> StandardCall:
    """Map Deepgram Voice Agent, Async Callback, or Management Request payloads into StandardCall."""
    inner, event_str = _unwrap_payload(raw_payload)
    raw_metadata: dict[str, Any] = {}

    metadata = inner.get("metadata") if isinstance(inner.get("metadata"), dict) else {}
    results = inner.get("results") if isinstance(inner.get("results"), dict) else {}
    response_obj = inner.get("response") if isinstance(inner.get("response"), dict) else {}
    resp_details = response_obj.get("details") if isinstance(response_obj.get("details"), dict) else {}

    # 1. Walk Voice Agent events if present
    events = inner.get("events") if isinstance(inner.get("events"), list) else raw_payload.get("events")
    event_req_id: Optional[str] = None
    event_lines: list[str] = []
    tool_calls: list[dict[str, Any]] = []
    agent_thinking: list[dict[str, Any]] = []
    latency_reports: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    has_error_event = False

    if isinstance(events, list):
        for ev in events:
            if not isinstance(ev, dict):
                continue
            ev_type = str(ev.get("type") or "")
            if ev_type == "Welcome" and not event_req_id:
                event_req_id = _opt_str(ev.get("request_id"))
            elif ev_type in ("ConversationText", "History"):
                content = ev.get("content")
                if isinstance(content, str) and content.strip():
                    role = ev.get("role") if isinstance(ev.get("role"), str) and ev.get("role").strip() else "unknown"
                    event_lines.append(f"{role}: {content.strip()}")
            elif ev_type in ("FunctionCallRequest", "FunctionCallResponse", "FunctionCallCancelled"):
                tool_calls.append(ev)
            elif ev_type == "AgentThinking":
                agent_thinking.append(ev)
            elif ev_type in ("LatencyReport", "AgentStartedSpeaking"):
                latency_reports.append(ev)
            elif ev_type in ("Error", "Warning"):
                errors.append(ev)
                if ev_type == "Error":
                    has_error_event = True

    if tool_calls:
        raw_metadata["tool_calls"] = tool_calls
    if agent_thinking:
        raw_metadata["agent_thinking"] = agent_thinking
    if latency_reports:
        raw_metadata["latency_reports"] = latency_reports
    if errors:
        raw_metadata["errors"] = errors

    # 2. External ID (never invent fake IDs)
    extra_meta = metadata.get("extra") if isinstance(metadata.get("extra"), dict) else {}
    external_id = (
        _opt_str(inner.get("request_id"))
        or _opt_str(inner.get("session_id"))
        or _opt_str(inner.get("call_id"))
        or _opt_str(inner.get("conversation_id"))
        or _opt_str(raw_payload.get("request_id"))
        or _opt_str(raw_payload.get("session_id"))
        or _opt_str(raw_payload.get("call_id"))
        or _opt_str(raw_payload.get("conversation_id"))
        or _opt_str(metadata.get("request_id"))
        or _opt_str(extra_meta.get("call_id"))
        or _opt_str(extra_meta.get("session_id"))
        or event_req_id
        or ""
    )

    # 3. Agent ID
    settings = inner.get("settings") if isinstance(inner.get("settings"), dict) else {}
    agent_cfg = settings.get("agent") if isinstance(settings.get("agent"), dict) else {}
    think_cfg = agent_cfg.get("think") if isinstance(agent_cfg.get("think"), dict) else {}
    prov_cfg = think_cfg.get("provider") if isinstance(think_cfg.get("provider"), dict) else {}
    agent_id = (
        _opt_str(inner.get("agent_name"))
        or _opt_str(inner.get("agent_id"))
        or _opt_str(raw_payload.get("agent_name"))
        or _opt_str(raw_payload.get("agent_id"))
        or _opt_str(prov_cfg.get("model"))
    )

    if agent_name and agent_name.strip():
        clean_an = agent_name.strip()
        raw_metadata["agent_name"] = clean_an
        if not agent_id:
            agent_id = clean_an

    # 4. Transcript
    transcript = _opt_str(inner.get("transcript"))
    if not transcript and event_lines:
        transcript = "\n".join(event_lines)
    if not transcript:
        for list_key in ("history", "messages"):
            items = inner.get(list_key)
            if isinstance(items, list) and items:
                lines: list[str] = []
                for turn in items:
                    if not isinstance(turn, dict):
                        continue
                    txt = turn.get("content") or turn.get("text")
                    if isinstance(txt, str) and txt.strip():
                        role = turn.get("role") if isinstance(turn.get("role"), str) and turn.get("role").strip() else "unknown"
                        lines.append(f"{role}: {txt.strip()}")
                if lines:
                    transcript = "\n".join(lines)
                    break
    if not transcript and results:
        transcript = _extract_callback_transcript(results)

    # 5. Summary
    res_summary = results.get("summary") if isinstance(results.get("summary"), dict) else {}
    summary = (
        _opt_str(res_summary.get("short"))
        or _opt_str(res_summary.get("result"))
        or _opt_str(inner.get("summary"))
        or _opt_str(raw_payload.get("summary"))
    )

    # 6. Recording URL
    recording_url = (
        _safe_url(inner.get("recording_url"))
        or _safe_url(inner.get("recordingUrl"))
        or _safe_url(inner.get("audio_url"))
        or _safe_url(raw_payload.get("recording_url"))
    )

    # 7. Timestamps & Duration
    started_raw = (
        inner.get("started_at")
        or inner.get("start_time")
        or metadata.get("created")
        or inner.get("created")
        or raw_payload.get("created")
    )
    ended_raw = inner.get("ended_at") or inner.get("end_time") or inner.get("ended") or raw_payload.get("ended")

    duration_seconds: Optional[float] = None
    for cand in (
        inner.get("duration_seconds"),
        inner.get("duration"),
        metadata.get("duration"),
        resp_details.get("duration"),
    ):
        d = _safe_duration(cand)
        if d is not None:
            duration_seconds = d
            break

    if duration_seconds is None:
        ms_cand = inner.get("duration_ms")
        if ms_cand is not None and not isinstance(ms_cand, bool):
            try:
                f_ms = float(ms_cand)
                if math.isfinite(f_ms) and f_ms >= 0:
                    duration_seconds = round(f_ms / 1000.0, 3)
            except (TypeError, ValueError, OverflowError):
                pass

    if duration_seconds is None:
        st_dt = _parse_datetime(started_raw)
        en_dt = _parse_datetime(ended_raw)
        if st_dt is not None and en_dt is not None:
            diff = (en_dt - st_dt).total_seconds()
            if diff >= 0:
                duration_seconds = round(diff, 3)

    duration_ms = int(round(duration_seconds * 1000)) if duration_seconds is not None else None

    # 8. Status
    status = "unknown"
    code = inner.get("code")
    if isinstance(inner.get("status"), str) and inner["status"].strip():
        cleaned = inner["status"].strip().lower()
        status = _STATUS_MAP.get(cleaned, cleaned)
    elif event_str and event_str.strip().lower() in _STATUS_MAP:
        status = _STATUS_MAP[event_str.strip().lower()]
    elif isinstance(code, int) and not isinstance(code, bool):
        if code == 200:
            status = "completed"
        elif code >= 400:
            status = "failed"
    elif inner.get("error"):
        status = "failed"
    elif results:
        status = "completed"

    explicit_completed = (
        isinstance(inner.get("status"), str)
        and inner["status"].strip().lower() == "completed"
    )
    if has_error_event and not explicit_completed:
        status = "failed"

    # 9. Extra metadata preservation
    for mk in (
        "extra",
        "models",
        "model_info",
        "channels",
        "sha256",
        "tags",
    ):
        if metadata.get(mk) is not None:
            raw_metadata[mk] = metadata[mk]

    for rk in ("sentiments", "topics", "intents"):
        if results.get(rk) is not None:
            raw_metadata[rk] = results[rk]

    for mgmt_key in (
        "path",
        "method",
        "code",
        "accessor",
        "api_key_id",
        "deployment",
        "callback",
        "usd",
        "metadata",
    ):
        val = inner.get(mgmt_key) if inner.get(mgmt_key) is not None else raw_payload.get(mgmt_key)
        if val is not None:
            raw_metadata.setdefault(mgmt_key, val)

    if resp_details:
        raw_metadata["response_details"] = resp_details
        if resp_details.get("usd") is not None:
            raw_metadata.setdefault("usd", resp_details["usd"])

    return StandardCall(
        external_id=external_id,
        platform="deepgram",
        agent_id=agent_id,
        transcript=transcript,
        summary=summary,
        recording_url=recording_url,
        duration_ms=duration_ms,
        duration_seconds=duration_seconds,
        status=status,
        started_at=_format_timestamp(started_raw),
        ended_at=_format_timestamp(ended_raw),
        raw_metadata=raw_metadata,
    )
