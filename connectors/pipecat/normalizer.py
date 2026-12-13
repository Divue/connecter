from datetime import datetime, timezone
import math
from typing import Any, Optional
from urllib.parse import urlparse

from core.models import StandardCall

_PIPECAT_METADATA_KEYS = (
    "event_type",
    "org",
    "organizationId",
    "deploymentId",
    "serviceId",
    "completionStatus",
    "botStartSeconds",
    "coldStart",
    "resourceMetrics",
    "meetingIds",
    "transport",
    "room_name",
    "from_number",
    "to_number",
    "sip_headers",
    "metrics",
    "latency",
    "metadata",
    "webhook_test",
)

_STATUS_MAP = {
    "http_completed": "completed",
    "ws_connection_closed": "completed",
    "completed": "completed",
    "ended": "completed",
    "session.ended": "completed",
    "call.ended": "completed",
    "http_error": "failed",
    "error": "failed",
    "failed": "failed",
    "session.failed": "failed",
    "call.failed": "failed",
    "active": "in_progress",
    "running": "in_progress",
    "in_progress": "in_progress",
    "started": "in_progress",
    "session.started": "in_progress",
    "call.started": "in_progress",
}


def _opt_str(val: Any) -> Optional[str]:
    return val if isinstance(val, str) and val.strip() else None


def _unwrap_payload(raw_payload: dict[str, Any]) -> tuple[dict[str, Any], Optional[str]]:
    event_name = raw_payload.get("event_type") or raw_payload.get("event")
    event_str = event_name.strip() if isinstance(event_name, str) and event_name.strip() else None

    for key in ("data", "session", "call"):
        inner = raw_payload.get(key)
        if isinstance(inner, dict):
            return inner, event_str

    return raw_payload, event_str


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


def _extract_transcript(inner: dict[str, Any], top: dict[str, Any]) -> Optional[str]:
    for src in (inner, top):
        tx = src.get("transcript")
        if isinstance(tx, str) and tx.strip():
            return tx

    for src in (inner, top):
        for key in ("messages", "turns", "utterances", "conversation"):
            items = src.get(key)
            if isinstance(items, list) and items:
                lines: list[str] = []
                for turn in items:
                    if not isinstance(turn, dict):
                        continue
                    text = turn.get("content") or turn.get("text") or turn.get("message")
                    if not isinstance(text, str) or not text.strip():
                        continue
                    speaker = (
                        turn.get("role")
                        or turn.get("speaker")
                        or turn.get("user")
                        or "unknown"
                    )
                    if not isinstance(speaker, str) or not speaker.strip():
                        speaker = "unknown"
                    lines.append(f"{speaker}: {text}")
                if lines:
                    return "\n".join(lines)

    return None


def _extract_summary(inner: dict[str, Any], top: dict[str, Any]) -> Optional[str]:
    for src in (inner, top):
        for key in ("summary", "call_summary"):
            val = _opt_str(src.get(key))
            if val is not None:
                return val
        analysis = src.get("analysis")
        if isinstance(analysis, dict):
            nested = _opt_str(analysis.get("summary"))
            if nested is not None:
                return nested
    return None


def _extract_recording_url(inner: dict[str, Any], top: dict[str, Any]) -> Optional[str]:
    for src in (inner, top):
        for key in ("recording_url", "recordingUrl", "audio_url"):
            val = _opt_str(src.get(key))
            if val is not None:
                s = val.strip()
                if not any(ord(c) < 32 or ord(c) == 127 for c in s):
                    p = urlparse(s)
                    if p.scheme.lower() in ("http", "https") and bool(p.netloc):
                        return s
    return None


def _extract_durations(
    inner: dict[str, Any],
    top: dict[str, Any],
    start_raw: Any,
    end_raw: Any,
) -> tuple[Optional[float], Optional[int]]:
    for src in (inner, top):
        for key in ("duration_seconds", "duration"):
            val = src.get(key)
            if val is not None and not isinstance(val, bool):
                try:
                    f_val = float(val)
                    if math.isfinite(f_val) and f_val >= 0:
                        seconds = round(f_val, 2)
                        return seconds, int(round(seconds * 1000))
                except (TypeError, ValueError, OverflowError):
                    pass

        ms_val = src.get("duration_ms")
        if ms_val is not None and not isinstance(ms_val, bool):
            try:
                f_ms = float(ms_val)
                if math.isfinite(f_ms) and f_ms >= 0:
                    ms = int(round(f_ms))
                    return round(ms / 1000.0, 2), ms
            except (TypeError, ValueError, OverflowError):
                pass

    start_dt = _parse_datetime(start_raw)
    end_dt = _parse_datetime(end_raw)
    if start_dt is not None and end_dt is not None:
        diff = (end_dt - start_dt).total_seconds()
        if diff < 0:
            return None, None
        return round(diff, 2), int(round(diff * 1000))

    return None, None


def _extract_status(inner: dict[str, Any], top: dict[str, Any], event_str: Optional[str]) -> str:
    for candidate in (
        inner.get("completionStatus"),
        top.get("completionStatus"),
        inner.get("status"),
        top.get("status"),
        event_str,
    ):
        if isinstance(candidate, str) and candidate.strip():
            cleaned = candidate.strip().lower()
            return _STATUS_MAP.get(cleaned, cleaned)
    return "unknown"


def normalize_pipecat_call(
    raw_payload: dict[str, Any],
    webhook_test: Optional[str] = None,
) -> StandardCall:
    """Map a Pipecat Cloud or self-hosted Pipecat payload into StandardCall."""
    inner, event_str = _unwrap_payload(raw_payload)

    ext_id = ""
    for src in (inner, raw_payload):
        for key in ("sessionId", "session_id", "call_id", "callId", "conversation_id"):
            val = src.get(key)
            if isinstance(val, str) and val.strip():
                ext_id = val.strip()
                break
        if ext_id:
            break

    agent_id: Optional[str] = None
    for src in (inner, raw_payload):
        for key in ("serviceId", "service_id", "agent_name", "agentName", "agent_id", "bot_id"):
            val = src.get(key)
            if isinstance(val, (str, int)) and not isinstance(val, bool) and str(val).strip():
                agent_id = str(val).strip()
                break
        if agent_id is not None:
            break

    start_raw = (
        inner.get("started_at")
        or inner.get("start_time")
        or inner.get("createdAt")
        or inner.get("created_at")
        or raw_payload.get("started_at")
        or raw_payload.get("start_time")
        or raw_payload.get("createdAt")
        or raw_payload.get("created_at")
    )
    end_raw = (
        inner.get("ended_at")
        or inner.get("end_time")
        or inner.get("endedAt")
        or raw_payload.get("ended_at")
        or raw_payload.get("end_time")
        or raw_payload.get("endedAt")
    )

    duration_seconds, duration_ms = _extract_durations(inner, raw_payload, start_raw, end_raw)

    raw_metadata: dict[str, Any] = {}
    for key in _PIPECAT_METADATA_KEYS:
        val = inner.get(key) if inner.get(key) is not None else raw_payload.get(key)
        if val is not None:
            raw_metadata[key] = val
    if webhook_test is not None and webhook_test.strip().lower() == "true":
        raw_metadata["webhook_test"] = True

    return StandardCall(
        external_id=ext_id,
        platform="pipecat",
        agent_id=agent_id,
        transcript=_extract_transcript(inner, raw_payload),
        summary=_extract_summary(inner, raw_payload),
        recording_url=_extract_recording_url(inner, raw_payload),
        duration_ms=duration_ms,
        duration_seconds=duration_seconds,
        status=_extract_status(inner, raw_payload, event_str),
        started_at=_format_timestamp(start_raw),
        ended_at=_format_timestamp(end_raw),
        raw_metadata=raw_metadata,
    )


def _otlp_attr_value(val_obj: Any) -> Any:
    if not isinstance(val_obj, dict):
        return val_obj
    for key in ("stringValue", "boolValue", "intValue", "doubleValue"):
        if key in val_obj:
            val = val_obj[key]
            if key == "intValue" and isinstance(val, str) and val.lstrip("-").isdigit():
                return int(val)
            return val
    if "arrayValue" in val_obj and isinstance(val_obj["arrayValue"], dict):
        return [
            _otlp_attr_value(v)
            for v in (val_obj["arrayValue"].get("values") or [])
        ]
    return val_obj


def _otlp_attrs_to_dict(attrs: Any) -> dict[str, Any]:
    if not isinstance(attrs, list):
        return {}
    result: dict[str, Any] = {}
    for item in attrs:
        if isinstance(item, dict) and isinstance(item.get("key"), str):
            result[item["key"]] = _otlp_attr_value(item.get("value"))
    return result


def _is_pipecat_relevant_span(span_name: str, attrs: dict[str, Any]) -> bool:
    if any(
        k in attrs
        for k in (
            "conversation_id",
            "conversation.id",
            "pipecat.conversation_id",
            "session.id",
            "sessionId",
            "enduser.id",
            "metrics.ttfb",
            "gen_ai.system",
            "gen_ai.usage.input_tokens",
            "gen_ai.usage.output_tokens",
            "llm.messages",
        )
    ):
        return True
    if any(k.startswith(("pipecat.", "gen_ai.", "llm.", "turn.")) for k in attrs):
        return True
    lowered = span_name.lower()
    return any(tok in lowered for tok in ("conversation", "turn", "llm", "tts", "stt", "pipecat"))


def normalize_pipecat_otlp_traces(payload: dict[str, Any]) -> list[StandardCall]:
    """Parse OpenTelemetry OTLP/HTTP JSON resourceSpans into StandardCall objects."""
    resource_spans = payload.get("resourceSpans")
    if not isinstance(resource_spans, list):
        return []

    grouped: dict[str, dict[str, Any]] = {}

    for rs in resource_spans:
        if not isinstance(rs, dict):
            continue
        res_obj = rs.get("resource") if isinstance(rs.get("resource"), dict) else {}
        res_attrs = _otlp_attrs_to_dict(res_obj.get("attributes"))

        scope_spans = rs.get("scopeSpans")
        if not isinstance(scope_spans, list):
            continue

        for ss in scope_spans:
            if not isinstance(ss, dict):
                continue
            spans = ss.get("spans")
            if not isinstance(spans, list):
                continue

            for span in spans:
                if not isinstance(span, dict):
                    continue
                span_attrs = _otlp_attrs_to_dict(span.get("attributes"))
                span_name = str(span.get("name") or "")
                conv_id = (
                    span_attrs.get("conversation_id")
                    or span_attrs.get("conversation.id")
                    or span_attrs.get("pipecat.conversation_id")
                    or span_attrs.get("session.id")
                    or span_attrs.get("sessionId")
                )
                trace_id = span.get("traceId")

                if conv_id:
                    group_key = str(conv_id).strip()
                elif trace_id and _is_pipecat_relevant_span(span_name, span_attrs):
                    group_key = str(trace_id).strip()
                else:
                    continue

                if not group_key:
                    continue

                grp = grouped.setdefault(
                    group_key,
                    {
                        "external_id": group_key,
                        "agent_id": (
                            span_attrs.get("agent_name")
                            or res_attrs.get("agent_name")
                            or res_attrs.get("service.name")
                            or span_attrs.get("serviceId")
                        ),
                        "start_ns": [],
                        "end_ns": [],
                        "transcript_lines": [],
                        "has_error": False,
                        "raw_metadata": {},
                    },
                )

                for ns_key, bucket in (
                    ("startTimeUnixNano", "start_ns"),
                    ("endTimeUnixNano", "end_ns"),
                ):
                    ns_val = span.get(ns_key)
                    if ns_val is not None and not isinstance(ns_val, bool):
                        try:
                            f_ns = float(ns_val)
                            if math.isfinite(f_ns) and f_ns > 0:
                                grp[bucket].append(f_ns)
                        except (TypeError, ValueError, OverflowError):
                            pass

                status_obj = span.get("status")
                if isinstance(status_obj, dict) and status_obj.get("code") == 2:
                    grp["has_error"] = True

                # Extract LLM / turn messages
                for k_in in ("gen_ai.prompt", "input.value", "llm.input"):
                    if isinstance(span_attrs.get(k_in), str) and span_attrs[k_in].strip():
                        grp["transcript_lines"].append(f"user: {span_attrs[k_in].strip()}")
                for k_out in ("gen_ai.completion", "output.value", "llm.output"):
                    if isinstance(span_attrs.get(k_out), str) and span_attrs[k_out].strip():
                        grp["transcript_lines"].append(f"assistant: {span_attrs[k_out].strip()}")

                for idx in range(10):
                    p_content = span_attrs.get(f"gen_ai.prompt.{idx}.content")
                    if isinstance(p_content, str) and p_content.strip():
                        p_role = span_attrs.get(f"gen_ai.prompt.{idx}.role") or "user"
                        grp["transcript_lines"].append(f"{p_role}: {p_content.strip()}")
                    c_content = span_attrs.get(f"gen_ai.completion.{idx}.content")
                    if isinstance(c_content, str) and c_content.strip():
                        c_role = span_attrs.get(f"gen_ai.completion.{idx}.role") or "assistant"
                        grp["transcript_lines"].append(f"{c_role}: {c_content.strip()}")

                # Collect metrics & enduser metadata
                for meta_key in (
                    "enduser.id",
                    "metrics.ttfb",
                    "gen_ai.usage.input_tokens",
                    "gen_ai.usage.output_tokens",
                    "llm.token_count.prompt",
                    "llm.token_count.completion",
                    "tool_calls",
                ):
                    if span_attrs.get(meta_key) is not None:
                        grp["raw_metadata"][meta_key] = span_attrs[meta_key]
                if trace_id:
                    grp["raw_metadata"].setdefault("trace_id", trace_id)

    calls: list[StandardCall] = []
    for grp in grouped.values():
        start_s = min(grp["start_ns"]) / 1e9 if grp["start_ns"] else None
        end_s = max(grp["end_ns"]) / 1e9 if grp["end_ns"] else None
        duration_seconds: Optional[float] = None
        duration_ms: Optional[int] = None
        if start_s is not None and end_s is not None and end_s >= start_s:
            diff = end_s - start_s
            duration_seconds = round(diff, 3)
            duration_ms = int(round(diff * 1000))

        agent_raw = grp["agent_id"]
        agent_id = str(agent_raw).strip() if agent_raw is not None and str(agent_raw).strip() else None

        calls.append(
            StandardCall(
                external_id=grp["external_id"],
                platform="pipecat",
                agent_id=agent_id,
                transcript="\n".join(grp["transcript_lines"]) if grp["transcript_lines"] else None,
                duration_ms=duration_ms,
                duration_seconds=duration_seconds,
                status="failed" if grp["has_error"] else "completed",
                started_at=_format_timestamp(start_s),
                ended_at=_format_timestamp(end_s),
                raw_metadata=grp["raw_metadata"],
            )
        )

    return calls
