from datetime import datetime, timezone
import math
from typing import Any, Optional
from urllib.parse import urlparse

from core.models import StandardCall

_RETELL_METADATA_KEYS = (
    "call_type",
    "call_analysis",
    "disconnection_reason",
    "metadata",
    "retell_llm_dynamic_variables",
    "from_number",
    "to_number",
    "direction",
    "agent_name",
    "transcript_with_tool_calls",
    "call_cost",
)


def _opt_url(val: Any) -> Optional[str]:
    if isinstance(val, str):
        s = val.strip()
        if not s or any(ord(c) < 32 or ord(c) == 127 for c in s):
            return None
        parsed = urlparse(s)
        if parsed.scheme.lower() in ("http", "https") and bool(parsed.netloc):
            return s
    return None


def _opt_str(val: Any) -> Optional[str]:
    return val if isinstance(val, str) and val.strip() else None


def _strip_access_token(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {
            k: _strip_access_token(v)
            for k, v in obj.items()
            if k.lower() != "access_token"
        }
    if isinstance(obj, list):
        return [_strip_access_token(item) for item in obj]
    return obj


def _extract_retell_transcript(raw_call: dict[str, Any]) -> Optional[str]:
    direct = _opt_str(raw_call.get("transcript"))
    if direct is not None:
        return direct
    t_obj = raw_call.get("transcript_object")
    if isinstance(t_obj, list) and t_obj:
        lines: list[str] = []
        for turn in t_obj:
            if not isinstance(turn, dict):
                continue
            content = turn.get("content") or turn.get("text")
            if not isinstance(content, str) or not content.strip():
                continue
            role = turn.get("role") or "unknown"
            lines.append(f"{role}: {content}")
        if lines:
            return "\n".join(lines)
    return None


def _ms_to_iso(val: Any) -> Optional[str]:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        try:
            return (
                datetime.fromtimestamp(float(val) / 1000.0, tz=timezone.utc)
                .isoformat()
                .replace("+00:00", "Z")
            )
        except (ValueError, OverflowError, OSError):
            return None
    return None


def normalize_retell_call(raw_call: dict[str, Any]) -> StandardCall:
    """Map a raw Retell call payload (webhook or list-calls) into StandardCall."""
    call_analysis = raw_call.get("call_analysis") or {}
    summary = _opt_str(
        call_analysis.get("call_summary") if isinstance(call_analysis, dict) else None
    )

    duration_ms = raw_call.get("duration_ms")
    if duration_ms is None:
        start_ts = raw_call.get("start_timestamp")
        end_ts = raw_call.get("end_timestamp")
        if isinstance(start_ts, (int, float)) and isinstance(end_ts, (int, float)):
            duration_ms = int(end_ts - start_ts)

    duration_ms_int: Optional[int] = None
    if duration_ms is not None and not isinstance(duration_ms, bool):
        try:
            f_ms = float(duration_ms)
            if math.isfinite(f_ms):
                duration_ms_int = int(f_ms)
        except (TypeError, ValueError, OverflowError):
            duration_ms_int = None

    duration_seconds = (
        round(duration_ms_int / 1000.0, 3) if duration_ms_int is not None else None
    )

    raw_metadata = {
        k: _strip_access_token(raw_call.get(k))
        for k in _RETELL_METADATA_KEYS
        if raw_call.get(k) is not None
    }
    raw_metadata.pop("access_token", None)

    call_cost = raw_call.get("call_cost")
    if isinstance(call_cost, dict):
        combined = call_cost.get("combined_cost")
        if isinstance(combined, (int, float)) and not isinstance(combined, bool) and math.isfinite(float(combined)):
            raw_metadata["total_cost_usd"] = round(float(combined) / 100.0, 6)

    meta = raw_call.get("metadata") if isinstance(raw_call.get("metadata"), dict) else {}
    dyn = raw_call.get("retell_llm_dynamic_variables") if isinstance(raw_call.get("retell_llm_dynamic_variables"), dict) else {}
    user_id = meta.get("user_id") or dyn.get("user_id")
    if user_id is not None:
        raw_metadata["user_id"] = user_id

    raw_agent = raw_call.get("agent_id")
    agent_id = str(raw_agent) if isinstance(raw_agent, (str, int)) and not isinstance(raw_agent, bool) else None
    raw_status = raw_call.get("call_status")
    status = raw_status.strip() if isinstance(raw_status, str) and raw_status.strip() else "unknown"

    return StandardCall(
        external_id=str(raw_call.get("call_id") or ""),
        platform="retell",
        agent_id=agent_id,
        transcript=_extract_retell_transcript(raw_call),
        summary=summary,
        recording_url=_opt_url(raw_call.get("recording_url")),
        duration_ms=duration_ms_int,
        duration_seconds=duration_seconds,
        status=status,
        started_at=_ms_to_iso(raw_call.get("start_timestamp")),
        ended_at=_ms_to_iso(raw_call.get("end_timestamp")),
        raw_metadata=raw_metadata,
    )
