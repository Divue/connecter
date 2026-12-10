from datetime import datetime, timezone
import math
from typing import Any, Optional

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
)


def _opt_str(val: Any) -> Optional[str]:
    return val if isinstance(val, str) and val.strip() else None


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
        k: raw_call.get(k)
        for k in _RETELL_METADATA_KEYS
        if raw_call.get(k) is not None
    }

    raw_agent = raw_call.get("agent_id")
    agent_id = str(raw_agent) if isinstance(raw_agent, (str, int)) and not isinstance(raw_agent, bool) else None
    raw_status = raw_call.get("call_status")
    status = raw_status.strip() if isinstance(raw_status, str) and raw_status.strip() else "unknown"

    return StandardCall(
        external_id=str(raw_call.get("call_id") or ""),
        platform="retell",
        agent_id=agent_id,
        transcript=_opt_str(raw_call.get("transcript")),
        summary=summary,
        recording_url=_opt_str(raw_call.get("recording_url")),
        duration_ms=duration_ms_int,
        duration_seconds=duration_seconds,
        status=status,
        started_at=_ms_to_iso(raw_call.get("start_timestamp")),
        ended_at=_ms_to_iso(raw_call.get("end_timestamp")),
        raw_metadata=raw_metadata,
    )
