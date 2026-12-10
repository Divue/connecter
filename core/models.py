from typing import Any, Optional
from pydantic import BaseModel, Field


class StandardCall(BaseModel):
    """Normalized call representation across voice AI platforms."""

    external_id: str
    platform: str = "retell"
    agent_id: Optional[str] = None
    transcript: Optional[str] = None
    summary: Optional[str] = None
    recording_url: Optional[str] = None
    duration_ms: Optional[int] = None
    duration_seconds: Optional[float] = None
    status: str = "unknown"
    started_at: Optional[str] = None
    ended_at: Optional[str] = None
    raw_metadata: dict[str, Any] = Field(default_factory=dict)
