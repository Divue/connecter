import json
import math
import os
import sqlite3
import threading
from pathlib import Path
from typing import Any, Optional

from core.models import StandardCall

DB_PATH = Path(os.getenv("DATABASE_PATH", str(Path(__file__).resolve().parent.parent / "calls.db")))
_DB_WRITE_LOCK = threading.RLock()

_SENSITIVE_METADATA_KEYS = frozenset({
    "access_token",
    "authorization",
    "api_key",
    "x-api-key",
    "x_api_key",
    "webhook_secret",
    "x-webhook-secret",
    "x_webhook_secret",
    "password",
    "client_secret",
    "private_key",
    "secret_key",
    "refresh_token",
    "id_token",
    "bearer_token",
    "auth_token",
})


def _sanitize_json_value(obj: Any) -> Any:
    if isinstance(obj, float):
        return obj if math.isfinite(obj) else None
    if isinstance(obj, dict):
        return {k: _sanitize_json_value(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_sanitize_json_value(v) for v in obj]
    return obj


def _redact_sensitive_metadata(obj: Any) -> Any:
    """Recursively strip sensitive credential keys from metadata dicts."""
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for k, v in obj.items():
            if isinstance(k, str) and k.strip().lower() in _SENSITIVE_METADATA_KEYS:
                continue
            cleaned[k] = _redact_sensitive_metadata(v)
        return cleaned
    if isinstance(obj, list):
        return [_redact_sensitive_metadata(item) for item in obj]
    return obj


def _get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=5.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    return conn


def init_db() -> None:
    """Initialize SQLite tables for calls and webhook event deduplication."""
    with _get_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS calls (
                external_id TEXT NOT NULL,
                platform TEXT NOT NULL,
                agent_id TEXT,
                transcript TEXT,
                summary TEXT,
                recording_url TEXT,
                duration_ms INTEGER,
                duration_seconds REAL,
                status TEXT,
                started_at TEXT,
                ended_at TEXT,
                raw_metadata TEXT,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (platform, external_id)
            )
            """
        )

        # Migrate older calls table if new columns are missing
        existing_cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(calls)").fetchall()
        }
        migrations = {
            "duration_seconds": "REAL",
            "started_at": "TEXT",
            "ended_at": "TEXT",
            "raw_metadata": "TEXT",
        }
        for col_name, col_type in migrations.items():
            if col_name not in existing_cols:
                conn.execute(f"ALTER TABLE calls ADD COLUMN {col_name} {col_type}")

        # Check if legacy webhook_events table exists with (event, external_id)
        event_cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(webhook_events)").fetchall()
        }
        if event_cols and "platform" not in event_cols:
            conn.execute(
                """
                CREATE TABLE webhook_events_new (
                    platform TEXT NOT NULL DEFAULT 'retell',
                    event_type TEXT NOT NULL,
                    external_id TEXT NOT NULL,
                    received_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    PRIMARY KEY (platform, event_type, external_id)
                )
                """
            )
            conn.execute(
                """
                INSERT OR IGNORE INTO webhook_events_new (platform, event_type, external_id, received_at)
                SELECT 'retell', event, external_id, received_at FROM webhook_events
                """
            )
            conn.execute("DROP TABLE webhook_events")
            conn.execute("ALTER TABLE webhook_events_new RENAME TO webhook_events")
        else:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS webhook_events (
                    platform TEXT NOT NULL DEFAULT 'retell',
                    event_type TEXT NOT NULL,
                    external_id TEXT NOT NULL,
                    received_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    PRIMARY KEY (platform, event_type, external_id)
                )
                """
            )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_calls_updated_at ON calls (updated_at DESC)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_calls_platform_updated_at ON calls (platform, updated_at DESC)"
        )
        conn.commit()


def record_webhook_event(
    event_type: str,
    external_id: str,
    platform: str = "retell",
) -> bool:
    """Record a webhook event; return False if already processed (duplicate)."""
    clean_id = external_id.strip() if isinstance(external_id, str) else ""
    if not clean_id:
        return False
    try:
        with _DB_WRITE_LOCK:
            with _get_connection() as conn:
                conn.execute(
                    "INSERT INTO webhook_events (platform, event_type, external_id) VALUES (?, ?, ?)",
                    (platform, event_type, clean_id),
                )
                conn.commit()
        return True
    except sqlite3.IntegrityError:
        return False


def upsert_call(call: StandardCall) -> None:
    """Insert or update a call, preserving existing non-null fields."""
    clean_id = call.external_id.strip() if isinstance(call.external_id, str) else ""
    if not clean_id:
        return
    with _DB_WRITE_LOCK:
        with _get_connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            merged_metadata: dict[str, Any] = {}
            existing_row = conn.execute(
                "SELECT raw_metadata FROM calls WHERE platform = ? AND external_id = ?",
                (call.platform, clean_id),
            ).fetchone()
            if existing_row and existing_row["raw_metadata"]:
                try:
                    loaded = json.loads(existing_row["raw_metadata"])
                    if isinstance(loaded, dict):
                        merged_metadata.update(
                            _redact_sensitive_metadata(_sanitize_json_value(loaded))
                        )
                except (json.JSONDecodeError, TypeError):
                    pass
            if call.raw_metadata:
                merged_metadata.update(
                    _redact_sensitive_metadata(_sanitize_json_value(call.raw_metadata))
                )

            raw_metadata_json = (
                json.dumps(merged_metadata, ensure_ascii=False, allow_nan=False)
                if merged_metadata
                else None
            )

            conn.execute(
                """
                INSERT INTO calls (
                    external_id,
                    platform,
                    agent_id,
                    transcript,
                    summary,
                    recording_url,
                    duration_ms,
                    duration_seconds,
                    status,
                    started_at,
                    ended_at,
                    raw_metadata
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(platform, external_id) DO UPDATE SET
                    agent_id = COALESCE(excluded.agent_id, calls.agent_id),
                    transcript = COALESCE(excluded.transcript, calls.transcript),
                    summary = COALESCE(excluded.summary, calls.summary),
                    recording_url = COALESCE(excluded.recording_url, calls.recording_url),
                    duration_ms = COALESCE(excluded.duration_ms, calls.duration_ms),
                    duration_seconds = COALESCE(excluded.duration_seconds, calls.duration_seconds),
                    started_at = COALESCE(excluded.started_at, calls.started_at),
                    ended_at = COALESCE(excluded.ended_at, calls.ended_at),
                    raw_metadata = COALESCE(excluded.raw_metadata, calls.raw_metadata),
                    status = CASE
                        WHEN LOWER(COALESCE(calls.status, '')) IN ('completed', 'ended', 'failed')
                             AND LOWER(COALESCE(excluded.status, '')) IN ('in_progress', 'ongoing', 'started', 'ringing', 'queued', 'initiated', 'unknown', '')
                        THEN calls.status
                        ELSE COALESCE(excluded.status, calls.status)
                    END,
                    updated_at = CURRENT_TIMESTAMP
                """,
                (
                    clean_id,
                    call.platform,
                    call.agent_id,
                    call.transcript,
                    call.summary,
                    call.recording_url,
                    call.duration_ms,
                    call.duration_seconds,
                    call.status,
                    call.started_at,
                    call.ended_at,
                    raw_metadata_json,
                ),
            )
            conn.commit()


def get_all_calls(
    limit: Optional[int] = None,
    offset: int = 0,
    platform: Optional[str] = None,
) -> list[dict[str, Any]]:
    """Fetch saved calls ordered by most recently updated, with optional filter/pagination."""
    query = "SELECT * FROM calls"
    params: list[Any] = []
    if platform is not None and platform.strip():
        query += " WHERE platform = ?"
        params.append(platform.strip())
    query += " ORDER BY updated_at DESC"
    if limit is not None:
        query += " LIMIT ? OFFSET ?"
        params.extend([limit, offset])
    elif offset > 0:
        query += " LIMIT -1 OFFSET ?"
        params.append(offset)

    with _get_connection() as conn:
        rows = conn.execute(query, params).fetchall()
    result: list[dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        raw_meta = item.get("raw_metadata")
        if isinstance(raw_meta, str):
            try:
                loaded_meta = json.loads(raw_meta)
                item["raw_metadata"] = (
                    _redact_sensitive_metadata(_sanitize_json_value(loaded_meta))
                    if isinstance(loaded_meta, dict)
                    else {}
                )
            except json.JSONDecodeError:
                item["raw_metadata"] = {}
        elif raw_meta is None:
            item["raw_metadata"] = {}
        result.append(item)
    return result
