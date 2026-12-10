# STRICT ENGINEERING RULES FOR VOICE AI CONNECTORS

You are building modular, production-grade Voice AI connectors in Python (FastAPI + Pydantic v2 + httpx + SQLite/Postgres-ready). You MUST follow every rule below without deviation:

## 1. DIRECTORY & FILE ISOLATION
- Never create flat files in the root directory. Every platform MUST live in its own self-contained package: `connectors/<platform_slug>/`.
- Every connector package MUST contain exactly these 5 files:
  1. `__init__.py` (exports `router` and `sync_calls`)
  2. `security.py` (signature/auth verification only)
  3. `normalizer.py` (pure payload -> `StandardCall` mapping only)
  4. `router.py` (FastAPI `APIRouter` webhook handler)
  5. `client.py` (async REST API pull client using `httpx`)
- Never modify `core/models.py` or `core/database.py` when adding a new connector unless explicitly instructed.

## 2. UNIFIED SCHEMA (`StandardCall`)
- All connectors (both webhook Push and REST Pull) MUST output `core.models.StandardCall`.
- Store any platform-specific fields that do not fit top-level `StandardCall` attributes inside `raw_metadata: dict[str, Any]` so zero data is lost.
- Never let missing optional fields crash the normalizer—always use `.get()` with safe defaults (`None`, `""`, or `0`).

## 3. WEBHOOK SECURITY & EXECUTION ORDER (`router.py`)
Every webhook endpoint MUST execute steps in this exact sequence:
1. Read exact raw request bytes (`raw_body = await request.body()`) BEFORE parsing JSON.
2. Verify signature/token via `security.py`. If missing, invalid, or expired, immediately return `HTTP 401 Unauthorized`.
3. Parse JSON safely (return `HTTP 400` on malformed JSON).
4. Enqueue processing + DB upsert into FastAPI `BackgroundTasks`.
5. Immediately return `HTTP 204 No Content` (must respond well under 1 second to prevent platform timeout retries).

## 4. DEDUPLICATION & NON-DESTRUCTIVE UPSERTS
- Always pass an `event_id` or composite `(platform, event_type, external_id)` key to `core.database` so duplicate webhook retries are skipped idempotently.
- Upserts MUST use non-destructive `COALESCE` merging so lifecycle events (`call_started`, `call_ended`, `call_analyzed`) merge into one row without overwriting previously populated fields (such as `transcript` or `summary`) with `NULL`.

## 5. ASYNC HTTP & RELIABILITY (`client.py`)
- Use `httpx.AsyncClient` with explicit timeouts (`timeout=15.0`) and pagination handling for REST API pull scripts.
- Read all API keys and webhook secrets from environment variables via `os.getenv()`—never hardcode credentials.
- Update `.env.example` whenever a new connector adds environment variables.

## 6. MANDATORY VERIFICATION TEST (`tests/test_<platform_slug>.py`)
- Every new connector MUST include a `pytest` file testing:
  1. Missing or invalid signature -> `401`
  2. Valid signed webhook payload -> `204` and accurate `StandardCall` field mapping
  3. Duplicate webhook delivery -> skipped cleanly without duplicate DB rows
  4. Multi-event lifecycle merge -> earlier fields preserved when later events arrive
- Do not mark a connector complete until `pytest tests/test_<platform_slug>.py` passes 100%.