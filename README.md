# Retell AI Webhook & Sync Connector

FastAPI connector for Retell AI that handles both real-time webhooks (`POST /webhook`) and REST API pulls (`POST /v3/list-calls`). Both paths normalize payloads into the same `StandardCall` schema and persist them to SQLite (`calls.db`) with deduplication.

## What's handled

- **Raw-body HMAC verification**: Reads exact raw UTF-8 bytes before `json.loads()` and verifies `X-Retell-Signature` via `retell-sdk` (including the ~5-minute replay window).
- **Fast `204` ack**: Returns `Response(status_code=204)` immediately and offloads DB work to FastAPI `BackgroundTasks`.
- **`event + external_id` dedup**: `webhook_events` primary key skips duplicate webhook deliveries without reprocessing.
- **`COALESCE` upserts**: `call_started` -> `call_ended` -> `call_analyzed` merge into one row per call without wiping existing non-null fields (`transcript`, `summary`, `duration_ms`) or letting an out-of-order `ongoing` event revert an `ended` status.
- **`/v3/list-calls` sync**: `retell_sync.py` pulls recent calls from Retell's `/v3/list-calls` endpoint via `httpx` and upserts them into the same `calls` table.

## Run & Test Locally

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Set `RETELL_API_KEY` in `.env` (any dummy string works for `test_webhook.py`; use a webhook-badged Retell key for live Retell dashboard tests or `retell_sync.py`).

Start the server:

```bash
./venv/bin/uvicorn main:app --host 0.0.0.0 --port 8080 --reload
```

In a second terminal, run the test suite, inspect `GET /calls`, or run the REST pull:

```bash
./venv/bin/python test_webhook.py
curl http://127.0.0.1:8080/calls
./venv/bin/python retell_sync.py
```

Tip: to test live webhooks from the Retell Dashboard without ngrok, expose port `8080` with `ssh -o StrictHostKeyChecking=no -R 80:localhost:8080 nokey@localhost.run` and append `/webhook` to the printed URL.

## Test Output

```text
=== Webhook Test Summary ===
[PASS] 1. Unsigned request (expected 401, got 401)
[PASS] 2. Wrong API key (expected 401, got 401)
[PASS] 3. Tampered body (expected 401, got 401)
[PASS] 4. Replay attack (10 min old) (expected 401, got 401)
[PASS] 5.1. Lifecycle event (call_started) (expected 204, got 204)
[PASS] 5.2. Lifecycle event (call_ended) (expected 204, got 204)
[PASS] 5.3. Lifecycle event (call_analyzed) (expected 204, got 204)
[PASS] 6. Unknown event (transcript_updated) (expected 204, got 204)
[PASS] 7a. Deduplication (1st call_ended) (expected 204, got 204)
[PASS] 7b. Deduplication (2nd call_ended) (expected 204, got 204)
[PASS] 8.1. Lifecycle upsert POST (expected 204, got 204)
[PASS] 8.2. Lifecycle upsert POST (expected 204, got 204)
[PASS] 8.3. Lifecycle upsert POST (expected 204, got 204)
[PASS] 8.4. GET /calls merged lifecycle row (status=200, rows=1, call_status=ended, has_transcript=True, has_summary=True)
```

Merged `GET /calls` row after `call_started` -> `call_ended` -> `call_analyzed`:

```json
{
  "external_id": "call_test_lifecycle_1796254152449",
  "platform": "retell",
  "agent_id": "agent_001",
  "transcript": "Agent: Hello! User: Hi there, checking my order.",
  "summary": "User inquired about order status.",
  "recording_url": null,
  "duration_ms": 45000,
  "status": "ended",
  "updated_at": "2026-12-02 23:29:12"
}
```
