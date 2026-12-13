# Voice AI Connectors — Integration Reference

Comprehensive developer reference for all **17 Voice AI connectors** in this repository (`retell`, `bland`, `synthflow`, `sarvam`, `telnyx`, `trellus`, `ultravox`, `voiceflow`, `smallest_atoms`, `bolna`, `agentphone`, `botpress`, `cartesia`, `pipecat`, `deepgram`, `rasa`, `dograh`).

---

## 1. Quick Start & Integration Options

### Option A — Run Standalone

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# Fill in credentials in .env, then start the server:
./venv/bin/uvicorn main:app --host 0.0.0.0 --port 8000 --reload
```

Query persisted calls (supports optional `limit`, `offset`, `platform` query params, and optional `CALLS_API_KEY` Bearer / `X-API-Key` protection; incoming webhook bodies are capped by `MAX_WEBHOOK_BODY_BYTES`, default `5242880`):

```bash
curl "http://127.0.0.1:8000/calls?limit=50&offset=0"
```

### Option B — Mount Individual Connectors into an Existing FastAPI App

```python
from contextlib import asynccontextmanager
from fastapi import FastAPI
from connectors.sarvam import router as sarvam_router
from connectors.telnyx import router as telnyx_router
from core.database import init_db

@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield

app = FastAPI(lifespan=lifespan)
app.include_router(sarvam_router)
app.include_router(telnyx_router)
```

### Option C — Trigger Async REST Sync Directly

```python
import asyncio
from connectors.ultravox import sync_calls

async def backfill():
    calls = await sync_calls(include_messages=True, max_pages=5)
    print(f"Synced {len(calls)} Ultravox calls")

asyncio.run(backfill())
```

### `DATABASE_PATH` Override Behavior
`core/database.py` resolves `DB_PATH` from `os.getenv("DATABASE_PATH", "<repo_root>/calls.db")`. Set `DATABASE_PATH` in `.env` or the process environment to isolate test/staging databases without modifying code.

---

## 2. Master Cheat Sheet Table (All 17 Connectors)

| Platform | Webhook Route | Env Variables | Accepted Auth / Signature Headers | REST Pull Endpoint |
| :--- | :--- | :--- | :--- | :--- |
| `retell` | `POST /webhooks/retell` | `RETELL_API_KEY` | `X-Retell-Signature` (`retell-sdk` HMAC + replay window) | `POST https://api.retellai.com/v3/list-calls` |
| `bland` | `POST /webhooks/bland` | `BLAND_API_KEY`, `BLAND_WEBHOOK_SECRET` | `X-Webhook-Signature` (HMAC-SHA256 hex) | `GET https://api.bland.ai/v1/calls` |
| `synthflow` | `POST /webhooks/synthflow` | `SYNTHFLOW_API_KEY`, `SYNTHFLOW_WEBHOOK_SECRET`, `SYNTHFLOW_BASE_URL` | `X-Synthflow-Signature`, `HTTP_SYNTHFLOW_SIGNATURE` (HMAC-SHA256 hex) | `GET {SYNTHFLOW_BASE_URL}/calls` |
| `sarvam` | `POST /webhooks/sarvam` | `SARVAM_API_KEY`, `SARVAM_WEBHOOK_SECRET`, `SARVAM_BASE_URL` | `X-Sarvam-Signature`, `X-Webhook-Signature` (HMAC) / `X-Webhook-Secret` / `Authorization: Bearer` | `GET {SARVAM_BASE_URL}/call-logs` |
| `telnyx` | `POST /webhooks/telnyx` | `TELNYX_API_KEY`, `TELNYX_PUBLIC_KEY`, `TELNYX_WEBHOOK_SECRET`, `TELNYX_BASE_URL` | `telnyx-signature-ed25519` + `telnyx-timestamp` (Ed25519) / `X-Telnyx-Signature`, `X-Webhook-Signature` (HMAC) | `GET {TELNYX_BASE_URL}/calls` |
| `trellus` | `POST /webhooks/trellus` | `TRELLUS_API_KEY`, `TRELLUS_WEBHOOK_SECRET`, `TRELLUS_BASE_URL` | `X-Trellus-Signature`, `X-Webhook-Signature` (HMAC) / `X-Webhook-Secret` / `Authorization: Bearer` | `GET {TRELLUS_BASE_URL}/calls` |
| `ultravox` | `POST /webhooks/ultravox` | `ULTRAVOX_API_KEY`, `ULTRAVOX_WEBHOOK_SECRET`, `ULTRAVOX_BASE_URL` | `X-Ultravox-Webhook-Signature` + `X-Ultravox-Webhook-Timestamp` (HMAC, rotated secrets) / `X-Webhook-Signature` | `GET {ULTRAVOX_BASE_URL}/calls` (+ `/calls/{callId}/messages`) |
| `voiceflow` | `POST /webhooks/voiceflow` | `VOICEFLOW_API_KEY`, `VOICEFLOW_WEBHOOK_SECRET`, `VOICEFLOW_PROJECT_ID`, `VOICEFLOW_BASE_URL` | `svix-id`, `svix-timestamp`, `svix-signature` (Svix `whsec_`) / `X-Voiceflow-Signature`, `X-Webhook-Signature` (HMAC) | `GET {VOICEFLOW_BASE_URL}/v2/transcripts/{VOICEFLOW_PROJECT_ID}` |
| `smallest_atoms` | `POST /webhooks/smallest-atoms` | `SMALLEST_ATOMS_API_KEY`, `SMALLEST_ATOMS_WEBHOOK_SECRET`, `SMALLEST_ATOMS_BASE_URL` | `X-Atoms-Signature`, `X-Smallest-Signature`, `X-Webhook-Signature` (HMAC) / `X-Webhook-Secret` / `Authorization: Bearer` | `GET {SMALLEST_ATOMS_BASE_URL}/conversation` |
| `bolna` | `POST /webhooks/bolna` (optional `?agent_name=`) | `BOLNA_API_KEY`, `BOLNA_WEBHOOK_SECRET`, `BOLNA_ALLOW_UNSIGNED`, `BOLNA_AGENT_ID`, `BOLNA_BASE_URL` | `X-Bolna-Signature`, `X-Webhook-Signature` (HMAC) / `X-Webhook-Secret` / `Authorization: Bearer` (or unsigned if `BOLNA_ALLOW_UNSIGNED=true` & no secret) | `GET {BOLNA_BASE_URL}/agent/{BOLNA_AGENT_ID}/executions` or `/executions` |
| `agentphone` | `POST /webhooks/agentphone` | `AGENTPHONE_API_KEY`, `AGENTPHONE_WEBHOOK_SECRET`, `AGENTPHONE_BASE_URL` | `X-AgentPhone-Signature`, `X-Webhook-Signature` (HMAC) / `X-Webhook-Secret` / `Authorization: Bearer` | `GET {AGENTPHONE_BASE_URL}/calls` |
| `botpress` | `POST /webhooks/botpress` | `BOTPRESS_API_KEY`, `BOTPRESS_BOT_ID`, `BOTPRESS_WEBHOOK_SECRET`, `BOTPRESS_BASE_URL` | `X-Botpress-Signature`, `X-Webhook-Signature` (HMAC) / `X-Webhook-Secret` / `Authorization: Bearer` | `GET {BOTPRESS_BASE_URL}/v1/chat/conversations` (+ `/v1/chat/messages`) |
| `cartesia` | `POST /webhooks/cartesia` | `CARTESIA_API_KEY`, `CARTESIA_WEBHOOK_SECRET`, `CARTESIA_BASE_URL` | `x-webhook-secret` / `webhook-id`+`webhook-timestamp`+`webhook-signature` (Standard Webhooks) / `X-Cartesia-Signature`, `X-Webhook-Signature` / `X-API-Key` / `Authorization: Bearer` | `GET {CARTESIA_BASE_URL}/agents/calls` |
| `pipecat` | `POST /webhooks/pipecat`, `POST /webhooks/pipecat/traces` | `PIPECAT_API_KEY`, `PIPECAT_WEBHOOK_SECRET`, `PIPECAT_AGENT_NAME`, `PIPECAT_BASE_URL` | `svix-id`+`svix-timestamp`+`svix-signature` / `webhook-id`+`webhook-timestamp`+`webhook-signature` (Svix `whsec_`) / `X-Pipecat-Signature`, `X-Webhook-Signature`, `X-Webhook-Secret`, `Authorization: Bearer` | `GET {PIPECAT_BASE_URL}/agents/{PIPECAT_AGENT_NAME}/sessions` |
| `deepgram` | `POST /webhooks/deepgram`, `PUT /webhooks/deepgram` (optional `?agent_name=`) | `DEEPGRAM_API_KEY`, `DEEPGRAM_PROJECT_ID`, `DEEPGRAM_API_KEY_ID`, `DEEPGRAM_CALLBACK_USERNAME`, `DEEPGRAM_CALLBACK_PASSWORD`, `DEEPGRAM_WEBHOOK_SECRET`, `DEEPGRAM_BASE_URL` | `Authorization: Basic` (+ optional `dg-token`) / `X-Deepgram-Signature`, `X-Webhook-Signature`, `X-Webhook-Secret`, `Authorization: Bearer` | `GET {DEEPGRAM_BASE_URL}/projects/{DEEPGRAM_PROJECT_ID}/requests` |
| `rasa` | `POST /webhooks/rasa` (optional `?agent_name=`, `?token=`) | `RASA_API_TOKEN`, `RASA_WEBHOOK_SECRET`, `RASA_USER_ID`, `RASA_CONVERSATION_IDS`, `RASA_BASE_URL` | `X-Rasa-Signature`, `X-Webhook-Signature` (HMAC) / `X-Webhook-Secret`, `X-Rasa-Token`, `Authorization: Bearer`, `?token=` | `GET {RASA_BASE_URL}/conversations/{cid}/tracker` or `/users/{user_id}/trackers` |
| `dograh` | `POST /webhooks/dograh` (optional `?agent_name=`) | `DOGRAH_API_KEY`, `DOGRAH_WEBHOOK_SECRET`, `DOGRAH_WORKFLOW_ID`, `DOGRAH_FETCH_TRANSCRIPT_URL`, `DOGRAH_BASE_URL` | `X-Dograh-Signature`, `X-Webhook-Signature` (HMAC) / `X-Webhook-Secret`, `X-API-Key`, `Authorization: Bearer` | `GET {DOGRAH_BASE_URL}/workflow/{workflow_id}/runs` or `/workflow/runs` |

---

## 3. Unified Output Schema (`StandardCall`)

Defined in `core/models.py`:

| Field | Type | Default / Nullability | Description |
| :--- | :--- | :--- | :--- |
| `external_id` | `str` | Required (non-null) | Provider call/conversation/execution ID |
| `platform` | `str` | `"retell"` | Connector slug (`bland`, `sarvam`, `telnyx`, etc.) |
| `agent_id` | `Optional[str]` | `None` | Agent, bot, assistant, pathway, or project ID |
| `transcript` | `Optional[str]` | `None` | Full call transcript or formatted `speaker: text` lines |
| `summary` | `Optional[str]` | `None` | Post-call summary / evaluation summary |
| `recording_url` | `Optional[str]` | `None` | Audio recording URL |
| `duration_ms` | `Optional[int]` | `None` | Call duration in milliseconds |
| `duration_seconds` | `Optional[float]` | `None` | Call duration in seconds |
| `status` | `str` | `"unknown"` | Normalized status (`in_progress`, `completed`, `ended`, `failed`, etc.) |
| `started_at` | `Optional[str]` | `None` | Start timestamp (ISO-8601 UTC or provider string) |
| `ended_at` | `Optional[str]` | `None` | End timestamp (ISO-8601 UTC or provider string) |
| `raw_metadata` | `dict[str, Any]` | `{}` | Platform-specific extra fields preserved as JSON |

### Database Guarantees (`core/database.py`)
- **SQLite Concurrency:** Connections enable `PRAGMA journal_mode=WAL;` and `PRAGMA busy_timeout=5000;` (`timeout=5.0`).
- **Deduplication (`webhook_events`):** Composite primary key `(platform, event_type, external_id)`. Duplicate deliveries are skipped idempotently. Empty `external_id` payloads (`{}`) are ignored before DB writes.
- **Non-Destructive Merge & Terminal Status Protection:** `upsert_call` uses `COALESCE` for all nullable columns and merges `raw_metadata` JSON keys. Terminal statuses (`completed`, `ended`, `failed`) can **never** be overwritten by late/out-of-order early lifecycle statuses (`in_progress`, `ongoing`, `started`, `ringing`, `queued`, `initiated`, `unknown`).

---

## 4. Per-Connector Integration Reference

### 1. Retell AI (`retell`)
- **Webhook:** `POST /webhooks/retell`
- **Env Vars:** `RETELL_API_KEY` (required for webhook & REST)
- **Auth:** `X-Retell-Signature` verified via `retell.Retell.verify(raw_body_str, api_key, signature)` (HMAC-SHA256 + ~5 min replay window).
- **REST Pull:** `from connectors.retell import sync_calls` → `await sync_calls(api_key=None, limit=10, pagination_key=None, max_pages=10)`. Cursor-paginated via `pagination_key` with cycle guard.
- **Mapping:** `external_id` ← `call.call_id`; `agent_id` ← `call.agent_id`; `transcript` ← `call.transcript`; `summary` ← `call.call_analysis.call_summary`; `recording_url` ← `call.recording_url`; `duration_ms`/`duration_seconds` ← `call.duration_ms` or `end_timestamp - start_timestamp`; `status` ← `call.call_status`; `started_at`/`ended_at` ← epoch ms `start_timestamp`/`end_timestamp`.
- **raw_metadata:** `call_type`, `call_analysis`, `disconnection_reason`, `metadata`, `retell_llm_dynamic_variables`, `from_number`, `to_number`, `direction`.
- **Fixture:** [`fixtures/retell.json`](./fixtures/retell.json)

### 2. Bland AI (`bland`)
- **Webhook:** `POST /webhooks/bland`
- **Env Vars:** `BLAND_API_KEY` (required for REST), `BLAND_WEBHOOK_SECRET` (required for webhook)
- **Auth:** `X-Webhook-Signature` — HMAC-SHA256 lowercase/case-insensitive hex digest over exact raw body bytes.
- **REST Pull:** `from connectors.bland import sync_calls` → `await sync_calls(api_key=None, limit=50, max_pages=10)` (`Authorization: {BLAND_API_KEY}`, offset pagination).
- **Mapping:** `external_id` ← `call_id` / `c_id`; `agent_id` ← `pathway_id` / `agent_id`; `transcript` ← `concatenated_transcript` or `transcripts` array; `summary` ← `summary`; `recording_url` ← `recording_url`; `duration_seconds` ← `call_length * 60` or `corrected_duration`; `status` ← `"failed"` if `error_message` is non-empty, else `status` / `completed` / `queue_status`; `started_at`/`ended_at` ← `created_at` / `end_at`. Event dedup key: `event_id -> event_type -> category -> event -> call.status -> "post_call"`.
- **raw_metadata:** `variables`, `pathway_logs`, `price`, `to`, `from`, `answered_by`, `analysis`, `error_message`.
- **Fixture:** [`fixtures/bland.json`](./fixtures/bland.json)

### 3. Synthflow (`synthflow`)
- **Webhook:** `POST /webhooks/synthflow`
- **Env Vars:** `SYNTHFLOW_API_KEY` (REST), `SYNTHFLOW_WEBHOOK_SECRET` (webhook), `SYNTHFLOW_BASE_URL` (optional, default `https://api.synthflow.ai/v2`)
- **Auth:** `X-Synthflow-Signature` or `HTTP_SYNTHFLOW_SIGNATURE` — HMAC-SHA256 hex digest over raw body bytes (optional `sha256=` prefix).
- **REST Pull:** `from connectors.synthflow import sync_calls` → `await sync_calls(api_key=None, base_url=None, model_id=None, limit=50, offset=0, max_pages=10)`. Reads `response.calls` envelope.
- **Mapping:** `external_id` ← `call_id` / `id`; `agent_id` ← `model_id` / `agent_id`; `transcript` ← `transcript` or `messages`/`turns`/`conversation`/`transcripts`; `summary` ← `summary` / `call_summary` / `analysis.summary`; `duration_seconds` ← `duration`; `status` ← `call_status` / `status`; `started_at`/`ended_at` ← `start_time` / `end_time` (ISO or epoch ms).
- **raw_metadata:** `end_call_reason`, `type_of_call`, `lead_phone_number`, `phone_number_from`, `phone_number_to`, `lead_name`, `executed_actions`, `all_executed_actions`, `collected_variables`, `telephony_disconnect_reason`, `telephony_rtp_mos`, `judge_results`.
- **Fixture:** [`fixtures/synthflow.json`](./fixtures/synthflow.json)

### 4. Sarvam (`sarvam`)
- **Webhook:** `POST /webhooks/sarvam`
- **Env Vars:** `SARVAM_API_KEY` (REST), `SARVAM_WEBHOOK_SECRET` (webhook), `SARVAM_BASE_URL` (optional, default `https://api.sarvam.ai/v1`)
- **Auth:** `X-Sarvam-Signature` / `X-Webhook-Signature` (HMAC-SHA256 hex, optional `sha256=`), or fallback `X-Webhook-Secret` / `Authorization: Bearer <secret>`.
- **REST Pull:** `from connectors.sarvam import sync_calls` → `await sync_calls(api_key=None, base_url=None, limit=50, offset=0, max_pages=10)` (`api-subscription-key` + `Authorization: Bearer`).
- **Mapping:** Unwraps `data` or `call` envelopes; `external_id` ← `call_id` / `session_id` / `id`; `agent_id` ← `agent_id` / `bot_id` / `app_id`; `transcript` ← `transcript` or `messages`/`turns`/`conversation`/`transcripts`; `summary` ← `summary` / `call_summary` / `analysis.summary`; `recording_url` ← `recording_url` / `audio_url`; `duration_seconds` ← `duration_seconds` / `duration` / `duration_ms`; `status` ← `status` / `call_status` / `event`.
- **raw_metadata:** `language`, `language_code`, `model`, `caller_number`, `callee_number`, `direction`, `disconnect_reason`, `variables`, `extracted_data`, `metrics`, `latency_ms`.
- **Fixture:** [`fixtures/sarvam.json`](./fixtures/sarvam.json)

### 5. Telnyx (`telnyx`)
- **Webhook:** `POST /webhooks/telnyx`
- **Env Vars:** `TELNYX_API_KEY` (REST), `TELNYX_PUBLIC_KEY` (base64 Ed25519 key for webhook), `TELNYX_WEBHOOK_SECRET` (optional HMAC fallback), `TELNYX_BASE_URL` (optional, default `https://api.telnyx.com/v2`)
- **Auth:** Primary Ed25519 (`telnyx-signature-ed25519` + `telnyx-timestamp` signed over `{timestamp}|{raw_body}` with 300s past/future window); fallback HMAC-SHA256 (`X-Telnyx-Signature` / `X-Webhook-Signature`).
- **REST Pull:** `from connectors.telnyx import sync_calls` → `await sync_calls(api_key=None, base_url=None, page_size=50, max_pages=10)` (`page[number]` / `page[size]`).
- **Mapping:** Unwraps `data.payload`; `external_id` ← `call_control_id` / `call_session_id` / `conversation_id` / `id`; `agent_id` ← `assistant_id` / `connection_id` / `app_id`; `recording_url` ← `recording_urls.mp3` / `wav` / `recording_url`; `duration_seconds` ← `duration_secs` / `duration` or `end_time - start_time`; `started_at` ← `start_time` (or `occurred_at` on `call.initiated`/`call.answered` only). Dedup key: `data.id`.
- **raw_metadata:** `event_type`, `event_id`, `call_leg_id`, `call_session_id`, `direction`, `from`, `to`, `hangup_cause`, `hangup_source`, `sip_hangup_cause`, `client_state`, `custom_headers`, `ai_insights`.
- **Fixture:** [`fixtures/telnyx.json`](./fixtures/telnyx.json)

### 6. Trellus (`trellus`)
- **Webhook:** `POST /webhooks/trellus` (optional `?agent_name=` query param)
- **Env Vars:** `TRELLUS_API_KEY` (REST), `TRELLUS_WEBHOOK_SECRET` (webhook), `TRELLUS_BASE_URL` (optional, default `https://api.trellus.ai/v1`)
- **Auth:** `X-Trellus-Signature` / `X-Webhook-Signature` (HMAC-SHA256 hex), or fallback `X-Webhook-Secret` / `Authorization: Bearer <secret>`.
- **REST Pull:** `from connectors.trellus import sync_calls` → `await sync_calls(api_key=None, base_url=None, limit=50, offset=0, max_pages=10)` (cursor + offset pagination with cycle guard).
- **Mapping:** `external_id` ← `call_id` / `session_id` / `id`; `agent_id` ← `agent_id` / `user_id` / `rep_id`; `transcript` ← `transcript` or `utterances`/`transcript_segments`/`messages`; `summary` ← `summary` / `call_summary` / `notes` / `ai_summary`; `recording_url` ← `recording_url` / `audio_url`.
- **raw_metadata:** `disposition`, `outcome`, `prospect_phone`, `prospect_name`, `rep_email`, `coaching_insights`, `objections_detected`, `talk_ratio`, `sentiment`, `scorecard`, `crm_sync_status`, `metadata`.
- **Fixture:** [`fixtures/trellus.json`](./fixtures/trellus.json)

### 7. Ultravox (`ultravox`)
- **Webhook:** `POST /webhooks/ultravox`
- **Env Vars:** `ULTRAVOX_API_KEY` (REST), `ULTRAVOX_WEBHOOK_SECRET` (comma-separated rotation secrets supported), `ULTRAVOX_BASE_URL` (optional, default `https://api.ultravox.ai/api`)
- **Auth:** `X-Ultravox-Webhook-Signature` (comma-separated HMAC-SHA256 hex digests) + `X-Ultravox-Webhook-Timestamp` over `raw_body + timestamp` (300s freshness window); raw-body fallback when timestamp header is absent.
- **Auto-Hydration:** On `call.ended` / `call.billed` without a `transcript`, if `ULTRAVOX_API_KEY` is set, the background task fetches `/calls/{callId}/messages` (with graceful `try/except` fallback on transient API errors).
- **REST Pull:** `from connectors.ultravox import sync_calls` → `await sync_calls(api_key=None, base_url=None, include_messages=False, max_pages=10)` (`X-API-Key`, `next` cursor with cycle guard, optional `/calls/{callId}/messages` hydration).
- **Mapping:** `external_id` ← `callId` / `call_id` / `id`; `agent_id` ← `agentId` / `agent_id`; `summary` ← `summary` / `shortSummary`; `recording_url` ← `recordingUrl` / `recording_url`; `duration_seconds` ← `billedDuration` (e.g., `"68s"`) / `duration` / `ended - created`; `started_at`/`ended_at` ← `created`/`joined` & `ended`.
- **raw_metadata:** `event`, `endReason`, `billedDuration`, `model`, `voice`, `temperature`, `systemPrompt`, `metadata`, `sipDetails`, `medium`.
- **Fixture:** [`fixtures/ultravox.json`](./fixtures/ultravox.json)

### 8. Voiceflow (`voiceflow`)
- **Webhook:** `POST /webhooks/voiceflow`
- **Env Vars:** `VOICEFLOW_API_KEY` (REST), `VOICEFLOW_WEBHOOK_SECRET` (`whsec_...` Svix secret), `VOICEFLOW_PROJECT_ID` (required for REST), `VOICEFLOW_BASE_URL` (optional, default `https://api.voiceflow.com`)
- **Auth:** Primary Svix (`svix-id`, `svix-timestamp`, `svix-signature` over `{svix-id}.{svix-timestamp}.{raw_body}`, 300s window); fallback `X-Voiceflow-Signature` / `X-Webhook-Signature` HMAC-SHA256 hex.
- **REST Pull:** `from connectors.voiceflow import sync_calls` → `await sync_calls(api_key=None, project_id=None, base_url=None, limit=50, offset=0, max_pages=10)`.
- **Mapping:** `external_id` ← `data.metadata.callSid` / `sessionID` / `transcriptID` / `id` / `_id`; `agent_id` ← `projectID` / `versionID`; `summary` ← `summary` / `evaluation.summary`; `recording_url` ← `recordingUrl` in `data` or `data.metadata`; `duration_seconds` ← `endTime - startTime` (ms) or `duration`. Dedup key: `svix-id`.
- **raw_metadata:** `type`, `environmentID`, `versionID`, `userID`, `transcriptID`, `sessionID`, `endReason`, `platform`, `metadata`, `evaluation`.
- **Fixture:** [`fixtures/voiceflow.json`](./fixtures/voiceflow.json)

### 9. Smallest AI Atoms (`smallest_atoms`)
- **Webhook:** `POST /webhooks/smallest-atoms` (optional `?agent_name=` query param)
- **Env Vars:** `SMALLEST_ATOMS_API_KEY` (REST), `SMALLEST_ATOMS_WEBHOOK_SECRET` (webhook), `SMALLEST_ATOMS_BASE_URL` (optional, default `https://atoms-api.smallest.ai/api/v1`)
- **Auth:** `X-Atoms-Signature` / `X-Smallest-Signature` / `X-Webhook-Signature` (HMAC-SHA256 hex), or fallback `X-Webhook-Secret` / `Authorization: Bearer <secret>`.
- **REST Pull:** `from connectors.smallest_atoms import sync_calls` → `await sync_calls(api_key=None, base_url=None, limit=50, max_pages=10)`.
- **Mapping:** `external_id` ← `callId` / `call_id` / `conversation_id` / `id`; `agent_id` ← `agentId` / `agent_id` / `workflow_id`; `summary` ← `summary` / `call_summary` / `post_call_analysis.summary`; `recording_url` ← `recordingUrl` / `recording_url` / `audio_url`.
- **raw_metadata:** `disconnectionReason`, `fromNumber`, `toNumber`, `direction`, `variables`, `post_call_analysis`, `metrics`, `cost`, `language`, `voice_id`.
- **Fixture:** [`fixtures/smallest_atoms.json`](./fixtures/smallest_atoms.json)

### 10. Bolna (`bolna`)
- **Webhook:** `POST /webhooks/bolna` (optional `?agent_name=` query param)
- **Env Vars:** `BOLNA_API_KEY` (REST), `BOLNA_WEBHOOK_SECRET` (webhook), `BOLNA_ALLOW_UNSIGNED` (optional, default `false`; allows unsigned webhooks only when `BOLNA_WEBHOOK_SECRET` is unset), `BOLNA_AGENT_ID` (optional agent filter for REST), `BOLNA_BASE_URL` (optional, default `https://api.bolna.ai`)
- **Auth:** `X-Bolna-Signature` / `X-Webhook-Signature` (HMAC-SHA256 hex), or fallback `X-Webhook-Secret` / `Authorization: Bearer <secret>`.
- **REST Pull:** `from connectors.bolna import sync_calls` → `await sync_calls(api_key=None, agent_id=None, base_url=None, page_size=50, max_pages=10)`.
- **Mapping:** `external_id` ← `id` / `execution_id` / `call_id`; `agent_id` ← `agent_id`; `summary` ← `summary` / `extracted_data.summary` / `call_summary`; `recording_url` ← `telephony_data.recording_url` / `recording_url`; `duration_seconds` ← `conversation_duration` / `telephony_data.duration` / `duration`.
- **raw_metadata:** `telephony_data`, `extracted_data`, `context_details`, `total_cost`, `cost_breakdown`, `answered_by_voice_mail`, `error_message`, `provider`, `hangup_by`, `hangup_reason`.
- **Fixture:** [`fixtures/bolna.json`](./fixtures/bolna.json)

### 11. AgentPhone (`agentphone`)
- **Webhook:** `POST /webhooks/agentphone`
- **Env Vars:** `AGENTPHONE_API_KEY` (REST), `AGENTPHONE_WEBHOOK_SECRET` (webhook), `AGENTPHONE_BASE_URL` (optional, default `https://api.agentphone.ai/v1`)
- **Auth:** `X-AgentPhone-Signature` / `X-Webhook-Signature` (HMAC-SHA256 hex), or fallback `X-Webhook-Secret` / `Authorization: Bearer <secret>`.
- **REST Pull:** `from connectors.agentphone import sync_calls` → `await sync_calls(api_key=None, base_url=None, limit=50, offset=0, max_pages=10)` (cursor + offset with cycle guard).
- **Mapping:** `external_id` ← `call_id` / `call_sid` / `session_id` / `id`; `agent_id` ← `agent_id` / `assistant_id` / `phone_number_id`; `recording_url` ← `recording_url` / `audio_url` / `recording.url`.
- **raw_metadata:** `from_number`, `to_number`, `direction`, `disconnect_reason`, `sip_status`, `metadata`, `variables`, `cost`.
- **Fixture:** [`fixtures/agentphone.json`](./fixtures/agentphone.json)

### 12. Botpress (`botpress`)
- **Webhook:** `POST /webhooks/botpress`
- **Env Vars:** `BOTPRESS_API_KEY` (REST), `BOTPRESS_BOT_ID` (optional `x-bot-id` header for REST), `BOTPRESS_WEBHOOK_SECRET` (webhook), `BOTPRESS_BASE_URL` (optional, default `https://api.botpress.cloud`)
- **Auth:** `X-Botpress-Signature` / `X-Webhook-Signature` (HMAC-SHA256 hex), or fallback `X-Webhook-Secret` / `Authorization: Bearer <secret>`.
- **REST Pull:** `from connectors.botpress import sync_calls` → `await sync_calls(api_key=None, bot_id=None, base_url=None, include_messages=False, max_pages=10)` (`nextToken` cursor with cycle guard + optional `/v1/chat/messages`).
- **Mapping:** `external_id` ← `conversationId` / `call_id` / `id`; `agent_id` ← `botId` / `bot_id` / `agent_id`; `transcript` ← `transcript` or `messages` (`payload.text`); `summary` ← `summary` / `tags.summary` / `metadata.summary`; `recording_url` ← `recording_url` / `recordingUrl` / `tags.recording_url`.
- **raw_metadata:** `type`, `integration`, `channel`, `userId`, `tags`, `state`, `metadata`.
- **Fixture:** [`fixtures/botpress.json`](./fixtures/botpress.json)

### 13. Cartesia (`cartesia`)
- **Webhook:** `POST /webhooks/cartesia`
- **Env Vars:** `CARTESIA_API_KEY` (REST), `CARTESIA_WEBHOOK_SECRET` (webhook), `CARTESIA_BASE_URL` (optional, default `https://api.cartesia.ai`)
- **Auth:** `x-webhook-secret`, Standard Webhooks (`webhook-id`, `webhook-timestamp`, `webhook-signature` with `whsec_`, 300s window), `X-Cartesia-Signature` / `X-Webhook-Signature` (HMAC-SHA256 hex), or `X-API-Key` / `Authorization: Bearer`.
- **REST Pull:** `from connectors.cartesia import sync_calls` → `await sync_calls(api_key=None, base_url=None, limit=50, max_pages=10)` (`Cartesia-Version: 2025-04-16`, `starting_after` cursor with cycle guard).
- **Mapping:** `external_id` ← `call_id` / `id` / `session_id`; `agent_id` ← `agent_id`; `summary` ← `summary` / `call_summary` / `analysis.summary`; `recording_url` ← `recording_url` / `audio_url`; `duration_seconds` ← `duration_seconds` / `duration` / `end_time - start_time`. Dedup key prioritizes `webhook-id` and `webhook_request_id`.
- **raw_metadata:** `event`, `voice_id`, `model_id`, `language`, `from_number`, `to_number`, `direction`, `end_reason`, `metrics`, `latency`, `metadata`.
- **Fixture:** [`fixtures/cartesia.json`](./fixtures/cartesia.json)

### 14. Pipecat (`pipecat`)
- **Webhooks:** `POST /webhooks/pipecat` (lifecycle/session events) and `POST /webhooks/pipecat/traces` (OpenTelemetry OTLP/HTTP JSON `resourceSpans` ingestion)
- **Env Vars:** `PIPECAT_API_KEY` (REST), `PIPECAT_WEBHOOK_SECRET` (Svix `whsec_...` or HMAC secret), `PIPECAT_AGENT_NAME` (required for REST), `PIPECAT_BASE_URL` (optional, default `https://api.pipecat.daily.co/v1`)
- **Auth:** Primary Svix (`svix-id`, `svix-timestamp`, `svix-signature`) or Standard Webhooks (`webhook-id`, `webhook-timestamp`, `webhook-signature`) with 300s past/future window; fallback `X-Pipecat-Signature` / `X-Webhook-Signature` (HMAC-SHA256 hex), `X-Webhook-Secret`, or `Authorization: Bearer <secret>`.
- **REST Pull:** `from connectors.pipecat import sync_calls` → `await sync_calls(api_key=None, agent_name=None, base_url=None, include_details=False, limit=50, max_pages=10)`. Cursor/page pagination with `seen_cursors` cycle guard and optional `/agents/{agent_name}/sessions/{sessionId}` hydration.
- **Mapping:** Unwraps `data` / `session` / `call`; `external_id` ← `sessionId` / `session_id` / `call_id` / `callId` / `conversation_id` (non-session org/build events return `204` without DB writes); `agent_id` ← `serviceId` / `service_id` / `agent_name` / `agentName` / `agent_id` / `bot_id`; `duration_seconds` ← `duration_seconds` / `duration` / `duration_ms` / `endedAt - createdAt`; `status` ← `completionStatus` (`HTTP_COMPLETED` → `"completed"`, `HTTP_ERROR` → `"failed"`) / `status` / `event_type`.
- **raw_metadata:** `event_type`, `org`, `organizationId`, `deploymentId`, `serviceId`, `completionStatus`, `botStartSeconds`, `coldStart`, `resourceMetrics`, `meetingIds`, `transport`, `room_name`, `from_number`, `to_number`, `sip_headers`, `metrics`, `latency`, `metadata`, `webhook_test`.
- **Fixture:** [`fixtures/pipecat.json`](./fixtures/pipecat.json)

### 15. Deepgram (`deepgram`)
- **Webhooks:** `POST /webhooks/deepgram` and `PUT /webhooks/deepgram` (optional `?agent_name=` query param)
- **Env Vars:** `DEEPGRAM_API_KEY` (REST `Authorization: Token`), `DEEPGRAM_PROJECT_ID` (required for REST), `DEEPGRAM_API_KEY_ID` (optional `dg-token` check), `DEEPGRAM_CALLBACK_USERNAME` + `DEEPGRAM_CALLBACK_PASSWORD` (Basic Auth), `DEEPGRAM_WEBHOOK_SECRET` (HMAC/Bearer fallback), `DEEPGRAM_BASE_URL` (optional, default `https://api.deepgram.com/v1`)
- **Auth:** Primary Deepgram native callback `Authorization: Basic` (+ supplementary `dg-token` verification when present & `DEEPGRAM_API_KEY_ID` is set); secondary `X-Deepgram-Signature` / `X-Webhook-Signature` (HMAC-SHA256 hex), `X-Webhook-Secret`, or `Authorization: Bearer <secret>`.
- **REST Pull:** `from connectors.deepgram import sync_calls` → `await sync_calls(api_key=None, project_id=None, base_url=None, start=None, end=None, status=None, include_details=False, limit=100, max_pages=10)`. Page-based pagination with `seen_request_ids` cycle guard and optional `/projects/{project_id}/requests/{request_id}` hydration.
- **Mapping:** Supports Voice Agent event streams (`Welcome`, `ConversationText`/`History`, `FunctionCallRequest`/`Response`/`Cancelled`, `AgentThinking`, `LatencyReport`/`AgentStartedSpeaking`, `Error`/`Warning`), Async Callbacks (`metadata.request_id`, `results.utterances` / `channels`, `results.summary.short`), and Management API request logs (`code`, `usd`, `response.details`).
- **raw_metadata:** `tool_calls`, `agent_thinking`, `latency_reports`, `errors`, `agent_name`, `extra`, `models`, `model_info`, `channels`, `sha256`, `tags`, `sentiments`, `topics`, `intents`, `path`, `method`, `code`, `accessor`, `api_key_id`, `deployment`, `callback`, `usd`, `response_details`, `metadata`.
- **Fixture:** [`fixtures/deepgram.json`](./fixtures/deepgram.json)

### 16. Rasa (`rasa`)
- **Webhook:** `POST /webhooks/rasa` (optional `?agent_name=` and `?token=` query params)
- **Env Vars:** `RASA_API_TOKEN` (REST Bearer/`?token=`), `RASA_WEBHOOK_SECRET` (webhook), `RASA_USER_ID` (REST user tracker list), `RASA_CONVERSATION_IDS` (comma-separated conversation IDs for REST), `RASA_BASE_URL` (optional, default `http://localhost:5005`)
- **Auth:** `X-Rasa-Signature` / `X-Webhook-Signature` (HMAC-SHA256 hex, optional `sha256=`), `X-Webhook-Secret`, `X-Rasa-Token`, `Authorization: Bearer <secret>`, or `?token=<secret>`.
- **REST Pull:** `from connectors.rasa import sync_calls` → `await sync_calls(api_token=None, base_url=None, conversation_ids=None, user_id=None, include_events="ALL", max_pages=10)`. Supports `/conversations/{cid}/tracker` and paginated `/users/{user_id}/trackers` with `seen_ids` cycle guard.
- **Mapping:** Supports Rasa Pro / Mantle single event broker payloads (with atomic incremental transcript & `tool_calls` accumulation + duration calculation), full tracker `events` snapshots (computing `turn_latencies_ms` from `user` → `bot` timestamps), and Agnost/Mantle turn summaries.
- **raw_metadata:** `user_id`, `current_session_id`, `input_channel`, `slots`, `latest_message`, `paused`, `followup_action`, `tool_calls`, `turn_latencies_ms`, `actions`, `metadata`, `agent_name`, `intent`.
- **Fixture:** [`fixtures/rasa.json`](./fixtures/rasa.json)

### 17. Dograh (`dograh`)
- **Webhook:** `POST /webhooks/dograh` (optional `?agent_name=` query param)
- **Env Vars:** `DOGRAH_API_KEY` (REST Bearer + `X-API-Key`), `DOGRAH_WEBHOOK_SECRET` (webhook), `DOGRAH_WORKFLOW_ID` (optional workflow ID filter for REST), `DOGRAH_FETCH_TRANSCRIPT_URL` (`true`/`false`, default `false` — enables fetching `transcript_url` when `transcript` is empty), `DOGRAH_BASE_URL` (optional, default `https://app.dograh.com/api/v1`)
- **Auth:** `X-Dograh-Signature` / `X-Webhook-Signature` (HMAC-SHA256 hex, optional `sha256=`), `X-Webhook-Secret`, `X-API-Key`, or `Authorization: Bearer <secret>`.
- **REST Pull:** `from connectors.dograh import sync_calls` → `await sync_calls(api_key=None, workflow_id=None, base_url=None, limit=50, max_pages=10)`. Calls `GET /workflow/{workflow_id}/runs` (or `GET /workflow/runs`) with `page`/`limit`/`cursor` pagination and `seen_ids` + `seen_cursors` cycle guards.
- **Mapping:** Unwraps `data` / `workflow_run` / `run` / `call`. Maps `workflow_run_id` / `run_id` / `call_id` / `id` → `external_id`, `workflow_id` / `agent_id` / `agent_name` / `workflow_name` → `agent_id`, `cost_info.call_duration_seconds` / `duration_seconds` / `duration` / `duration_ms` / `ended_at - started_at` → `duration_seconds` & `duration_ms`, and `messages` / `turns` / `conversation` / `gathered_context.transcript` → `transcript`.
- **raw_metadata:** `workflow_id`, `workflow_name`, `workflow_run_name`, `mode`, `initial_context`, `gathered_context`, `cost_info`, `usage_info`, `transcript_url` (validated `http`/`https`), `logs`, `call_type`, `phone_number`, `from_number`, `to_number`, `disconnection_reason`, `metadata`, `agent_name`.
- **Fixture:** [`fixtures/dograh.json`](./fixtures/dograh.json)

---

## 5. Testing & Pipeline Verification

Run the full automated test suite (629 passed, 17 skipped):

```bash
./venv/bin/pytest -v
```

Run the end-to-end live replay verifier against an isolated temporary SQLite database:

```bash
./venv/bin/python scripts/replay_real_data.py
```

Or target an already-running staging server:

```bash
./venv/bin/python scripts/replay_real_data.py --base-url http://127.0.0.1:8000
```
