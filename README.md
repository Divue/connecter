# Voice AI Platform Connectors

Modular FastAPI service providing real-time webhook ingestion and async REST API synchronization across **15 Voice AI platforms**. Every connector authenticates incoming requests against exact raw body bytes, acknowledges immediately with `204 No Content`, normalizes vendor-specific payloads into a unified `StandardCall` schema, and persists records to SQLite with idempotent deduplication and non-destructive `COALESCE` upserts.

For full route, auth, schema, and mapping details, see [CONNECTOR_REFERENCE.md](./CONNECTOR_REFERENCE.md).

## Supported Platforms (15)

| Platform | Webhook Route | Webhook Verification | Async REST Pull (`client.py`) |
| :--- | :--- | :--- | :--- |
| **Retell AI** | `POST /webhooks/retell` | `X-Retell-Signature` (`retell-sdk`) | `POST /v3/list-calls` |
| **Bland AI** | `POST /webhooks/bland` | HMAC-SHA256 (`X-Webhook-Signature`) | `GET /v1/calls` |
| **Synthflow** | `POST /webhooks/synthflow` | HMAC-SHA256 (`X-Synthflow-Signature`) | `GET /v2/calls` |
| **Sarvam** | `POST /webhooks/sarvam` | HMAC-SHA256 (`X-Sarvam-Signature`) / Bearer | `GET /v1/call-logs` |
| **Telnyx** | `POST /webhooks/telnyx` | Ed25519 (`telnyx-signature-ed25519` + `telnyx-timestamp`) / HMAC | `GET /v2/calls` |
| **Trellus** | `POST /webhooks/trellus` | HMAC-SHA256 (`X-Trellus-Signature`) / Bearer | `GET /v1/calls` |
| **Ultravox** | `POST /webhooks/ultravox` | HMAC-SHA256 over `raw_body + timestamp` (`X-Ultravox-Webhook-*`) | `GET /api/calls` + `/messages` |
| **Voiceflow** | `POST /webhooks/voiceflow` | Svix (`svix-id`, `svix-timestamp`, `svix-signature`, `whsec_`) / HMAC | `GET /v2/transcripts/{project_id}` |
| **Smallest AI Atoms** | `POST /webhooks/smallest-atoms` | HMAC-SHA256 (`X-Atoms-Signature`) / Bearer | `GET /api/v1/conversation` |
| **Bolna** | `POST /webhooks/bolna` | HMAC-SHA256 (`X-Bolna-Signature`) / Bearer | `GET /executions` |
| **AgentPhone** | `POST /webhooks/agentphone` | HMAC-SHA256 (`X-AgentPhone-Signature`) / Bearer | `GET /v1/calls` |
| **Botpress** | `POST /webhooks/botpress` | HMAC-SHA256 (`X-Botpress-Signature`) / Bearer | `GET /v1/chat/conversations` + `/messages` |
| **Cartesia** | `POST /webhooks/cartesia` | HMAC-SHA256 (`X-Cartesia-Signature`) / API Key | `GET /agents/calls` |
| **Pipecat** | `POST /webhooks/pipecat`, `/webhooks/pipecat/traces` | Svix / Standard Webhooks (`whsec_`) / HMAC / Bearer | `GET /agents/{agentName}/sessions` |
| **Deepgram** | `POST /webhooks/deepgram`, `PUT /webhooks/deepgram` | Basic Auth (+ `dg-token`) / HMAC / Bearer | `GET /v1/projects/{project_id}/requests` |

Unified inspection endpoint: `GET /calls`

## Architecture

Each platform is isolated inside `connectors/<platform>/` using a consistent 5-file contract:

```text
.
├── main.py                      # FastAPI app registration & DB lifespan
├── core/
│   ├── models.py                # Unified StandardCall Pydantic v2 schema
│   └── database.py              # SQLite init, deduplication & COALESCE upsert
├── connectors/
│   └── <platform>/
│       ├── __init__.py          # Exports router & sync_calls
│       ├── security.py          # Raw-body signature / auth verification
│       ├── normalizer.py        # Pure payload -> StandardCall mapping
│       ├── router.py            # FastAPI APIRouter (401 -> 400 -> BackgroundTasks -> 204)
│       └── client.py            # Async httpx REST pull client with pagination
├── fixtures/                    # Production-like multi-event JSON fixtures (all 13 platforms)
├── scripts/
│   └── replay_real_data.py      # End-to-end live HTTP replay verifier
└── tests/                       # Unit, auth, lifecycle, REST mock & adversarial edge-case tests
```

## Core Guarantees

- **Strict Raw-Body Verification:** Reads `await request.body()` before JSON parsing and verifies vendor-specific signatures (HMAC-SHA256, Ed25519, Svix, timestamped replay protection) using constant-time comparisons. Invalid/missing auth returns `401 Unauthorized`; invalid JSON returns `400 Bad Request`.
- **Non-Blocking `204` Acknowledgment:** Immediately returns `204 No Content` and offloads normalization and database writes to FastAPI `BackgroundTasks`.
- **Idempotent Deduplication:** Tracks processed events via composite keys (`platform`, `event_type`, `external_id` or provider event IDs like `svix-id` / Telnyx `data.id`) so duplicate webhook retries are skipped safely.
- **Non-Destructive Lifecycle Merges:** Multi-stage webhooks (e.g., `call_started` → `call_ended` → `call_analyzed`) merge into a single call row via SQLite `COALESCE` + `raw_metadata` JSON merging without overwriting existing non-null transcripts, summaries, recordings, or completed statuses on out-of-order deliveries.

## Setup & Run Locally

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Fill in the API keys and webhook secrets for the platforms you want to enable in `.env`, then start the server:

```bash
./venv/bin/uvicorn main:app --host 0.0.0.0 --port 8000 --reload
```

Inspect persisted calls:

```bash
curl [http://127.0.0.1:8000/calls](http://127.0.0.1:8000/calls)
```

> **Local Live Webhook Testing:** Expose your local server with `ngrok http 8000` or `ssh -o StrictHostKeyChecking=no -R 80:localhost:8000 nokey@localhost.run`, then configure `<public-url>/webhooks/<platform>` in the provider's dashboard.

## Verification & Testing

### 1. Automated Test Suite (154 Tests)
Covers signature validation, malformed/sparse payloads, wrong field types, out-of-order lifecycle delivery, deduplication, and mocked REST API pagination across all 13 platforms:

```bash
./venv/bin/pytest -v
```

### 2. End-to-End Live Replay Verification
Spawns a temporary `uvicorn` server against an isolated temporary SQLite database, signs realistic multi-event production fixtures from `fixtures/` using real vendor auth headers (Ed25519, Svix, HMAC, Retell), tests `401` rejection, replays lifecycles + retries, and verifies all 13 merged rows via `GET /calls`:

```bash
./venv/bin/python scripts/replay_real_data.py
```

Expected output:

```text
platform       | external_id            | status     | duration_s | tx_len | sum | rec | meta | lat_ms  | RESULT
----------------------------------------------------------------------------------------------------------------
retell         | call_retell_prod_8841  | ended      | 94.5       |    436 | YES | YES |    8 |    79.4 | PASS
bland          | bland_prod_77102a      | completed  | 141.0      |    495 | YES | YES |    7 |     4.7 | PASS
synthflow      | sf_prod_90312          | completed  | 112.4      |    406 | YES | YES |   12 |     4.8 | PASS
sarvam         | sarvam_prod_4410       | completed  | 78.2       |    331 | YES | YES |   10 |     5.6 | PASS
telnyx         | v3:telnyx_prod_5501    | completed  | 84.0       |    293 | YES | YES |   11 |     8.5 | PASS
trellus        | tr_prod_6102           | completed  | 165.0      |    306 | YES | YES |   11 |     7.4 | PASS
ultravox       | uv_prod_33910          | completed  | 68.0       |    283 | YES | YES |    8 |     7.8 | PASS
voiceflow      | CA_vf_prod_2201        | completed  | 92.0       |    181 | YES | YES |   10 |     8.7 | PASS
smallest_atoms | atoms_prod_9914        | completed  | 63.5       |    230 | YES | YES |    9 |     3.5 | PASS
bolna          | bolna_exec_prod_5120   | completed  | 85.0       |    238 | YES | YES |    8 |     6.1 | PASS
agentphone     | ap_prod_3049           | completed  | 54.5       |    236 | YES | YES |    7 |     4.7 | PASS
botpress       | bp_conv_prod_7812      | completed  | 62.0       |    232 | YES | YES |    6 |     5.7 | PASS
cartesia       | cart_prod_1189         | completed  | 49.0       |    231 | YES | YES |   10 |     4.2 | PASS
ALL 13/13 CONNECTORS PASSED END-TO-END PRODUCTION REPLAY!
```