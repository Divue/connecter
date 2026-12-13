import hmac
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Query, Request

from connectors.agentphone import router as agentphone_router
from connectors.bland import router as bland_router
from connectors.retell import router as retell_router
from connectors.sarvam import router as sarvam_router
from connectors.synthflow import router as synthflow_router
from connectors.telnyx import router as telnyx_router
from connectors.trellus import router as trellus_router
from connectors.bolna import router as bolna_router
from connectors.botpress import router as botpress_router
from connectors.cartesia import router as cartesia_router
from connectors.deepgram import router as deepgram_router
from connectors.dograh import router as dograh_router
from connectors.pipecat import router as pipecat_router
from connectors.rasa import router as rasa_router
from connectors.smallest_atoms import router as smallest_atoms_router
from connectors.ultravox import router as ultravox_router
from connectors.voiceflow import router as voiceflow_router
from core.database import get_all_calls, init_db

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(dotenv_path=BASE_DIR / ".env")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


_DEFAULT_MAX_BODY_BYTES = 5 * 1024 * 1024


class _BodyTooLargeError(Exception):
    pass


class MaxBodySizeMiddleware:
    """ASGI middleware enforcing a hard limit on incoming request body bytes."""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        raw_max = os.getenv("MAX_WEBHOOK_BODY_BYTES", "").strip()
        try:
            max_bytes = int(raw_max) if raw_max else _DEFAULT_MAX_BODY_BYTES
            if max_bytes <= 0:
                max_bytes = _DEFAULT_MAX_BODY_BYTES
        except ValueError:
            max_bytes = _DEFAULT_MAX_BODY_BYTES

        for name, value in scope.get("headers", ()):
            if name == b"content-length":
                try:
                    if int(value.decode("ascii")) > max_bytes:
                        await self._send_413(send)
                        return
                except ValueError:
                    pass

        received_bytes = 0

        async def limited_receive():
            nonlocal received_bytes
            message = await receive()
            if message["type"] == "http.request":
                received_bytes += len(message.get("body", b""))
                if received_bytes > max_bytes:
                    raise _BodyTooLargeError()
            return message

        try:
            await self.app(scope, limited_receive, send)
        except _BodyTooLargeError:
            await self._send_413(send)

    @staticmethod
    async def _send_413(send) -> None:
        body = b'{"detail":"Payload Too Large"}'
        await send(
            {
                "type": "http.response.start",
                "status": 413,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})


app = FastAPI(title="Voice AI Connectors", lifespan=lifespan)
app.add_middleware(MaxBodySizeMiddleware)

app.include_router(retell_router)
app.include_router(bland_router)
app.include_router(synthflow_router)
app.include_router(sarvam_router)
app.include_router(telnyx_router)
app.include_router(trellus_router)
app.include_router(ultravox_router)
app.include_router(voiceflow_router)
app.include_router(smallest_atoms_router)
app.include_router(bolna_router)
app.include_router(agentphone_router)
app.include_router(botpress_router)
app.include_router(cartesia_router)
app.include_router(pipecat_router)
app.include_router(deepgram_router)
app.include_router(rasa_router)
app.include_router(dograh_router)


@app.get("/calls")
async def list_calls(
    request: Request,
    limit: Optional[int] = Query(default=None, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    platform: Optional[str] = Query(default=None),
):
    expected_key = os.getenv("CALLS_API_KEY", "").strip()
    if expected_key:
        provided: Optional[str] = None
        auth = request.headers.get("authorization")
        if auth and auth.strip().lower().startswith("bearer "):
            provided = auth.strip()[7:].strip()
        elif request.headers.get("x-api-key") is not None:
            provided = request.headers.get("x-api-key", "").strip()
        if not provided or not hmac.compare_digest(
            expected_key.encode("utf-8"), provided.encode("utf-8")
        ):
            raise HTTPException(status_code=401, detail="Unauthorized")
    return get_all_calls(limit=limit, offset=offset, platform=platform)
