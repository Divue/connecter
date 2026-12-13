from contextlib import asynccontextmanager
from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI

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


app = FastAPI(title="Voice AI Connectors", lifespan=lifespan)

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
async def list_calls():
    return get_all_calls()
