import os
from contextlib import asynccontextmanager

import uvicorn
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from config import settings
from database import init_db
from routers import chat, scans, reports
from routers.targets import router as targets_router


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    yield


app = FastAPI(
    title="AI Security Copilot",
    version="1.0.0",
    description="Local AI-powered cybersecurity assistant with Ollama",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(chat.router,    prefix="/api")
app.include_router(scans.router,   prefix="/api")
app.include_router(reports.router, prefix="/api")
app.include_router(targets_router, prefix="/api")


@app.get("/api/health")
async def health():
    from scanners.dispatcher import available_scanners
    from ai.engine import ai_engine
    models = await ai_engine.available_models()
    return {
        "status": "ok",
        "ollama_model": settings.OLLAMA_MODEL,
        "ollama_models": models,
        "available_scanners": available_scanners(),
    }


# ── Serve React build if present ─────────────────────────────────────────────
_dist = os.path.join(os.path.dirname(__file__), "..", "frontend", "dist")
if os.path.isdir(_dist):
    _assets = os.path.join(_dist, "assets")
    if os.path.isdir(_assets):
        app.mount("/assets", StaticFiles(directory=_assets), name="assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    async def serve_spa(full_path: str):
        return FileResponse(os.path.join(_dist, "index.html"))


if __name__ == "__main__":
    uvicorn.run(
        "main:app",
        host=settings.HOST,
        port=settings.PORT,
        reload=False,
        log_level="info",
    )
