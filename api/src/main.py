from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.exceptions import RequestValidationError

from routes.scans import router as scans_router
from routes.credentials import router as credentials_router
from routes.dashboard import router as dashboard_router
from database import init_db


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    yield


app = FastAPI(
    title="HexaVault API",
    description="Security Audit Platform API",
    version="0.1.0",
    docs_url="/api/docs",
    redoc_url="/api/redoc",
    openapi_url="/api/openapi.json",
    lifespan=lifespan,
)

app.include_router(scans_router)
app.include_router(credentials_router)
app.include_router(dashboard_router)


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    errors = []
    for error in exc.errors():
        field = ".".join(str(loc) for loc in error["loc"])
        errors.append(f"{field}: {error['msg']}")

    return JSONResponse(
        status_code=422,
        content={
            "error": "Validation error",
            "detail": "; ".join(errors),
        },
    )


@app.get("/health")
async def health_check() -> JSONResponse:
    return JSONResponse(
        status_code=200,
        content={"status": "healthy", "service": "hexavault-api"},
    )


@app.get("/api/v1/status")
async def api_status() -> JSONResponse:
    return JSONResponse(
        status_code=200,
        content={
            "status": "operational",
            "version": "0.1.0",
            "service": "hexavault-api",
        },
    )


@app.get("/")
async def root():
    return JSONResponse(
        status_code=200,
        content={
            "service": "HexaVault API",
            "version": "0.1.0",
            "dashboard": "/dashboard",
            "docs": "/api/docs",
        },
    )
