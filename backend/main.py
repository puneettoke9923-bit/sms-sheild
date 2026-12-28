"""FastAPI application entrypoint for SMS Shield."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from backend.config import APP_NAME, APP_SUBTITLE, APP_VERSION
from backend.database import DatabaseError, init_db
from backend.routes import dashboard, history, scan
from detection.ml_model import get_ml_model


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize SQLite schema and warm up the saved ML model on startup."""
    init_db()
    get_ml_model()
    yield


app = FastAPI(
    title=APP_NAME,
    description=(
        f"{APP_SUBTITLE}. Combines TF-IDF + Logistic Regression classification, "
        "context-aware rule analysis, static-only URL inspection, and SQLite persistence."
    ),
    version=APP_VERSION,
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)

# Restrict CORS to local development origins used by Streamlit frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:8501",
        "http://127.0.0.1:8501",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    messages = []
    for err in exc.errors():
        msg = err.get("msg", "Invalid input")
        if msg.startswith("Value error, "):
            msg = msg.replace("Value error, ", "", 1)
        messages.append(msg)
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        content={"detail": "; ".join(messages) or "Invalid request payload."},
    )


@app.exception_handler(DatabaseError)
async def database_exception_handler(request: Request, exc: DatabaseError):
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": str(exc)},
    )


@app.exception_handler(Exception)
async def generic_exception_handler(request: Request, exc: Exception):
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": f"An unexpected server error occurred: {exc}"},
    )


app.include_router(scan.router, prefix="/api")
app.include_router(history.router, prefix="/api")
app.include_router(dashboard.router, prefix="/api")


@app.get("/", tags=["Root"])
def root() -> dict:
    return {
        "app": APP_NAME,
        "subtitle": APP_SUBTITLE,
        "version": APP_VERSION,
        "docs": "/docs",
        "health": "/api/health",
    }
