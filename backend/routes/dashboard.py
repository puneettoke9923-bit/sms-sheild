"""Dashboard, health, and ML model metadata API routes."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, status

from backend.config import APP_NAME, APP_VERSION
from backend.database import DatabaseError, get_connection, get_dashboard_stats
from backend.schemas import DashboardResponse, HealthResponse
from detection.ml_model import get_ml_model

router = APIRouter(tags=["Dashboard & System"])


@router.get("/dashboard", response_model=DashboardResponse, summary="Get live SQLite dashboard metrics")
def dashboard_stats() -> dict:
    try:
        return get_dashboard_stats()
    except DatabaseError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(exc),
        ) from exc


@router.get("/health", response_model=HealthResponse, summary="API health check")
def health_check() -> dict:
    db_ok = True
    try:
        with get_connection() as conn:
            conn.execute("SELECT 1").fetchone()
    except Exception:
        db_ok = False

    model = get_ml_model()
    ml_ok = model.is_ready()
    return {
        "status": "ok" if (db_ok and ml_ok) else "degraded",
        "app_name": APP_NAME,
        "version": APP_VERSION,
        "database_ready": db_ok,
        "ml_model_loaded": ml_ok,
        "ml_model_error": model.load_error if not ml_ok else None,
    }


@router.get("/model-info", summary="Get trained ML model metadata and evaluation metrics")
def model_info() -> dict:
    model = get_ml_model()
    return model.get_metadata()
