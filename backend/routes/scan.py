"""SMS scanning API route."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, status

from backend.database import DatabaseError, save_scan
from backend.schemas import ScanRequest, ScanResponse
from detection.risk_engine import analyze_sms

router = APIRouter(tags=["Scanner"])


@router.post("/scan", response_model=ScanResponse, summary="Analyze an SMS message")
def scan_sms(payload: ScanRequest) -> dict:
    """
    Analyze a submitted SMS message using ML (TF-IDF + Logistic Regression),
    context-aware rules, and static URL inspection. Saves the result to SQLite.
    """
    try:
        analysis = analyze_sms(payload.message)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Analysis failed: {exc}",
        ) from exc

    try:
        saved = save_scan(analysis)
    except DatabaseError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to persist scan result: {exc}",
        ) from exc

    return {
        "id": saved["id"],
        "timestamp": saved["timestamp"],
        **analysis,
    }
