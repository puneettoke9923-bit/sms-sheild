"""Analysis history and PDF report API routes."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, HTTPException, Query, status
from fastapi.responses import Response

from backend.database import (
    DatabaseError,
    clear_history,
    delete_scan,
    get_history,
    get_scan_by_id,
)
from backend.pdf_report import generate_pdf_report_bytes, save_pdf_report_to_disk
from backend.schemas import DeleteResponse, HistoryItemSchema, HistoryListResponse

router = APIRouter(tags=["History"])


@router.get("/history", response_model=HistoryListResponse, summary="List analysis history")
def list_history(
    search: Optional[str] = Query(default=None, description="Search term for SMS message or reasons."),
    classification: Optional[str] = Query(default=None, description="Filter by Legitimate, Spam, or Phishing."),
    sort_by: str = Query(
        default="date_desc",
        pattern="^(date_desc|date_asc|risk_desc|risk_asc)$",
        description="Sort order.",
    ),
    limit: int = Query(default=200, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
) -> dict:
    try:
        return get_history(
            search=search,
            classification=classification,
            sort_by=sort_by,
            limit=limit,
            offset=offset,
        )
    except DatabaseError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(exc),
        ) from exc


@router.get("/history/{scan_id}", response_model=HistoryItemSchema, summary="Get a single analysis record")
def get_history_item(scan_id: int) -> dict:
    if scan_id < 1:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid analysis ID.")
    try:
        record = get_scan_by_id(scan_id)
    except DatabaseError as exc:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(exc)) from exc
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Analysis record #{scan_id} was not found.",
        )
    return record


@router.get("/history/{scan_id}/report", summary="Download PDF analysis report")
def download_report(scan_id: int) -> Response:
    if scan_id < 1:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid analysis ID.")
    try:
        record = get_scan_by_id(scan_id)
    except DatabaseError as exc:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(exc)) from exc
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Analysis record #{scan_id} was not found.",
        )
    try:
        pdf_bytes = generate_pdf_report_bytes(record)
        save_pdf_report_to_disk(record)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"PDF report generation failed: {exc}",
        ) from exc

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="sms_shield_report_{scan_id}.pdf"'
        },
    )


@router.delete("/history/{scan_id}", response_model=DeleteResponse, summary="Delete an analysis record")
def delete_history_item(scan_id: int) -> dict:
    if scan_id < 1:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid analysis ID.")
    try:
        removed = delete_scan(scan_id)
    except DatabaseError as exc:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(exc)) from exc
    if not removed:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Analysis record #{scan_id} was not found.",
        )
    return {"deleted": True, "message": f"Deleted analysis record #{scan_id}.", "count": 1}


@router.delete("/history", response_model=DeleteResponse, summary="Clear all analysis history")
def clear_all_history() -> dict:
    try:
        count = clear_history()
    except DatabaseError as exc:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(exc)) from exc
    return {"deleted": True, "message": f"Cleared {count} analysis record(s).", "count": count}
