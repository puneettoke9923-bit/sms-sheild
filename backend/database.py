"""SQLite database layer for SMS Shield using strictly parameterized queries."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Generator, List, Optional

from backend.config import DATABASE_PATH


class DatabaseError(RuntimeError):
    """Raised when a SQLite operation fails."""


def _ensure_parent_dir(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)


@contextmanager
def get_connection(db_path: Path = DATABASE_PATH) -> Generator[sqlite3.Connection, None, None]:
    """Yield a SQLite connection with row_factory=Row and clean error handling."""
    _ensure_parent_dir(db_path)
    conn: Optional[sqlite3.Connection] = None
    try:
        conn = sqlite3.connect(str(db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        yield conn
        conn.commit()
    except sqlite3.Error as exc:
        if conn is not None:
            conn.rollback()
        raise DatabaseError(f"Database error: {exc}") from exc
    finally:
        if conn is not None:
            conn.close()


def init_db(db_path: Path = DATABASE_PATH) -> None:
    """Create the analysis_history table and indexes if they do not exist."""
    with get_connection(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS analysis_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sms_message TEXT NOT NULL,
                classification TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                ml_prediction TEXT NOT NULL,
                ml_confidence REAL NOT NULL DEFAULT 0.0,
                detection_reasons TEXT NOT NULL,
                extracted_urls TEXT NOT NULL,
                full_analysis_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_history_created_at ON analysis_history(created_at DESC)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_history_classification ON analysis_history(classification)"
        )


def _row_to_record(row: sqlite3.Row, include_full: bool = True) -> dict:
    """Deserialize a SQLite row into a clean dictionary."""
    try:
        reasons = json.loads(row["detection_reasons"])
    except (TypeError, json.JSONDecodeError):
        reasons = []
    try:
        urls = json.loads(row["extracted_urls"])
    except (TypeError, json.JSONDecodeError):
        urls = []

    record = {
        "id": int(row["id"]),
        "sms_message": row["sms_message"],
        "classification": row["classification"],
        "risk_score": int(row["risk_score"]),
        "risk_level": row["risk_level"],
        "ml_prediction": row["ml_prediction"],
        "ml_confidence": float(row["ml_confidence"]),
        "detection_reasons": reasons,
        "extracted_urls": urls,
        "timestamp": row["created_at"],
    }
    if include_full:
        try:
            record["full_analysis"] = json.loads(row["full_analysis_json"])
        except (TypeError, json.JSONDecodeError):
            record["full_analysis"] = {}
    return record


def save_scan(result: dict, db_path: Path = DATABASE_PATH) -> dict:
    """Persist a completed SMS analysis result in SQLite and return the saved record."""
    ml_pred_obj = result.get("ml_prediction") or {}
    ml_label = str(ml_pred_obj.get("predicted_class", "Unavailable"))
    ml_conf = float(ml_pred_obj.get("confidence", 0.0))

    reasons = [
        f"{f.get('name')} ({f.get('severity', 'low')})"
        for f in result.get("rule_findings", [])
        if f.get("severity") != "info"
    ]
    extracted_urls = result.get("extracted_urls", [])
    timestamp = datetime.now(timezone.utc).isoformat()

    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO analysis_history (
                sms_message, classification, risk_score, risk_level,
                ml_prediction, ml_confidence, detection_reasons,
                extracted_urls, full_analysis_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                result.get("message", ""),
                result.get("classification", "Legitimate"),
                int(result.get("risk_score", 0)),
                result.get("risk_level", "Low Risk"),
                ml_label,
                ml_conf,
                json.dumps(reasons),
                json.dumps(extracted_urls),
                json.dumps(result),
                timestamp,
            ),
        )
        new_id = int(cursor.lastrowid)

    return {
        "id": new_id,
        "sms_message": result.get("message", ""),
        "classification": result.get("classification", "Legitimate"),
        "risk_score": int(result.get("risk_score", 0)),
        "risk_level": result.get("risk_level", "Low Risk"),
        "ml_prediction": ml_label,
        "ml_confidence": ml_conf,
        "detection_reasons": reasons,
        "extracted_urls": extracted_urls,
        "timestamp": timestamp,
        "full_analysis": result,
    }


def get_history(
    search: Optional[str] = None,
    classification: Optional[str] = None,
    sort_by: str = "date_desc",
    limit: int = 200,
    offset: int = 0,
    db_path: Path = DATABASE_PATH,
) -> dict:
    """Query analysis history with safe parameterized filtering and sorting."""
    where_clauses: List[str] = []
    params: List = []

    if search and search.strip():
        like_term = f"%{search.strip()}%"
        where_clauses.append("(sms_message LIKE ? OR detection_reasons LIKE ? OR extracted_urls LIKE ?)")
        params.extend([like_term, like_term, like_term])

    if classification and classification.strip().lower() not in {"all", ""}:
        where_clauses.append("LOWER(classification) = LOWER(?)")
        params.append(classification.strip())

    where_sql = f"WHERE {' AND '.join(where_clauses)}" if where_clauses else ""

    sort_map = {
        "date_desc": "created_at DESC, id DESC",
        "date_asc": "created_at ASC, id ASC",
        "risk_desc": "risk_score DESC, id DESC",
        "risk_asc": "risk_score ASC, id DESC",
    }
    order_sql = sort_map.get(sort_by, sort_map["date_desc"])

    safe_limit = max(1, min(1000, int(limit)))
    safe_offset = max(0, int(offset))

    with get_connection(db_path) as conn:
        total_row = conn.execute(
            f"SELECT COUNT(*) AS cnt FROM analysis_history {where_sql}",
            params,
        ).fetchone()
        total = int(total_row["cnt"]) if total_row else 0

        rows = conn.execute(
            f"""
            SELECT id, sms_message, classification, risk_score, risk_level,
                   ml_prediction, ml_confidence, detection_reasons,
                   extracted_urls, full_analysis_json, created_at
            FROM analysis_history
            {where_sql}
            ORDER BY {order_sql}
            LIMIT ? OFFSET ?
            """,
            [*params, safe_limit, safe_offset],
        ).fetchall()

    return {
        "total": total,
        "items": [_row_to_record(r, include_full=True) for r in rows],
    }


def get_scan_by_id(scan_id: int, db_path: Path = DATABASE_PATH) -> Optional[dict]:
    """Fetch a single analysis record by ID."""
    with get_connection(db_path) as conn:
        row = conn.execute(
            """
            SELECT id, sms_message, classification, risk_score, risk_level,
                   ml_prediction, ml_confidence, detection_reasons,
                   extracted_urls, full_analysis_json, created_at
            FROM analysis_history
            WHERE id = ?
            """,
            (int(scan_id),),
        ).fetchone()
    if row is None:
        return None
    return _row_to_record(row, include_full=True)


def delete_scan(scan_id: int, db_path: Path = DATABASE_PATH) -> bool:
    """Delete a single analysis record by ID. Return True if a row was deleted."""
    with get_connection(db_path) as conn:
        cursor = conn.execute("DELETE FROM analysis_history WHERE id = ?", (int(scan_id),))
        return cursor.rowcount > 0


def clear_history(db_path: Path = DATABASE_PATH) -> int:
    """Delete all analysis records and return the number deleted."""
    with get_connection(db_path) as conn:
        cursor = conn.execute("DELETE FROM analysis_history")
        return int(cursor.rowcount)


def get_dashboard_stats(db_path: Path = DATABASE_PATH) -> dict:
    """Compute real-time dashboard statistics strictly from SQLite records."""
    with get_connection(db_path) as conn:
        summary = conn.execute(
            """
            SELECT
                COUNT(*) AS total,
                SUM(CASE WHEN LOWER(classification) = 'legitimate' THEN 1 ELSE 0 END) AS legitimate_count,
                SUM(CASE WHEN LOWER(classification) = 'spam' THEN 1 ELSE 0 END) AS spam_count,
                SUM(CASE WHEN LOWER(classification) = 'phishing' THEN 1 ELSE 0 END) AS phishing_count,
                AVG(risk_score) AS avg_risk_score
            FROM analysis_history
            """
        ).fetchone()

        total = int(summary["total"] or 0) if summary else 0
        legit = int(summary["legitimate_count"] or 0) if summary else 0
        spam = int(summary["spam_count"] or 0) if summary else 0
        phishing = int(summary["phishing_count"] or 0) if summary else 0
        avg_risk = round(float(summary["avg_risk_score"] or 0.0), 1) if (summary and total > 0) else 0.0

        # Risk bucket distribution
        bucket_rows = conn.execute(
            """
            SELECT
                SUM(CASE WHEN risk_score <= 29 THEN 1 ELSE 0 END) AS low_risk,
                SUM(CASE WHEN risk_score BETWEEN 30 AND 59 THEN 1 ELSE 0 END) AS suspicious,
                SUM(CASE WHEN risk_score >= 60 THEN 1 ELSE 0 END) AS high_risk
            FROM analysis_history
            """
        ).fetchone()

        risk_scores_rows = conn.execute(
            "SELECT risk_score FROM analysis_history ORDER BY created_at DESC LIMIT 500"
        ).fetchall()
        risk_scores = [int(r["risk_score"]) for r in risk_scores_rows]

        # Daily analysis trend
        daily_rows = conn.execute(
            """
            SELECT
                substr(created_at, 1, 10) AS day,
                COUNT(*) AS total,
                SUM(CASE WHEN LOWER(classification) = 'legitimate' THEN 1 ELSE 0 END) AS legitimate,
                SUM(CASE WHEN LOWER(classification) IN ('spam', 'phishing') THEN 1 ELSE 0 END) AS suspicious,
                SUM(CASE WHEN LOWER(classification) = 'spam' THEN 1 ELSE 0 END) AS spam,
                SUM(CASE WHEN LOWER(classification) = 'phishing' THEN 1 ELSE 0 END) AS phishing
            FROM analysis_history
            GROUP BY day
            ORDER BY day ASC
            LIMIT 60
            """
        ).fetchall()

        daily_activity = [
            {
                "date": r["day"],
                "total": int(r["total"] or 0),
                "legitimate": int(r["legitimate"] or 0),
                "suspicious": int(r["suspicious"] or 0),
                "spam": int(r["spam"] or 0),
                "phishing": int(r["phishing"] or 0),
            }
            for r in daily_rows
        ]

        # Recent activity
        recent_rows = conn.execute(
            """
            SELECT id, sms_message, classification, risk_score, risk_level,
                   ml_prediction, ml_confidence, detection_reasons,
                   extracted_urls, full_analysis_json, created_at
            FROM analysis_history
            ORDER BY created_at DESC, id DESC
            LIMIT 10
            """
        ).fetchall()

        recent = [_row_to_record(r, include_full=False) for r in recent_rows]

    return {
        "total_scanned": total,
        "legitimate_count": legit,
        "spam_count": spam,
        "phishing_count": phishing,
        "suspicious_total": spam + phishing,
        "average_risk_score": avg_risk,
        "classification_distribution": {
            "Legitimate": legit,
            "Spam": spam,
            "Phishing": phishing,
        },
        "risk_buckets": {
            "Low Risk (0-29)": int(bucket_rows["low_risk"] or 0) if bucket_rows else 0,
            "Suspicious (30-59)": int(bucket_rows["suspicious"] or 0) if bucket_rows else 0,
            "High Risk (60-100)": int(bucket_rows["high_risk"] or 0) if bucket_rows else 0,
        },
        "risk_scores": risk_scores,
        "daily_activity": daily_activity,
        "recent_activity": recent,
    }
