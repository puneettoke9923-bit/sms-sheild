"""Configuration settings for SMS Shield backend."""

from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATABASE_DIR = BASE_DIR / "database"
DATABASE_PATH = Path(os.getenv("SMS_SHIELD_DB_PATH", str(DATABASE_DIR / "sms_shield.db")))
REPORTS_DIR = BASE_DIR / "reports"
SAVED_MODEL_DIR = BASE_DIR / "model" / "saved_model"

MAX_SMS_LENGTH = int(os.getenv("SMS_SHIELD_MAX_LENGTH", "2000"))
APP_NAME = "SMS SHIELD"
APP_SUBTITLE = "AI-Based SMS Phishing Detection and Awareness System"
APP_VERSION = "1.0.0"

API_HOST = os.getenv("SMS_SHIELD_API_HOST", "127.0.0.1")
API_PORT = int(os.getenv("SMS_SHIELD_API_PORT", "8000"))
API_BASE_URL = os.getenv("SMS_SHIELD_API_URL", f"http://{API_HOST}:{API_PORT}")
