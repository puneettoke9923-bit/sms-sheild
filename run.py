"""Unified launcher for SMS SHIELD (FastAPI backend + Streamlit frontend).

Usage:
    python run.py
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent
MODEL_FILES = [
    ROOT_DIR / "model" / "saved_model" / "tfidf_vectorizer.joblib",
    ROOT_DIR / "model" / "saved_model" / "logistic_regression.joblib",
]


def ensure_model_exists() -> None:
    if not all(p.exists() for p in MODEL_FILES):
        print("[SMS SHIELD] Saved ML model not found. Training model first...")
        result = subprocess.run([sys.executable, str(ROOT_DIR / "model" / "train_model.py")], cwd=ROOT_DIR)
        if result.returncode != 0:
            print("[SMS SHIELD] Warning: Model training failed. Backend will start in rule-based fallback mode.")


def main() -> None:
    ensure_model_exists()

    env = os.environ.copy()
    env.setdefault("SMS_SHIELD_API_URL", "http://127.0.0.1:8000")

    backend_cmd = [
        sys.executable, "-m", "uvicorn", "backend.main:app",
        "--host", "127.0.0.1", "--port", "8000", "--reload",
    ]
    frontend_cmd = [
        sys.executable, "-m", "streamlit", "run",
        str(ROOT_DIR / "frontend" / "app.py"),
        "--server.port", "8501",
    ]

    print("=" * 64)
    print("  SMS SHIELD — AI-Based SMS Phishing Detection System")
    print("=" * 64)
    print("  Backend API : http://127.0.0.1:8000")
    print("  Swagger Docs: http://127.0.0.1:8000/docs")
    print("  Frontend UI : http://127.0.0.1:8501")
    print("  Press Ctrl+C to stop both services.")
    print("=" * 64)

    backend_proc = subprocess.Popen(backend_cmd, cwd=ROOT_DIR, env=env)
    time.sleep(2.0)
    frontend_proc = subprocess.Popen(frontend_cmd, cwd=ROOT_DIR, env=env)

    try:
        while True:
            if backend_proc.poll() is not None:
                print("\n[SMS SHIELD] Backend stopped unexpectedly. Shutting down frontend...")
                break
            if frontend_proc.poll() is not None:
                print("\n[SMS SHIELD] Frontend stopped. Shutting down backend...")
                break
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\n[SMS SHIELD] Shutting down services...")
    finally:
        for proc in (frontend_proc, backend_proc):
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
        print("[SMS SHIELD] Stopped cleanly.")


if __name__ == "__main__":
    main()
