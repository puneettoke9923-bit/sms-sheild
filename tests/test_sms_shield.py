"""Comprehensive unit and API integration tests for SMS SHIELD.

Run with:
    pytest -v
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend import database as db
from backend.config import MAX_SMS_LENGTH
from backend.main import app
from backend.pdf_report import generate_pdf_report_bytes
from detection.ml_model import get_ml_model
from detection.preprocessing import extract_raw_urls, preprocess_for_ml
from detection.risk_engine import RiskConfig, analyze_sms
from detection.rule_engine import run_rule_engine
from detection.url_analyzer import analyze_url, analyze_urls_in_text


@pytest.fixture()
def isolated_db(tmp_path: Path, monkeypatch):
    """Redirect backend database calls to an isolated temporary SQLite file."""
    test_db = tmp_path / "test_sms_shield.db"
    monkeypatch.setattr(db, "DATABASE_PATH", test_db)
    # Also patch default argument usage via helper wrappers inside routes
    monkeypatch.setattr("backend.routes.scan.save_scan", lambda res: db.save_scan(res, db_path=test_db))
    monkeypatch.setattr(
        "backend.routes.history.get_history",
        lambda **kw: db.get_history(db_path=test_db, **kw),
    )
    monkeypatch.setattr(
        "backend.routes.history.get_scan_by_id",
        lambda sid: db.get_scan_by_id(sid, db_path=test_db),
    )
    monkeypatch.setattr(
        "backend.routes.history.delete_scan",
        lambda sid: db.delete_scan(sid, db_path=test_db),
    )
    monkeypatch.setattr(
        "backend.routes.history.clear_history",
        lambda: db.clear_history(db_path=test_db),
    )
    monkeypatch.setattr(
        "backend.routes.dashboard.get_dashboard_stats",
        lambda: db.get_dashboard_stats(db_path=test_db),
    )
    db.init_db(test_db)
    return test_db


@pytest.fixture()
def client(isolated_db: Path):
    return TestClient(app)


# ---------------------------------------------------------------------------
# Preprocessing Tests
# ---------------------------------------------------------------------------

def test_preprocessing_masks_urls_and_codes():
    text = "Visit http://bad.xyz/login or call +44 7700 900123 with code 482910 for £500"
    processed = preprocess_for_ml(text)
    assert "urltoken" in processed
    assert "currency_gbp" in processed
    assert "numcode" in processed
    assert "http://" not in processed


def test_extract_raw_urls_skips_emails():
    text = "Email support@example.com or visit https://bit.ly/3xTestNow and http://192.168.1.10/pay."
    urls = extract_raw_urls(text)
    assert "https://bit.ly/3xTestNow" in urls
    assert "http://192.168.1.10/pay" in urls
    assert all("example.com" not in u for u in urls)


# ---------------------------------------------------------------------------
# Static URL Analyzer Tests
# ---------------------------------------------------------------------------

def test_url_shortener_detected():
    res = analyze_url("https://bit.ly/3abcXYZ")
    assert res.is_shortened is True
    assert res.risk_score >= 25


def test_url_ip_host_detected():
    res = analyze_url("http://192.168.0.15:8080/bank/login")
    assert res.is_ip_host is True
    assert res.uses_https is False
    assert res.risk_score >= 60
    assert res.risk_level == "High"


def test_url_brand_lookalike_and_suspicious_tld():
    res = analyze_url("http://sbi-kyc-update.xyz/verify")
    assert res.has_suspicious_tld is True
    assert "sbi" in res.brand_impersonation
    assert "kyc" in res.suspicious_keywords
    assert res.risk_score >= 60


def test_official_brand_url_not_flagged_as_impersonation():
    res = analyze_url("https://www.hdfcbank.com/personal/ways-to-bank")
    assert res.brand_impersonation == []
    assert res.is_shortened is False
    assert res.is_ip_host is False
    assert res.risk_level == "Low"


# ---------------------------------------------------------------------------
# Rule Engine Tests
# ---------------------------------------------------------------------------

def test_rule_engine_kyc_bank_threat():
    msg = "Your bank account will be blocked. Complete KYC immediately using this link."
    urls = analyze_urls_in_text(msg)
    out = run_rule_engine(msg, url_analysis=urls)
    names = [f["name"] for f in out["findings"]]
    assert any("Account Threat" in n for n in names)
    assert any("Urgent" in n for n in names)
    assert any("KYC" in n for n in names)
    assert any("Link Call-to-Action" in n for n in names)
    assert out["rule_score"] >= 60


def test_rule_engine_genuine_otp_not_flagged_as_solicitation():
    msg = "482910 is your OTP for login. It is valid for 10 minutes. Do not share this OTP with anyone."
    urls = analyze_urls_in_text(msg)
    out = run_rule_engine(msg, url_analysis=urls)
    assert out["otp_context"] == "informational_alert"
    assert out["protective_context"] is True
    assert out["rule_score"] < 20
    assert not any(f["id"] == "sens_otp_request" for f in out["findings"])


def test_rule_engine_malicious_otp_solicitation_flagged():
    msg = "Urgent security alert! Share your OTP immediately to prevent your bank account from being blocked."
    urls = analyze_urls_in_text(msg)
    out = run_rule_engine(msg, url_analysis=urls)
    assert out["otp_context"] == "solicitation"
    assert any(f["id"] == "sens_otp_request" for f in out["findings"])
    assert out["rule_score"] >= 55


def test_single_keyword_does_not_auto_classify_as_high_risk():
    msg = "Please call me immediately when you reach home."
    urls = analyze_urls_in_text(msg)
    out = run_rule_engine(msg, url_analysis=urls)
    assert out["rule_score"] < 30


# ---------------------------------------------------------------------------
# ML Model & Hybrid Risk Engine Tests
# ---------------------------------------------------------------------------

def test_ml_model_loaded_and_predicts():
    model = get_ml_model()
    assert model.is_ready(), f"Expected trained ML model, error: {model.load_error}"
    pred = model.predict("Hey, see you tomorrow at lunch!")
    assert pred["available"] is True
    assert pred["predicted_class"] in {"Legitimate", "Spam", "Phishing"}
    assert abs(sum(pred["probabilities"].values()) - 1.0) < 0.02


def test_end_to_end_scenario_normal_legitimate():
    res = analyze_sms("Hey, are we still meeting for coffee at 5 PM today?")
    assert res["risk_score"] <= 29
    assert res["classification"] == "Legitimate"


def test_end_to_end_scenario_suspicious_bank():
    res = analyze_sms(
        "ALERT: Your bank account has been suspended due to unusual activity. "
        "Verify bank details immediately at http://secure-bank-check.xyz/login"
    )
    assert res["risk_score"] >= 60
    assert res["classification"] == "Phishing"


def test_end_to_end_scenario_fake_kyc():
    res = analyze_sms(
        "Your bank account will be blocked. Complete KYC immediately using this link."
    )
    assert res["risk_score"] >= 55
    assert res["classification"] == "Phishing"


def test_end_to_end_scenario_prize_fraud():
    res = analyze_sms(
        "Congratulations! You have won a cash prize of £5000 in our lucky draw. "
        "Claim your prize now at http://bit.ly/claim5000"
    )
    assert res["risk_score"] >= 50
    assert res["classification"] in {"Spam", "Phishing"}


def test_end_to_end_scenario_shortened_url_parcel():
    res = analyze_sms(
        "URGENT: Parcel delivery failed due to unpaid customs fee. "
        "Act now to reschedule: https://bit.ly/3xFakeTrack"
    )
    assert res["url_analysis"]["has_shortened_url"] is True
    assert res["risk_score"] >= 45


def test_end_to_end_scenario_genuine_otp():
    res = analyze_sms(
        "482910 is your OTP for login. Valid for 10 minutes. "
        "Do not share this OTP with anyone. If you did not request this, ignore it."
    )
    assert res["protective_context"] is True
    assert res["risk_score"] <= 29
    assert res["classification"] == "Legitimate"


def test_configurable_risk_thresholds():
    cfg = RiskConfig(low_threshold=15, high_threshold=45)
    res = analyze_sms(
        "URGENT: Parcel delivery failed. Update address: https://bit.ly/3xTest",
        config=cfg,
    )
    assert res["config"]["low_threshold"] == 15
    assert res["config"]["high_threshold"] == 45


# ---------------------------------------------------------------------------
# FastAPI Endpoint & Database CRUD Integration Tests
# ---------------------------------------------------------------------------

def test_api_health_and_model_info(client: TestClient):
    h = client.get("/api/health")
    assert h.status_code == 200
    body = h.json()
    assert body["database_ready"] is True
    assert body["ml_model_loaded"] is True

    mi = client.get("/api/model-info")
    assert mi.status_code == 200
    assert mi.json()["loaded"] is True
    assert "metrics" in mi.json()


def test_api_scan_empty_and_overlong_rejected(client: TestClient):
    empty_resp = client.post("/api/scan", json={"message": "   "})
    assert empty_resp.status_code == 422

    too_long = "A" * (MAX_SMS_LENGTH + 50)
    long_resp = client.post("/api/scan", json={"message": too_long})
    assert long_resp.status_code == 422


def test_api_full_lifecycle_scan_history_dashboard_pdf_delete(client: TestClient):
    # Empty dashboard initially
    d0 = client.get("/api/dashboard").json()
    assert d0["total_scanned"] == 0
    assert d0["average_risk_score"] == 0.0

    # Scan a legitimate and a phishing message
    r1 = client.post("/api/scan", json={"message": "Hey, see you at dinner around 7pm!"}).json()
    r2 = client.post(
        "/api/scan",
        json={"message": "Your bank account will be blocked. Complete KYC immediately using http://fake-bank.xyz/kyc"},
    ).json()
    assert r1["id"] != r2["id"]
    assert r2["risk_score"] > r1["risk_score"]

    # Dashboard reflects real DB stats
    d1 = client.get("/api/dashboard").json()
    assert d1["total_scanned"] == 2
    assert d1["average_risk_score"] > 0

    # History search and filter
    hist = client.get("/api/history", params={"search": "KYC"}).json()
    assert hist["total"] == 1
    assert hist["items"][0]["id"] == r2["id"]

    # Single record retrieval
    single = client.get(f"/api/history/{r2['id']}")
    assert single.status_code == 200
    assert single.json()["id"] == r2["id"]

    # PDF generation endpoint returns valid PDF bytes
    pdf_resp = client.get(f"/api/history/{r2['id']}/report")
    assert pdf_resp.status_code == 200
    assert pdf_resp.headers["content-type"] == "application/pdf"
    assert pdf_resp.content.startswith(b"%PDF-")

    # Direct PDF helper smoke check
    pdf_bytes = generate_pdf_report_bytes(single.json())
    assert pdf_bytes.startswith(b"%PDF-") and len(pdf_bytes) > 1000

    # Delete single item
    del_one = client.delete(f"/api/history/{r1['id']}")
    assert del_one.status_code == 200
    assert client.get(f"/api/history/{r1['id']}").status_code == 404

    # Clear all history
    del_all = client.delete("/api/history")
    assert del_all.status_code == 200
    assert client.get("/api/dashboard").json()["total_scanned"] == 0
