"""Pydantic request and response schemas for SMS Shield API."""

from __future__ import annotations

from typing import Dict, List, Optional

from pydantic import BaseModel, Field, field_validator

from backend.config import MAX_SMS_LENGTH


class ScanRequest(BaseModel):
    message: str = Field(..., description="Raw SMS text to analyze for spam/phishing indicators.")

    @field_validator("message")
    @classmethod
    def validate_message(cls, value: str) -> str:
        if value is None or not str(value).strip():
            raise ValueError("SMS message cannot be empty.")
        cleaned = str(value).strip()
        if len(cleaned) > MAX_SMS_LENGTH:
            raise ValueError(
                f"SMS message exceeds maximum allowed length of {MAX_SMS_LENGTH} characters "
                f"(received {len(cleaned)})."
            )
        return cleaned


class RuleFindingSchema(BaseModel):
    id: str
    name: str
    category: str
    description: str
    severity: str
    weight: int
    evidence: str
    matched_phrases: List[str] = []


class URLFindingSchema(BaseModel):
    raw_url: str
    normalized_url: str
    scheme: str
    hostname: str
    path: str
    is_shortened: bool
    is_ip_host: bool
    uses_https: bool
    has_suspicious_tld: bool
    has_suspicious_structure: bool
    has_at_symbol: bool
    has_punycode: bool
    subdomain_count: int
    suspicious_keywords: List[str] = []
    brand_impersonation: List[str] = []
    issues: List[str] = []
    risk_score: int
    risk_level: str


class URLAnalysisSchema(BaseModel):
    count: int
    urls: List[URLFindingSchema] = []
    max_url_risk_score: int
    has_shortened_url: bool
    has_ip_url: bool
    has_suspicious_url: bool
    disclaimer: str


class MLPredictionSchema(BaseModel):
    available: bool
    predicted_class: str
    confidence: float
    probabilities: Dict[str, float] = {}
    phishing_probability: float = 0.0
    spam_probability: float = 0.0
    malicious_probability: float = 0.0
    top_features: List[dict] = []
    preprocessed_text: Optional[str] = None
    warning: Optional[str] = None
    error: Optional[str] = None


class ScanResponse(BaseModel):
    id: int
    timestamp: str
    message: str
    classification: str
    risk_score: int
    risk_level: str
    ml_prediction: MLPredictionSchema
    rule_findings: List[RuleFindingSchema] = []
    rule_score: int
    otp_context: str = "none"
    protective_context: bool = False
    url_analysis: URLAnalysisSchema
    extracted_urls: List[str] = []
    highlighted_phrases: List[str] = []
    text_stats: Dict = {}
    formula_breakdown: Dict = {}
    config: Dict = {}
    explanation: str
    recommendations: List[str] = []
    disclaimers: List[str] = []
    warning: Optional[str] = None


class HistoryItemSchema(BaseModel):
    id: int
    sms_message: str
    classification: str
    risk_score: int
    risk_level: str
    ml_prediction: str
    ml_confidence: float
    detection_reasons: List[str] = []
    extracted_urls: List[str] = []
    timestamp: str
    full_analysis: Optional[Dict] = None


class HistoryListResponse(BaseModel):
    total: int
    items: List[HistoryItemSchema] = []


class DeleteResponse(BaseModel):
    deleted: bool
    message: str
    count: Optional[int] = None


class DashboardResponse(BaseModel):
    total_scanned: int
    legitimate_count: int
    spam_count: int
    phishing_count: int
    suspicious_total: int
    average_risk_score: float
    classification_distribution: Dict[str, int]
    risk_buckets: Dict[str, int]
    risk_scores: List[int] = []
    daily_activity: List[Dict] = []
    recent_activity: List[HistoryItemSchema] = []


class HealthResponse(BaseModel):
    status: str
    app_name: str
    version: str
    database_ready: bool
    ml_model_loaded: bool
    ml_model_error: Optional[str] = None
