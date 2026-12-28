"""Hybrid Risk Scoring Engine for SMS Shield.

Documented & Configurable Scoring Formula:
------------------------------------------
Inputs:
  - ml_risk (0–100): Derived from ML class probabilities:
      ml_risk = 100 * (phishing_prob * 1.0 + spam_prob * 0.72)
      (Weights Phishing higher than promotional Spam.)
  - rule_score (0–100): De-duplicated, category-capped score from the rule engine,
      which already incorporates static URL findings to prevent double-counting.
  - max_url_score (0–100): Highest static URL risk score across extracted URLs.

Combination:
  base_score = 0.50 * ml_risk + 0.50 * rule_score

  Note on correlated URL signals:
  Because the rule engine already assigns URL category weight, we only add a
  small residual boost (+0.15 * max(0, max_url_score - 30)) when a URL is
  severely suspicious structurally, avoiding double-counting.

  Context guard:
  - Genuine informational OTP alerts ("do not share this OTP") with zero
    URL/threat/solicitation indicators are capped safely in Low Risk.
  - Single-keyword-only matches without strong ML probability are prevented
    from escalating to High Risk.

  If the ML model is unavailable (e.g., missing artifact), the engine falls back
  cleanly to rule_score with an explicit warning flag.

Initial illustrative risk thresholds (configurable via RiskConfig):
  - 0–29  : Low Risk
  - 30–59 : Suspicious
  - 60–100: High Risk
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Dict, List, Optional

from detection.ml_model import MLModelError, get_ml_model
from detection.preprocessing import clean_raw_sms, get_text_stats
from detection.rule_engine import run_rule_engine
from detection.url_analyzer import STATIC_URL_DISCLAIMER, analyze_urls_in_text

SAFETY_DISCLAIMER = (
    "Important: Automated analysis is an advisory decision-support aid. "
    "A 'Low Risk' or 'Legitimate' classification does NOT guarantee that an SMS is genuine. "
    "Always verify urgent, financial, or account-related messages through official channels."
)


@dataclass
class RiskConfig:
    low_threshold: int = 29
    high_threshold: int = 60
    ml_weight: float = 0.50
    rule_weight: float = 0.50
    phishing_prob_factor: float = 1.00
    spam_prob_factor: float = 0.72
    url_residual_factor: float = 0.15


DEFAULT_RISK_CONFIG = RiskConfig()


def _build_recommendations(classification: str, risk_level: str, rule_result: dict, url_result: dict) -> List[str]:
    recs: List[str] = []
    if risk_level == "High Risk" or classification == "Phishing":
        recs.extend([
            "Do NOT click any links, call numbers, or reply to this message.",
            "Do NOT share OTPs, passwords, PINs, CVVs, or KYC/banking details.",
            "Verify the claim independently using your bank's or service's official app or helpline.",
            "Report the sender/message to your mobile carrier (e.g., forward to 7726) or national cybercrime portal.",
            "Delete the message after saving screenshots if you need evidence for reporting.",
        ])
    elif risk_level == "Suspicious" or classification == "Spam":
        recs.extend([
            "Treat this message with caution and avoid clicking embedded links.",
            "Never provide personal, financial, or authentication details in response to unsolicited SMS.",
            "Cross-check sender details and independently confirm any offer, delivery, or account notice.",
            "Consider blocking the sender if the message is unsolicited.",
        ])
    else:
        recs.extend([
            "No strong phishing or spam indicators were detected, though automated checks are not infallible.",
            "Remain cautious if the message unexpectedly asks for money, sensitive data, or link clicks.",
        ])

    if url_result.get("has_shortened_url"):
        recs.append("Shortened URL detected: avoid opening shortened links from unknown senders.")
    if url_result.get("has_ip_url"):
        recs.append("IP-address URL detected: legitimate banks and companies rarely send raw IP links via SMS.")
    if rule_result.get("otp_context") == "informational_alert":
        recs.append("Never share your OTP with anyone—even someone claiming to be bank support or police.")
    return recs


def _build_explanation(
    classification: str,
    risk_score: int,
    risk_level: str,
    ml_result: dict,
    rule_result: dict,
    url_result: dict,
    formula_breakdown: dict,
) -> str:
    parts: List[str] = []
    parts.append(
        f"Combined hybrid risk score is {risk_score}/100 ({risk_level}), resulting in a final classification of '{classification}'."
    )

    if ml_result.get("available"):
        ml_cls = ml_result.get("predicted_class", "Unknown")
        ml_conf = ml_result.get("confidence", 0.0) * 100
        parts.append(
            f"The ML model (TF-IDF + Logistic Regression) predicted '{ml_cls}' with {ml_conf:.1f}% confidence "
            f"(weighted ML risk contribution: {formula_breakdown['ml_risk']:.1f}/100)."
        )
    else:
        parts.append(
            "The ML model was unavailable during this scan, so scoring relied exclusively on rule-based and static URL checks."
        )

    active_findings = [f for f in rule_result.get("findings", []) if f.get("severity") != "info"]
    if active_findings:
        names = ", ".join(f["name"] for f in active_findings[:5])
        suffix = f" (+{len(active_findings) - 5} more)" if len(active_findings) > 5 else ""
        parts.append(
            f"Rule-based analysis flagged {len(active_findings)} indicator(s): {names}{suffix} "
            f"(rule engine score: {rule_result.get('rule_score', 0)}/100)."
        )
    else:
        parts.append("Rule-based analysis did not trigger any major phishing or fraud indicators.")

    if rule_result.get("protective_context"):
        parts.append(
            "Protective/informational OTP phrasing (such as 'do not share') was detected and factored into context scoring."
        )

    url_count = url_result.get("count", 0)
    if url_count > 0:
        parts.append(
            f"Static inspection examined {url_count} extracted URL(s) (highest URL static risk: "
            f"{url_result.get('max_url_risk_score', 0)}/100) without visiting or executing any link."
        )

    return " ".join(parts)


def analyze_sms(message: str, config: RiskConfig = DEFAULT_RISK_CONFIG, ml_model=None) -> dict:
    """
    Execute the full hybrid SMS detection pipeline:
    1. Clean & gather text stats
    2. Static URL extraction and analysis
    3. Context-aware rule engine (integrating URL findings without double counting)
    4. Machine learning inference (TF-IDF + Logistic Regression)
    5. Configurable hybrid risk scoring & classification
    """
    cleaned = clean_raw_sms(message)
    text_stats = get_text_stats(cleaned)

    # Step 1: Static URL inspection
    url_result = analyze_urls_in_text(cleaned)

    # Step 2: Context-aware rule engine
    rule_result = run_rule_engine(cleaned, url_analysis=url_result)

    # Step 3: Machine Learning prediction
    model = ml_model if ml_model is not None else get_ml_model()
    ml_warning: Optional[str] = None
    try:
        ml_result = model.predict(cleaned)
    except MLModelError as exc:
        ml_warning = str(exc)
        ml_result = {
            "available": False,
            "predicted_class": "Unavailable",
            "confidence": 0.0,
            "probabilities": {},
            "phishing_probability": 0.0,
            "spam_probability": 0.0,
            "malicious_probability": 0.0,
            "top_features": [],
            "error": ml_warning,
        }

    # Step 4: Hybrid risk scoring formula
    rule_score = float(rule_result.get("rule_score", 0))
    max_url_score = float(url_result.get("max_url_risk_score", 0))
    url_residual = max(0.0, max_url_score - 30.0) * config.url_residual_factor

    if ml_result.get("available"):
        phish_p = float(ml_result.get("phishing_probability", 0.0))
        spam_p = float(ml_result.get("spam_probability", 0.0))
        ml_risk = min(100.0, 100.0 * (phish_p * config.phishing_prob_factor + spam_p * config.spam_prob_factor))
        combined = config.ml_weight * ml_risk + config.rule_weight * rule_score + url_residual
    else:
        ml_risk = 0.0
        combined = rule_score + url_residual

    # Strong multi-indicator phishing signal guard: if 3+ distinct threat categories hit, ensure elevated score
    if rule_result.get("distinct_risk_categories", 0) >= 3 and rule_score >= 60:
        combined = max(combined, 62.0)

    # Context guard: genuine informational OTP alert with no URL / threat / solicitation
    if rule_result.get("protective_context") and rule_result.get("distinct_risk_categories", 0) == 0:
        combined = min(combined, 24.0)

    risk_score = int(round(min(100.0, max(0.0, combined))))

    # Risk level category
    if risk_score >= config.high_threshold:
        risk_level = "High Risk"
    elif risk_score > config.low_threshold:
        risk_level = "Suspicious"
    else:
        risk_level = "Low Risk"

    # Final human-readable classification aligned with ML + rules + risk level
    active_rule_cats = {f["category"] for f in rule_result.get("findings", []) if f.get("severity") != "info"}
    phish_indicators = {"Account Threat", "Sensitive Information Request"}
    ml_pred = ml_result.get("predicted_class", "Unavailable")
    phish_p = float(ml_result.get("phishing_probability", 0.0))
    spam_p = float(ml_result.get("spam_probability", 0.0))

    if risk_level == "High Risk":
        if spam_p > phish_p + 0.25 and not (active_rule_cats & phish_indicators):
            classification = "Spam"
        else:
            classification = "Phishing"
    elif risk_level == "Suspicious":
        if (active_rule_cats & phish_indicators) or (ml_pred == "Phishing" and phish_p >= spam_p):
            classification = "Phishing"
        elif ml_pred == "Spam" or "Financial Fraud" in active_rule_cats:
            classification = "Spam"
        else:
            classification = "Spam"
    else:
        classification = "Legitimate"

    formula_breakdown: Dict[str, float] = {
        "ml_risk": round(ml_risk, 2),
        "rule_score": round(rule_score, 2),
        "url_residual_boost": round(url_residual, 2),
        "ml_weight": config.ml_weight,
        "rule_weight": config.rule_weight,
        "low_threshold": config.low_threshold,
        "high_threshold": config.high_threshold,
    }

    explanation = _build_explanation(
        classification=classification,
        risk_score=risk_score,
        risk_level=risk_level,
        ml_result=ml_result,
        rule_result=rule_result,
        url_result=url_result,
        formula_breakdown=formula_breakdown,
    )
    recommendations = _build_recommendations(classification, risk_level, rule_result, url_result)

    return {
        "message": cleaned,
        "classification": classification,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "ml_prediction": ml_result,
        "rule_findings": rule_result.get("findings", []),
        "rule_score": rule_result.get("rule_score", 0),
        "otp_context": rule_result.get("otp_context", "none"),
        "protective_context": rule_result.get("protective_context", False),
        "url_analysis": url_result,
        "extracted_urls": [u["raw_url"] for u in url_result.get("urls", [])],
        "highlighted_phrases": rule_result.get("highlighted_phrases", []),
        "text_stats": text_stats,
        "formula_breakdown": formula_breakdown,
        "config": asdict(config),
        "explanation": explanation,
        "recommendations": recommendations,
        "disclaimers": [SAFETY_DISCLAIMER, STATIC_URL_DISCLAIMER],
        "warning": ml_warning,
    }
