"""Context-aware rule-based detection engine for SMS Shield.

Checks five indicator families:
A. Urgency indicators
B. Account threat indicators
C. Sensitive information requests (context-aware: distinguishes OTP alerts from OTP theft)
D. Financial fraud indicators
E. URL indicators (integrated from static URL analysis to avoid double-counting)

Important design principle:
A single keyword never automatically classifies an SMS as phishing.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Dict, List, Optional, Tuple

from detection.preprocessing import clean_raw_sms


@dataclass
class IndicatorFinding:
    id: str
    name: str
    category: str
    description: str
    severity: str  # "info", "low", "medium", "high"
    weight: int
    evidence: str
    matched_phrases: List[str]

    def to_dict(self) -> dict:
        return asdict(self)


# Patterns are (indicator_id, name, category, description, severity, weight, regex)
RULE_DEFINITIONS: List[Tuple[str, str, str, str, str, int, re.Pattern]] = [
    # A. Urgency indicators
    (
        "urg_immediate",
        "Urgent Action Language",
        "Urgency",
        "Pressures the recipient to act immediately before thinking carefully or verifying the message.",
        "medium",
        14,
        re.compile(
            r"(?i)\b(immediately|right away|act now|urgent(?:ly)?|asap|at once|respond now|take action now)\b"
        ),
    ),
    (
        "urg_deadline",
        "Artificial Deadline Pressure",
        "Urgency",
        "Imposes a tight deadline or last-chance warning commonly used in smishing lures.",
        "medium",
        12,
        re.compile(
            r"(?i)\b(today only|within\s+\d+\s*(?:min(?:ute)?s?|hrs?|hours?|days?)|expires?\s+(?:today|soon|tonight|in\s+\d+)|final (?:notice|warning|reminder)|last chance|before it is too late)\b"
        ),
    ),
    # B. Account threat indicators
    (
        "acc_blocked",
        "Account Threat / Suspension Warning",
        "Account Threat",
        "Claims the recipient's bank, wallet, SIM, or online account is blocked, suspended, or deactivated.",
        "high",
        24,
        re.compile(
            r"(?i)\b((?:bank\s+|your\s+|upi\s+|atm\s+|debit\s+|credit\s+|sim\s+|net\s*banking\s+)?(?:account|a/c|card|service|wallet|sim|access)\s+(?:has been|is|will be|was|temporarily)?\s*(?:blocked|suspended|deactivated|frozen|locked|terminated|disabled|restricted|on hold|closed)|(?:suspend|block|deactivate|freeze|lock)\s+your\s+(?:bank\s+)?(?:account|a/c|card|wallet|sim))\b"
        ),
    ),
    (
        "acc_unauth",
        "Unverified Security Alert Claim",
        "Account Threat",
        "Alleges unauthorized activity or suspicious login to create panic and prompt a response.",
        "medium",
        16,
        re.compile(
            r"(?i)\b(unauthorized\s+(?:access|login|transaction|attempt)|unusual\s+(?:activity|login|sign[- ]?in)|security\s+(?:alert|breach)|suspicious\s+(?:activity|login|transaction))\b"
        ),
    ),
    # C. Sensitive information requests
    (
        "sens_kyc",
        "KYC / Identity Update Request",
        "Sensitive Information Request",
        "Asks the recipient to update KYC, PAN, Aadhaar, or identity details via SMS or an external link.",
        "high",
        24,
        re.compile(
            r"(?i)\b((?:update|complete|verify|submit|renew|re-?verify)\s+(?:your\s+)?(?:e-?)?(?:kyc|pan(?:\s+card)?|aadhaar|aadhar|identity|profile|details)|(?:e-?)?kyc\s+(?:is\s+)?(?:pending|expired|due|incomplete|mandatory|update|verification))\b"
        ),
    ),
    (
        "sens_credentials",
        "Credential / Banking Detail Request",
        "Sensitive Information Request",
        "Requests passwords, PINs, CVVs, or bank verification details directly.",
        "high",
        28,
        re.compile(
            r"(?i)\b((?:enter|share|send|provide|submit|confirm|verify|update)\s+(?:your\s+)?(?:password|passcode|pin|mpin|cvv|card\s+(?:number|details)|bank\s+(?:details|account\s+number|info)|login\s+details|credentials|account\s+details|routing\s+number)|verify\s+bank\s+details)\b"
        ),
    ),
    (
        "sens_otp_request",
        "OTP Solicitation",
        "Sensitive Information Request",
        "Actively asks the recipient to share, send, forward, or enter a One-Time Password (OTP).",
        "high",
        28,
        re.compile(
            r"(?i)\b((?:share|send|forward|give|tell|provide|enter|reply\s+with|read\s+out|submit)\s+(?:us\s+|me\s+)?(?:the\s+|your\s+)?(?:otp|one[- ]time\s+password|verification\s+code|security\s+code|6-digit\s+code|4-digit\s+code))\b"
        ),
    ),
    # D. Financial fraud indicators
    (
        "fin_prize",
        "Unexpected Prize / Lottery Claim",
        "Financial Fraud",
        "Claims the recipient has won a lottery, cash prize, reward, or giveaway they likely did not enter.",
        "high",
        24,
        re.compile(
            r"(?i)\b(congratulations|you\s+(?:have\s+)?won|lucky\s+(?:winner|draw|user)|cash\s+prize|lottery|jackpot|claim\s+(?:your\s+)?(?:prize|reward|bonus|gift|winnings)|free\s+(?:gift|iphone|voucher|reward|cash)|selected\s+to\s+(?:win|receive))\b"
        ),
    ),
    (
        "fin_refund",
        "Unexpected Refund / Tax Claim",
        "Financial Fraud",
        "Lures the recipient with an unexpected refund, cashback, or tax rebate claim.",
        "medium",
        18,
        re.compile(
            r"(?i)\b((?:tax|income\s+tax|pending|unclaimed|excess)\s+refund|claim\s+(?:your\s+)?(?:refund|cashback|rebate)|eligible\s+for\s+(?:a\s+)?(?:refund|cashback|loan)|refund\s+of\s+(?:rs\.?|inr|usd|\$|£|€)\s*\d+)\b"
        ),
    ),
    (
        "fin_payment",
        "Unusual Payment / Fee Request",
        "Financial Fraud",
        "Requests an unexpected fee, customs charge, penalty, or urgent money transfer.",
        "medium",
        18,
        re.compile(
            r"(?i)\b((?:pay|send|transfer|deposit)\s+(?:a\s+)?(?:small\s+)?(?:fee|charge|penalty|fine|amount|customs|delivery\s+fee|processing\s+fee)|unpaid\s+(?:toll|invoice|bill|customs|parcel\s+fee)|(?:delivery|parcel|package)\s+(?:failed|on\s+hold|pending|suspended|redelivery))\b"
        ),
    ),
    (
        "fin_call_now",
        "Callback / Off-Channel Solicitation",
        "Financial Fraud",
        "Urges calling an unverified number or replying immediately for claims, support, or account recovery.",
        "low",
        10,
        re.compile(
            r"(?i)\b(call\s+(?:now|immediately|this\s+number|customer\s+care\s+at|helpline\s+at)\s*(?:\+?\d[\d\s\-]{6,})?|text\s+stop\s+to\s+opt\s*out|reply\s+(?:yes|win|claim|now))\b"
        ),
    ),
]

# Protective/informational context cues that are common in genuine bank OTP / security alerts
PROTECTIVE_OTP_RE = re.compile(
    r"(?i)\b(do\s+not\s+share|never\s+share|don'?t\s+share|do\s+not\s+disclose|for\s+your\s+security.*not\s+share)\b"
)
OTP_MENTION_RE = re.compile(r"(?i)\b(otp|one[- ]time\s+password|verification\s+code|security\s+code)\b")
LEGIT_AUTH_ALERT_RE = re.compile(
    r"(?i)\b(is\s+your\s+(?:otp|one[- ]time\s+password|verification\s+code)|(?:otp|verification\s+code)\s+(?:is|:)\s*\d{4,8}|if\s+you\s+did\s+not\s+(?:request|initiate|authorize)|valid\s+for\s+\d+\s*(?:min|minute|sec))\b"
)
LINK_CALL_TO_ACTION_RE = re.compile(
    r"(?i)\b(click\s+(?:here|the\s+link|below|this\s+link)|using\s+this\s+link|tap\s+(?:here|the\s+link)|visit\s+the\s+link|follow\s+this\s+link|open\s+this\s+link|via\s+(?:this|the)\s+link)\b"
)


def _extract_snippet(text: str, start: int, end: int, pad: int = 24) -> str:
    """Return a clean evidence snippet surrounding a matched span."""
    s = max(0, start - pad)
    e = min(len(text), end + pad)
    snippet = text[s:e].replace("\n", " ").strip()
    if s > 0:
        snippet = "..." + snippet
    if e < len(text):
        snippet = snippet + "..."
    return snippet


def run_rule_engine(text: str, url_analysis: Optional[dict] = None) -> dict:
    """
    Analyze an SMS message against context-aware phishing/spam indicators.
    Integrates static URL analysis findings without double-counting.
    """
    cleaned = clean_raw_sms(text)
    findings: List[IndicatorFinding] = []
    highlighted_phrases: List[str] = []
    category_counts: Dict[str, int] = {}

    if not cleaned:
        return {
            "findings": [],
            "category_counts": {},
            "raw_rule_score": 0,
            "rule_score": 0,
            "protective_context": False,
            "otp_context": "none",
            "highlighted_phrases": [],
            "distinct_risk_categories": 0,
        }

    # Check OTP context carefully before scoring
    has_otp_mention = bool(OTP_MENTION_RE.search(cleaned))
    has_protective_warning = bool(PROTECTIVE_OTP_RE.search(cleaned))
    has_legit_otp_phrasing = bool(LEGIT_AUTH_ALERT_RE.search(cleaned))

    for rule_id, name, category, description, severity, weight, pattern in RULE_DEFINITIONS:
        matches = list(pattern.finditer(cleaned))
        if not matches:
            continue

        # Context-aware suppression for genuine OTP warnings like "Do not share this OTP with anyone"
        if rule_id == "sens_otp_request":
            real_solicitation_matches = []
            for m in matches:
                prefix = cleaned[max(0, m.start() - 18):m.start()].lower()
                if re.search(r"\b(do\s+not|don'?t|never|not|avoid)\s*$", prefix.strip()):
                    continue
                real_solicitation_matches.append(m)
            matches = real_solicitation_matches
            if not matches:
                continue

        # Skip generic "valid for X minutes" being falsely caught as artificial deadline pressure inside a genuine OTP alert
        if rule_id == "urg_deadline" and has_protective_warning and has_legit_otp_phrasing:
            continue

        phrases = sorted({m.group(0).strip() for m in matches}, key=str.lower)
        first = matches[0]
        evidence = _extract_snippet(cleaned, first.start(), first.end())

        findings.append(
            IndicatorFinding(
                id=rule_id,
                name=name,
                category=category,
                description=description,
                severity=severity,
                weight=weight,
                evidence=evidence,
                matched_phrases=phrases,
            )
        )
        category_counts[category] = category_counts.get(category, 0) + 1
        highlighted_phrases.extend(phrases)

    # Check link call-to-action wording even if link is omitted or obscured ("using this link")
    cta_matches = list(LINK_CALL_TO_ACTION_RE.finditer(cleaned))
    url_count = (url_analysis or {}).get("count", 0)
    if cta_matches and url_count == 0:
        phrases = sorted({m.group(0).strip() for m in cta_matches}, key=str.lower)
        first = cta_matches[0]
        findings.append(
            IndicatorFinding(
                id="url_cta_reference",
                name="Link Call-to-Action Detected",
                category="URL",
                description="Instructs the user to click or follow a link (even if the link appears incomplete or truncated).",
                severity="medium",
                weight=14,
                evidence=_extract_snippet(cleaned, first.start(), first.end()),
                matched_phrases=phrases,
            )
        )
        category_counts["URL"] = category_counts.get("URL", 0) + 1
        highlighted_phrases.extend(phrases)

    # Integrate static URL findings (E. URL indicators) - single unified summary per URL risk trait
    if url_analysis and url_analysis.get("urls"):
        urls = url_analysis["urls"]
        max_url_score = url_analysis.get("max_url_risk_score", 0)
        url_strs = [u["raw_url"] for u in urls]
        highlighted_phrases.extend(url_strs)

        if any(u.get("is_ip_host") for u in urls):
            ip_urls = [u["raw_url"] for u in urls if u.get("is_ip_host")]
            findings.append(
                IndicatorFinding(
                    id="url_ip_host",
                    name="IP-Address Hostname URL",
                    category="URL",
                    description="Contains a URL pointing directly to a numeric IP address rather than a domain name.",
                    severity="high",
                    weight=28,
                    evidence=ip_urls[0],
                    matched_phrases=ip_urls,
                )
            )
            category_counts["URL"] = category_counts.get("URL", 0) + 1
        elif any(u.get("is_shortened") for u in urls):
            short_urls = [u["raw_url"] for u in urls if u.get("is_shortened")]
            findings.append(
                IndicatorFinding(
                    id="url_shortened",
                    name="Shortened URL Detected",
                    category="URL",
                    description="Uses a link shortener that conceals the final destination website.",
                    severity="medium",
                    weight=18,
                    evidence=short_urls[0],
                    matched_phrases=short_urls,
                )
            )
            category_counts["URL"] = category_counts.get("URL", 0) + 1

        if any(u.get("brand_impersonation") for u in urls):
            imp_urls = [u["raw_url"] for u in urls if u.get("brand_impersonation")]
            brands = sorted({b for u in urls for b in u.get("brand_impersonation", [])})
            findings.append(
                IndicatorFinding(
                    id="url_brand_impersonation",
                    name="Potential Lookalike Brand Domain",
                    category="URL",
                    description=f"URL references known brand name(s) ({', '.join(brands[:3])}) outside official domains.",
                    severity="high",
                    weight=22,
                    evidence=imp_urls[0],
                    matched_phrases=imp_urls,
                )
            )
            category_counts["URL"] = category_counts.get("URL", 0) + 1
        elif max_url_score >= 30 and not any(f.category == "URL" for f in findings):
            susp_urls = [u["raw_url"] for u in urls if u.get("risk_score", 0) >= 30]
            findings.append(
                IndicatorFinding(
                    id="url_suspicious_structure",
                    name="Suspicious URL Structure",
                    category="URL",
                    description="Static inspection found suspicious structure, TLD, protocol, or keywords in the URL.",
                    severity="medium",
                    weight=18,
                    evidence=susp_urls[0],
                    matched_phrases=susp_urls,
                )
            )
            category_counts["URL"] = category_counts.get("URL", 0) + 1
        elif url_count > 0 and not any(f.category == "URL" for f in findings):
            findings.append(
                IndicatorFinding(
                    id="url_present",
                    name="External URL Present",
                    category="URL",
                    description="Message contains an external link. Static inspection cannot guarantee destination safety.",
                    severity="low",
                    weight=8,
                    evidence=url_strs[0],
                    matched_phrases=url_strs,
                )
            )
            category_counts["URL"] = category_counts.get("URL", 0) + 1

    # Add informational note if protective OTP wording is present without active solicitation/URL
    otp_context = "none"
    protective_context = False
    if has_otp_mention:
        has_otp_solicitation = any(f.id == "sens_otp_request" for f in findings)
        if has_otp_solicitation:
            otp_context = "solicitation"
        elif has_protective_warning or (has_legit_otp_phrasing and url_count == 0):
            otp_context = "informational_alert"
            protective_context = True
            findings.append(
                IndicatorFinding(
                    id="ctx_otp_informational",
                    name="Informational OTP Context",
                    category="Context",
                    description=(
                        "OTP wording appears in a standard delivery/warning context (e.g., 'do not share') "
                        "with no request to disclose it. Still verify the sender if unexpected."
                    ),
                    severity="info",
                    weight=0,
                    evidence=_extract_snippet(
                        cleaned,
                        OTP_MENTION_RE.search(cleaned).start(),
                        OTP_MENTION_RE.search(cleaned).end(),
                    ),
                    matched_phrases=[],
                )
            )
        else:
            otp_context = "ambiguous"

    # Compute de-duplicated category-capped rule score to avoid double counting
    CATEGORY_CAPS = {
        "Urgency": 22,
        "Account Threat": 32,
        "Sensitive Information Request": 36,
        "Financial Fraud": 32,
        "URL": 34,
        "Context": 0,
    }
    cat_scores: Dict[str, int] = {}
    for f in findings:
        cat_scores[f.category] = cat_scores.get(f.category, 0) + f.weight
    capped_sum = sum(min(score, CATEGORY_CAPS.get(cat, 25)) for cat, score in cat_scores.items())

    risk_categories = [cat for cat in category_counts if cat != "Context"]
    distinct_cats = len(risk_categories)

    # Compound risk bonus when multiple *distinct* threat categories co-occur
    compound_bonus = 0
    if distinct_cats >= 3:
        compound_bonus = 14
    elif distinct_cats == 2:
        # Especially strong pairing: Urgency/Account Threat + Sensitive Request/URL
        if ("Account Threat" in risk_categories or "Urgency" in risk_categories) and (
            "Sensitive Information Request" in risk_categories or "URL" in risk_categories
        ):
            compound_bonus = 8

    # Reduce false-positive score for genuine informational OTP alerts with no URL/threat/solicitation
    raw_rule_score = capped_sum + compound_bonus
    rule_score = raw_rule_score
    if protective_context and distinct_cats == 0:
        rule_score = 0
    elif protective_context and url_count == 0 and distinct_cats == 1 and "Account Threat" not in risk_categories:
        rule_score = max(0, rule_score - 12)

    # Single low/medium keyword safety guard: cap single non-solicitation indicator below Suspicious
    if len([f for f in findings if f.severity != "info"]) == 1:
        sole = next(f for f in findings if f.severity != "info")
        if sole.severity in {"low", "medium"} and rule_score >= 28:
            rule_score = 22

    rule_score = min(100, max(0, rule_score))

    # Deduplicate highlighted phrases (longest first for clean highlighting)
    unique_phrases = sorted(
        {p for p in highlighted_phrases if p and len(p) >= 2},
        key=lambda x: (-len(x), x.lower()),
    )

    return {
        "findings": [f.to_dict() for f in findings],
        "category_counts": category_counts,
        "raw_rule_score": min(100, raw_rule_score),
        "rule_score": rule_score,
        "protective_context": protective_context,
        "otp_context": otp_context,
        "highlighted_phrases": unique_phrases,
        "distinct_risk_categories": distinct_cats,
    }
