"""Static-only URL extractor and heuristic analyzer for SMS Shield.

IMPORTANT SECURITY NOTE:
This module performs STATIC inspection only. It NEVER connects to, fetches,
resolves DNS for, executes, or follows any URL extracted from an SMS message.
Static analysis cannot guarantee that a destination URL is safe or malicious.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import asdict, dataclass, field
from typing import List
from urllib.parse import urlparse

from detection.preprocessing import extract_raw_urls

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "adf.ly", "bit.do", "mcaf.ee", "su.pr", "tiny.cc", "lnkd.in", "db.tt",
    "qr.ae", "cur.lv", "ity.im", "q.gs", "po.st", "bc.vc", "twitthis.com",
    "u.to", "j.mp", "buzurl.com", "cutt.us", "u.bb", "yourls.org", "x.co",
    "prettylinkpro.com", "scrnch.me", "filoops.info", "vzturl.com", "qr.net",
    "1url.com", "tweez.me", "v.gd", "tr.im", "link.zip.net", "rb.gy",
    "cutt.ly", "shorturl.at", "t.ly", "s.id", "rebrand.ly", "bl.ink",
    "tiny.one", "shrtco.de", "clck.ru", "dub.sh", "short.io", "urlz.fr",
}

SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "icu", "buzz", "rest",
    "cyou", "cfd", "sbs", "click", "link", "vip", "loan", "win", "bid",
    "work", "download", "stream", "pw", "zip", "mov", "support",
}

SUSPICIOUS_KEYWORDS = [
    "login", "log-in", "signin", "sign-in", "verify", "verification", "kyc",
    "update", "secure", "security", "account", "bank", "banking", "wallet",
    "confirm", "suspend", "suspended", "blocked", "unlock", "recover",
    "password", "otp", "pin", "refund", "claim", "prize", "reward", "gift",
    "bonus", "free", "payment", "invoice", "parcel", "delivery", "customs",
    "track", "tax", "pan", "aadhaar", "credit", "debit", "alert", "helpdesk",
    "support", "portal", "webscr", "ebayisapi", "auth",
]

HIGH_TARGET_BRANDS = [
    "sbi", "hdfc", "icici", "axis", "kotak", "pnb", "canara", "paytm",
    "phonepe", "gpay", "googlepay", "upi", "amazon", "flipkart", "fedex",
    "dhl", "usps", "ups", "indiapost", "paypal", "apple", "icloud",
    "microsoft", "netflix", "whatsapp", "instagram", "facebook", "chase",
    "wellsfargo", "citibank", "hsbc", "barclays", "lloyds", "natwest", "irs",
]

OFFICIAL_DOMAIN_ROOTS = {
    "sbi.co.in", "onlinesbi.sbi", "hdfcbank.com", "icicibank.com",
    "axisbank.com", "kotak.com", "pnbindia.in", "canarabank.com",
    "paytm.com", "phonepe.com", "pay.google.com", "google.com",
    "amazon.com", "amazon.in", "flipkart.com", "fedex.com", "dhl.com",
    "usps.com", "ups.com", "indiapost.gov.in", "paypal.com", "apple.com",
    "icloud.com", "microsoft.com", "netflix.com", "whatsapp.com",
    "instagram.com", "facebook.com", "chase.com", "wellsfargo.com",
    "citi.com", "hsbc.com", "barclays.co.uk", "lloydsbank.com",
    "natwest.com", "irs.gov", "gov.in", "gov.uk",
}

STATIC_URL_DISCLAIMER = (
    "Static URL inspection only: SMS Shield never visits, resolves, or executes links. "
    "A low-risk static check cannot guarantee that a destination website is safe."
)


@dataclass
class URLFinding:
    raw_url: str
    normalized_url: str
    scheme: str
    hostname: str
    path: str
    is_shortened: bool = False
    is_ip_host: bool = False
    uses_https: bool = False
    has_suspicious_tld: bool = False
    has_suspicious_structure: bool = False
    has_at_symbol: bool = False
    has_punycode: bool = False
    subdomain_count: int = 0
    suspicious_keywords: List[str] = field(default_factory=list)
    brand_impersonation: List[str] = field(default_factory=list)
    issues: List[str] = field(default_factory=list)
    risk_score: int = 0
    risk_level: str = "Low"

    def to_dict(self) -> dict:
        return asdict(self)


def _is_ip_address(hostname: str) -> bool:
    """Return True if hostname is an IPv4 or IPv6 literal address."""
    host = hostname.strip("[]")
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    # Check integer/hex/octal obfuscated IPv4 like http://2130706433 or 0x7f.0.0.1
    if re.fullmatch(r"0x[0-9a-fA-F]+|\d{8,10}", host):
        return True
    return False


def _get_registrable_root(hostname: str) -> str:
    """Approximate registrable domain root (e.g. sub.example.co.in -> example.co.in)."""
    parts = [p for p in hostname.lower().split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    if len(parts[-1]) == 2 and parts[-2] in {"co", "gov", "ac", "org", "net", "edu"} and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def analyze_url(raw_url: str) -> URLFinding:
    """Perform static lexical and structural inspection on a single URL string."""
    has_explicit_scheme = bool(re.match(r"(?i)^[a-z][a-z0-9+.-]*://", raw_url))
    normalized = raw_url if has_explicit_scheme else f"http://{raw_url}"
    parsed = urlparse(normalized)

    scheme = parsed.scheme.lower() if has_explicit_scheme else "unspecified"
    hostname = (parsed.hostname or "").lower().rstrip(".")
    path = parsed.path or ""
    query = parsed.query or ""
    full_lower = f"{hostname}{path}?{query}".lower()

    issues: List[str] = []
    score = 0

    uses_https = scheme == "https"
    if scheme == "http":
        issues.append("Uses unencrypted HTTP instead of HTTPS.")
        score += 12
    elif scheme == "unspecified":
        issues.append("URL omits an explicit protocol scheme (http/https).")
        score += 8

    # Check @ symbol trick (browser ignores everything before @)
    has_at_symbol = "@" in parsed.netloc
    if has_at_symbol:
        issues.append("Contains '@' in URL authority, which can mask the real destination host.")
        score += 35

    # Check IP address host
    is_ip_host = _is_ip_address(hostname)
    if is_ip_host:
        issues.append("Uses a raw IP address instead of a registered domain name.")
        score += 40

    # Check non-standard port
    if parsed.port and parsed.port not in {80, 443}:
        issues.append(f"Uses a non-standard port ({parsed.port}).")
        score += 18

    # Check URL shortener
    root_domain = _get_registrable_root(hostname)
    is_shortened = hostname in URL_SHORTENERS or root_domain in URL_SHORTENERS
    if is_shortened:
        issues.append("Uses a URL shortening service that hides the true destination.")
        score += 28

    # Check punycode / IDN homograph risk
    has_punycode = "xn--" in hostname
    if has_punycode:
        issues.append("Contains punycode ('xn--'), which may indicate a lookalike/homograph domain.")
        score += 30

    # Check suspicious TLD
    tld = hostname.rsplit(".", 1)[-1] if "." in hostname else ""
    has_suspicious_tld = tld in SUSPICIOUS_TLDS and not is_ip_host
    if has_suspicious_tld:
        issues.append(f"Uses a high-abuse top-level domain ('.{tld}').")
        score += 18

    # Check unusual hostname structure
    parts = [p for p in hostname.split(".") if p]
    subdomain_count = max(0, len(parts) - 2)
    hyphen_count = hostname.count("-")
    has_suspicious_structure = False

    if subdomain_count >= 3 and not is_ip_host:
        has_suspicious_structure = True
        issues.append(f"Excessive subdomains ({subdomain_count}) often used to disguise malicious hosts.")
        score += 20
    if hyphen_count >= 2:
        has_suspicious_structure = True
        issues.append(f"Multiple hyphens ({hyphen_count}) in hostname, common in lookalike domains.")
        score += 14
    if len(hostname) > 40:
        has_suspicious_structure = True
        issues.append("Unusually long hostname.")
        score += 12
    if len(raw_url) > 100:
        has_suspicious_structure = True
        issues.append("Unusually long URL string.")
        score += 8

    # Check suspicious keywords inside URL
    found_keywords = sorted({kw for kw in SUSPICIOUS_KEYWORDS if re.search(rf"(?<![a-z0-9]){re.escape(kw)}(?![a-z0-9])", full_lower) or kw in hostname})
    if found_keywords:
        shown = ", ".join(found_keywords[:5])
        issues.append(f"Contains suspicious URL keyword(s): {shown}.")
        score += min(26, 10 + (len(found_keywords) - 1) * 5)

    # Check possible brand impersonation
    brand_hits: List[str] = []
    if root_domain not in OFFICIAL_DOMAIN_ROOTS and not is_shortened and not is_ip_host:
        for brand in HIGH_TARGET_BRANDS:
            if brand in hostname:
                # Guard against very short brand tokens matching unrelated words like "ups" in "groups" or "irs" in "first"
                if len(brand) <= 4 and not re.search(rf"(?:^|[^a-z]){re.escape(brand)}(?:$|[^a-z])", hostname):
                    continue
                brand_hits.append(brand)
    if brand_hits:
        issues.append(
            f"Mentions well-known brand/service ({', '.join(brand_hits[:3])}) outside its known official domain."
        )
        score += 25

    # Check numeric-heavy hostname
    digit_ratio = sum(c.isdigit() for c in hostname) / len(hostname) if hostname else 0.0
    if not is_ip_host and digit_ratio >= 0.3 and len(hostname) >= 8:
        has_suspicious_structure = True
        issues.append("Hostname contains an unusually high proportion of digits.")
        score += 14

    final_score = min(100, score)
    if final_score >= 60:
        risk_level = "High"
    elif final_score >= 30:
        risk_level = "Suspicious"
    else:
        risk_level = "Low"

    if not issues:
        issues.append("No major static structural anomalies detected; destination safety is still unverified.")

    return URLFinding(
        raw_url=raw_url,
        normalized_url=normalized,
        scheme=scheme,
        hostname=hostname or "unknown",
        path=path,
        is_shortened=is_shortened,
        is_ip_host=is_ip_host,
        uses_https=uses_https,
        has_suspicious_tld=has_suspicious_tld,
        has_suspicious_structure=has_suspicious_structure,
        has_at_symbol=has_at_symbol,
        has_punycode=has_punycode,
        subdomain_count=subdomain_count,
        suspicious_keywords=found_keywords,
        brand_impersonation=brand_hits,
        issues=issues,
        risk_score=final_score,
        risk_level=risk_level,
    )


def analyze_urls_in_text(text: str) -> dict:
    """Extract and statically inspect all URLs in an SMS message."""
    raw_urls = extract_raw_urls(text)
    findings = [analyze_url(u) for u in raw_urls]
    max_score = max((f.risk_score for f in findings), default=0)
    return {
        "count": len(findings),
        "urls": [f.to_dict() for f in findings],
        "max_url_risk_score": max_score,
        "has_shortened_url": any(f.is_shortened for f in findings),
        "has_ip_url": any(f.is_ip_host for f in findings),
        "has_suspicious_url": any(f.risk_score >= 30 for f in findings),
        "disclaimer": STATIC_URL_DISCLAIMER,
    }
