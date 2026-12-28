"""Text preprocessing utilities for SMS Shield."""

from __future__ import annotations

import re
import unicodedata
from typing import List

# Pattern for extracting URLs safely without executing them
URL_REGEX = re.compile(
    r"(?i)\b(?:https?://|www\.)[^\s<>\"'\]\)]+"
    r"|\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|net|org|info|biz|xyz|top|tk|ml|ga|cf|gq|ly|gl|co|in|uk|us|io|me|cc|tv|ws|ru|cn|pw|site|online|club|vip|link|click|live|app|shop|support|security|verify|bank|pay|update|icu|buzz|rest|cyou|cfd|sbs|work|pro|loan|win|bid|stream|download)"
    r"(?::\d{2,5})?(?:/[^\s<>\"'\]\)]*)?"
)

# Common currency symbol mapping for ML feature preservation
CURRENCY_TOKENS = {
    "£": " currency_gbp ",
    "$": " currency_usd ",
    "€": " currency_eur ",
    "₹": " currency_inr ",
    "rs.": " currency_inr ",
    "rs ": " currency_inr ",
}

ZERO_WIDTH_CHARS = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff]")
WHITESPACE_RE = re.compile(r"\s+")
PHONE_RE = re.compile(r"(?<!\w)(?:\+?\d[\d\s\-()]{6,}\d)(?!\w)")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
OTP_CODE_RE = re.compile(r"\b\d{4,8}\b")
NON_ALNUM_RE = re.compile(r"[^a-z0-9_\s]")


def normalize_unicode(text: str) -> str:
    """Normalize unicode characters and remove zero-width obfuscation chars."""
    if not isinstance(text, str):
        return ""
    cleaned = unicodedata.normalize("NFKC", text)
    cleaned = ZERO_WIDTH_CHARS.sub("", cleaned)
    return cleaned


def clean_raw_sms(text: str) -> str:
    """Normalize whitespace while preserving original casing and punctuation for rule analysis."""
    normalized = normalize_unicode(text)
    normalized = normalized.replace("\r\n", "\n").replace("\r", "\n")
    return normalized.strip()


def extract_raw_urls(text: str) -> List[str]:
    """Extract unique URL-like strings from SMS text preserving order (static only)."""
    cleaned = normalize_unicode(text)
    seen = set()
    urls: List[str] = []
    for match in URL_REGEX.finditer(cleaned):
        candidate = match.group(0).rstrip(".,;:!?)']\"")
        # Avoid matching email domains accidentally
        start = match.start()
        if start > 0 and cleaned[start - 1] == "@":
            continue
        # Avoid matching bare numeric decimals like "10.00" (already prevented by TLD regex)
        # Skip short uppercase abbreviations like "Rs.500"
        if candidate.lower() in seen:
            continue
        seen.add(candidate.lower())
        urls.append(candidate)
    return urls


def preprocess_for_ml(text: str) -> str:
    """
    Preprocess SMS text for TF-IDF vectorization.
    Replaces URLs, emails, phone numbers, currency symbols, and numeric codes
    with semantic placeholder tokens to help Logistic Regression generalize
    without memorizing specific URLs or numbers.
    """
    if not isinstance(text, str) or not text.strip():
        return ""

    t = normalize_unicode(text).lower()

    # Replace URLs first
    t = URL_REGEX.sub(" urltoken ", t)
    # Replace emails
    t = EMAIL_RE.sub(" emailtoken ", t)
    # Replace currency symbols
    for sym, token in CURRENCY_TOKENS.items():
        t = t.replace(sym, token)
    # Replace phone numbers
    t = PHONE_RE.sub(" phonetoken ", t)
    # Replace standalone 4-8 digit codes (OTPs, PINs, prize amounts)
    t = OTP_CODE_RE.sub(" numcode ", t)
    # Replace remaining punctuation with spaces
    t = NON_ALNUM_RE.sub(" ", t)
    # Collapse whitespace
    t = WHITESPACE_RE.sub(" ", t).strip()
    return t


def get_text_stats(text: str) -> dict:
    """Compute basic lexical statistics for an SMS message."""
    cleaned = clean_raw_sms(text)
    words = cleaned.split()
    alpha_chars = [c for c in cleaned if c.isalpha()]
    upper_chars = [c for c in alpha_chars if c.isupper()]
    upper_ratio = (len(upper_chars) / len(alpha_chars)) if alpha_chars else 0.0
    return {
        "char_count": len(cleaned),
        "word_count": len(words),
        "digit_count": sum(1 for c in cleaned if c.isdigit()),
        "exclamation_count": cleaned.count("!"),
        "uppercase_ratio": round(upper_ratio, 3),
        "has_currency_symbol": any(sym in cleaned.lower() for sym in ("£", "$", "€", "₹", "rs.", "inr", "usd")),
    }
