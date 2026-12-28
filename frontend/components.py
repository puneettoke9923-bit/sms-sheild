"""Reusable UI components, Plotly charts, and FastAPI client helpers for SMS Shield."""

from __future__ import annotations

import html
import os
import re
from typing import Dict, List, Optional, Tuple

import plotly.graph_objects as go
import requests
import streamlit as st

API_BASE_URL = os.getenv("SMS_SHIELD_API_URL", "http://127.0.0.1:8000").rstrip("/")
REQUEST_TIMEOUT = 15

COLOR_LEGIT = "#10B981"
COLOR_SPAM = "#F59E0B"
COLOR_PHISH = "#EF4444"
COLOR_CYAN = "#00D4FF"
COLOR_BLUE = "#2563EB"
COLOR_TEXT = "#E2E8F0"
COLOR_MUTED = "#94A3B8"
COLOR_GRID = "rgba(148, 163, 184, 0.14)"


# ---------------------------------------------------------------------------
# FastAPI Client Helpers
# ---------------------------------------------------------------------------

def api_get(path: str, params: Optional[dict] = None) -> Tuple[Optional[dict], Optional[str]]:
    """Perform a GET request against the FastAPI backend with clear error handling."""
    try:
        resp = requests.get(f"{API_BASE_URL}{path}", params=params, timeout=REQUEST_TIMEOUT)
        if resp.status_code >= 400:
            try:
                detail = resp.json().get("detail", resp.text)
            except Exception:
                detail = resp.text
            return None, f"API Error ({resp.status_code}): {detail}"
        return resp.json(), None
    except requests.exceptions.ConnectionError:
        return None, f"Cannot connect to SMS Shield backend at {API_BASE_URL}. Ensure FastAPI is running."
    except requests.exceptions.Timeout:
        return None, "Request to SMS Shield backend timed out."
    except Exception as exc:
        return None, f"Unexpected API error: {exc}"


def api_post(path: str, json_payload: dict) -> Tuple[Optional[dict], Optional[str]]:
    """Perform a POST request against the FastAPI backend with clear error handling."""
    try:
        resp = requests.post(f"{API_BASE_URL}{path}", json=json_payload, timeout=REQUEST_TIMEOUT)
        if resp.status_code >= 400:
            try:
                detail = resp.json().get("detail", resp.text)
            except Exception:
                detail = resp.text
            return None, f"{detail}"
        return resp.json(), None
    except requests.exceptions.ConnectionError:
        return None, f"Cannot connect to SMS Shield backend at {API_BASE_URL}. Start it with 'uvicorn backend.main:app --reload' or 'python run.py'."
    except requests.exceptions.Timeout:
        return None, "Analysis request timed out."
    except Exception as exc:
        return None, f"Unexpected API error: {exc}"


def api_delete(path: str) -> Tuple[Optional[dict], Optional[str]]:
    """Perform a DELETE request against the FastAPI backend."""
    try:
        resp = requests.delete(f"{API_BASE_URL}{path}", timeout=REQUEST_TIMEOUT)
        if resp.status_code >= 400:
            try:
                detail = resp.json().get("detail", resp.text)
            except Exception:
                detail = resp.text
            return None, f"{detail}"
        return resp.json(), None
    except requests.exceptions.ConnectionError:
        return None, f"Cannot connect to SMS Shield backend at {API_BASE_URL}."
    except Exception as exc:
        return None, f"Unexpected API error: {exc}"


def api_download_pdf(scan_id: int) -> Tuple[Optional[bytes], Optional[str]]:
    """Download a ReportLab PDF report from the FastAPI backend."""
    try:
        resp = requests.get(f"{API_BASE_URL}/api/history/{scan_id}/report", timeout=25)
        if resp.status_code >= 400:
            try:
                detail = resp.json().get("detail", resp.text)
            except Exception:
                detail = resp.text
            return None, f"Could not generate PDF report: {detail}"
        return resp.content, None
    except requests.exceptions.ConnectionError:
        return None, f"Cannot connect to backend at {API_BASE_URL} to generate PDF report."
    except Exception as exc:
        return None, f"PDF download error: {exc}"


# ---------------------------------------------------------------------------
# HTML Rendering Helpers (Strictly Escaped)
# ---------------------------------------------------------------------------

def render_hero(title: str, subtitle: str, icon: str = "🛡️") -> None:
    st.markdown(
        f"""
        <div class="hero-header">
            <h1 class="hero-title">{html.escape(icon)} {html.escape(title)}</h1>
            <p class="hero-sub">{html.escape(subtitle)}</p>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_kpi_card(label: str, value: str, note: str = "", accent_color: str = COLOR_CYAN) -> None:
    st.markdown(
        f"""
        <div class="kpi-card" style="border-top: 3px solid {accent_color};">
            <div class="kpi-label">{html.escape(label)}</div>
            <div class="kpi-value" style="color: {accent_color};">{html.escape(value)}</div>
            <div class="kpi-note">{html.escape(note)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def badge_html(classification: str, large: bool = False) -> str:
    cls_low = classification.lower()
    if cls_low == "phishing":
        style_cls = "badge-phishing"
        icon = "🚨"
    elif cls_low == "spam":
        style_cls = "badge-spam"
        icon = "⚠️"
    elif cls_low == "legitimate":
        style_cls = "badge-legit"
        icon = "✅"
    else:
        style_cls = "badge-info"
        icon = "ℹ️"
    lg = " badge-lg" if large else ""
    return f'<span class="badge {style_cls}{lg}">{icon} {html.escape(classification)}</span>'


def severity_badge_html(severity: str) -> str:
    sev = severity.lower()
    if sev == "high":
        cls = "badge-phishing"
    elif sev == "medium":
        cls = "badge-spam"
    elif sev == "low":
        cls = "badge-info"
    else:
        cls = "badge-legit"
    return f'<span class="badge {cls}">{html.escape(sev.upper())}</span>'


def highlight_suspicious_phrases(text: str, phrases: List[str]) -> str:
    """
    Safely highlight suspicious phrases inside an SMS message.
    All raw SMS text is HTML-escaped BEFORE injecting <mark> spans to prevent XSS.
    """
    if not text:
        return ""
    valid_phrases = sorted({p.strip() for p in phrases if p and len(p.strip()) >= 2}, key=len, reverse=True)
    if not valid_phrases:
        return html.escape(text)

    pattern = re.compile("(" + "|".join(re.escape(p) for p in valid_phrases) + ")", re.IGNORECASE)
    parts: List[str] = []
    last_idx = 0
    for match in pattern.finditer(text):
        start, end = match.span()
        parts.append(html.escape(text[last_idx:start]))
        parts.append(f'<span class="hl-phrase">{html.escape(text[start:end])}</span>')
        last_idx = end
    parts.append(html.escape(text[last_idx:]))
    return "".join(parts)


# ---------------------------------------------------------------------------
# Plotly Interactive Charts (Dark Navy Cybersecurity Theme)
# ---------------------------------------------------------------------------

def _apply_dark_layout(fig: go.Figure, height: int = 320, title: str = "") -> go.Figure:
    fig.update_layout(
        height=height,
        title=dict(text=title, font=dict(size=14, color=COLOR_TEXT), x=0.02, y=0.96) if title else None,
        paper_bgcolor="rgba(17, 28, 51, 0.72)",
        plot_bgcolor="rgba(0, 0, 0, 0)",
        font=dict(family="Inter, sans-serif", color=COLOR_TEXT, size=12),
        margin=dict(l=28, r=24, t=48 if title else 24, b=34),
        legend=dict(
            bgcolor="rgba(0,0,0,0)",
            font=dict(color=COLOR_TEXT, size=11),
            orientation="h",
            yanchor="bottom",
            y=-0.22,
            xanchor="center",
            x=0.5,
        ),
    )
    return fig


def chart_risk_gauge(risk_score: int, risk_level: str) -> go.Figure:
    """Large risk score radial gauge (0-100)."""
    if risk_score >= 60:
        bar_color = COLOR_PHISH
    elif risk_score >= 30:
        bar_color = COLOR_SPAM
    else:
        bar_color = COLOR_LEGIT

    fig = go.Figure(
        go.Indicator(
            mode="gauge+number",
            value=risk_score,
            number=dict(suffix="/100", font=dict(size=34, color=bar_color, family="Inter, sans-serif")),
            title=dict(text=f"Risk Level: {risk_level}", font=dict(size=14, color=COLOR_TEXT)),
            gauge=dict(
                axis=dict(range=[0, 100], tickwidth=1, tickcolor=COLOR_MUTED, tickfont=dict(color=COLOR_MUTED)),
                bar=dict(color=bar_color, thickness=0.30),
                bgcolor="rgba(10, 19, 36, 0.9)",
                borderwidth=1,
                bordercolor="rgba(56, 189, 248, 0.25)",
                steps=[
                    dict(range=[0, 29.5], color="rgba(16, 185, 129, 0.16)"),
                    dict(range=[29.5, 59.5], color="rgba(245, 158, 11, 0.16)"),
                    dict(range=[59.5, 100], color="rgba(239, 68, 68, 0.18)"),
                ],
                threshold=dict(
                    line=dict(color=COLOR_CYAN, width=3),
                    thickness=0.78,
                    value=risk_score,
                ),
            ),
        )
    )
    fig.update_layout(
        height=260,
        paper_bgcolor="rgba(0,0,0,0)",
        font=dict(color=COLOR_TEXT),
        margin=dict(l=22, r=22, t=42, b=10),
    )
    return fig


def chart_ml_probabilities(probabilities: Dict[str, float]) -> go.Figure:
    """Horizontal bar chart of ML class probabilities."""
    labels = list(probabilities.keys())
    values = [round(v * 100, 2) for v in probabilities.values()]
    color_map = {"Legitimate": COLOR_LEGIT, "Spam": COLOR_SPAM, "Phishing": COLOR_PHISH}
    bar_colors = [color_map.get(lbl, COLOR_CYAN) for lbl in labels]

    fig = go.Figure(
        go.Bar(
            x=values,
            y=labels,
            orientation="h",
            marker=dict(color=bar_colors, line=dict(width=0)),
            text=[f"{v:.1f}%" for v in values],
            textposition="outside",
            textfont=dict(color=COLOR_TEXT, size=12),
        )
    )
    fig.update_xaxes(range=[0, 118], gridcolor=COLOR_GRID, title="Probability (%)")
    fig.update_yaxes(showgrid=False)
    return _apply_dark_layout(fig, height=220, title="ML Class Probabilities (TF-IDF + LogReg)")


def chart_classification_pie(dist: Dict[str, int]) -> go.Figure:
    """Donut chart of SMS classification distribution."""
    labels = ["Legitimate", "Spam", "Phishing"]
    values = [dist.get(k, 0) for k in labels]
    colors = [COLOR_LEGIT, COLOR_SPAM, COLOR_PHISH]

    fig = go.Figure(
        go.Pie(
            labels=labels,
            values=values,
            hole=0.58,
            marker=dict(colors=colors, line=dict(color="#060B16", width=2)),
            textinfo="label+percent",
            textfont=dict(color="#F8FAFC", size=12),
            hovertemplate="<b>%{label}</b><br>Count: %{value}<br>Share: %{percent}<extra></extra>",
        )
    )
    return _apply_dark_layout(fig, height=320, title="Classification Distribution")


def chart_risk_distribution(risk_scores: List[int]) -> go.Figure:
    """Histogram of risk scores across analyzed SMS messages."""
    fig = go.Figure(
        go.Histogram(
            x=risk_scores,
            xbins=dict(start=0, end=100, size=10),
            marker=dict(
                color=COLOR_CYAN,
                line=dict(color="#060B16", width=1.2),
                opacity=0.88,
            ),
            hovertemplate="Risk Score %{x}: %{y} SMS<extra></extra>",
        )
    )
    fig.add_vrect(x0=0, x1=29.5, fillcolor="rgba(16,185,129,0.07)", line_width=0, annotation_text="Low", annotation_position="top left", annotation_font_color=COLOR_LEGIT)
    fig.add_vrect(x0=29.5, x1=59.5, fillcolor="rgba(245,158,11,0.07)", line_width=0, annotation_text="Suspicious", annotation_position="top left", annotation_font_color=COLOR_SPAM)
    fig.add_vrect(x0=59.5, x1=100, fillcolor="rgba(239,68,68,0.07)", line_width=0, annotation_text="High", annotation_position="top left", annotation_font_color=COLOR_PHISH)
    fig.update_xaxes(range=[0, 100], gridcolor=COLOR_GRID, title="Risk Score (0–100)")
    fig.update_yaxes(gridcolor=COLOR_GRID, title="Number of SMS", dtick=1)
    return _apply_dark_layout(fig, height=320, title="Risk Score Distribution")


def chart_daily_activity(daily: List[dict]) -> go.Figure:
    """Daily SMS analysis timeline chart."""
    dates = [d["date"] for d in daily]
    totals = [d["total"] for d in daily]
    phish = [d["phishing"] for d in daily]
    spam = [d["spam"] for d in daily]

    fig = go.Figure()
    fig.add_trace(
        go.Scatter(
            x=dates, y=totals, name="Total Analysed",
            mode="lines+markers",
            line=dict(color=COLOR_CYAN, width=2.8),
            marker=dict(size=7, color=COLOR_CYAN),
            fill="tozeroy",
            fillcolor="rgba(0, 212, 255, 0.10)",
        )
    )
    fig.add_trace(
        go.Scatter(
            x=dates, y=phish, name="Phishing",
            mode="lines+markers",
            line=dict(color=COLOR_PHISH, width=2),
            marker=dict(size=6),
        )
    )
    fig.add_trace(
        go.Scatter(
            x=dates, y=spam, name="Spam",
            mode="lines+markers",
            line=dict(color=COLOR_SPAM, width=2, dash="dot"),
            marker=dict(size=6),
        )
    )
    fig.update_xaxes(gridcolor=COLOR_GRID, title="Date")
    fig.update_yaxes(gridcolor=COLOR_GRID, title="Messages", dtick=1)
    return _apply_dark_layout(fig, height=320, title="Daily SMS Analysis Trend")


def chart_legit_vs_suspicious(legit_count: int, spam_count: int, phishing_count: int) -> go.Figure:
    """Bar chart comparing Legitimate vs Suspicious (Spam + Phishing) SMS counts."""
    suspicious_total = spam_count + phishing_count
    fig = go.Figure(
        go.Bar(
            x=["Legitimate", "Suspicious (Total)", "Spam", "Phishing"],
            y=[legit_count, suspicious_total, spam_count, phishing_count],
            marker=dict(color=[COLOR_LEGIT, "#38BDF8", COLOR_SPAM, COLOR_PHISH]),
            text=[str(legit_count), str(suspicious_total), str(spam_count), str(phishing_count)],
            textposition="outside",
            textfont=dict(color=COLOR_TEXT, size=12),
        )
    )
    fig.update_xaxes(showgrid=False)
    fig.update_yaxes(gridcolor=COLOR_GRID, title="Count", dtick=1)
    return _apply_dark_layout(fig, height=320, title="Legitimate vs Suspicious SMS Comparison")


def render_analysis_result(result: dict) -> None:
    """Render the full professional analysis result screen for an SMS scan."""
    scan_id = result.get("id", "—")
    classification = result.get("classification", "Unknown")
    risk_score = int(result.get("risk_score", 0))
    risk_level = result.get("risk_level", "Unknown")
    ml_pred = result.get("ml_prediction") or {}
    rule_findings = result.get("rule_findings") or []
    url_analysis = result.get("url_analysis") or {}
    urls = url_analysis.get("urls") or []
    highlighted_phrases = result.get("highlighted_phrases") or []
    explanation = result.get("explanation", "")
    recommendations = result.get("recommendations") or []
    disclaimers = result.get("disclaimers") or []
    formula = result.get("formula_breakdown") or {}

    st.markdown("---")
    st.markdown(f"### 📊 Analysis Result — Record `#{scan_id}`")

    if result.get("warning"):
        st.warning(f"⚠️ Model Warning: {result['warning']}")

    top_left, top_mid, top_right = st.columns([1.25, 1.15, 1.35])
    with top_left:
        st.plotly_chart(chart_risk_gauge(risk_score, risk_level), use_container_width=True)

    with top_mid:
        ml_label = ml_pred.get("predicted_class", "Unavailable")
        ml_conf = float(ml_pred.get("confidence", 0.0)) * 100
        ts = str(result.get("timestamp", "")).replace("T", " ")[:19]
        st.markdown(
            f"""
            <div class="cyber-card" style="height: 248px; display: flex; flex-direction: column; justify-content: center;">
                <div class="kpi-label">Final Classification</div>
                <div style="margin-bottom: 1rem;">{badge_html(classification, large=True)}</div>
                <div class="kpi-label">ML Model Prediction</div>
                <div style="font-size: 1.15rem; font-weight: 700; color: #F1F5F9;">
                    {html.escape(ml_label)}
                    <span style="color:#38BDF8; font-size:0.9rem;">({ml_conf:.1f}% conf.)</span>
                </div>
                <div style="margin-top: 0.9rem; font-size: 0.78rem; color: #64748B;">
                    Rule Score: <b style="color:#CBD5E1;">{result.get('rule_score', 0)}/100</b> &nbsp;•&nbsp;
                    URLs Found: <b style="color:#CBD5E1;">{len(urls)}</b><br/>
                    Analysed: {html.escape(ts)} UTC
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with top_right:
        probs = ml_pred.get("probabilities") or {}
        if probs:
            st.plotly_chart(chart_ml_probabilities(probs), use_container_width=True)
        else:
            st.markdown(
                """
                <div class="cyber-card" style="height:248px; display:flex; align-items:center; justify-content:center; text-align:center;">
                    <div>
                        <div style="font-size:1.5rem;">🤖</div>
                        <div style="color:#94A3B8; font-size:0.88rem; margin-top:0.4rem;">
                            ML probability breakdown unavailable.<br/>Rule-based fallback active.
                        </div>
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    # Highlighted SMS Message
    st.markdown('<div class="cyber-card-title">🔍 Submitted SMS with Suspicious Phrases Highlighted</div>', unsafe_allow_html=True)
    hl_html = highlight_suspicious_phrases(result.get("message", result.get("sms_message", "")), highlighted_phrases)
    st.markdown(f'<div class="sms-highlight-box">{hl_html}</div>', unsafe_allow_html=True)

    # Detailed Explanation + Hybrid Formula Breakdown
    st.markdown("")
    exp_col, pdf_col = st.columns([3.2, 1.0])
    with exp_col:
        st.markdown(
            f"""
            <div class="cyber-card">
                <div class="cyber-card-title">🧠 Detailed Assessment Explanation</div>
                <p style="color:#CBD5E1; font-size:0.92rem; line-height:1.6; margin:0;">
                    {html.escape(explanation)}
                </p>
                <div style="margin-top:0.65rem; font-size:0.79rem; color:#94A3B8; font-family:'JetBrains Mono', monospace;">
                    Hybrid Formula: {formula.get('ml_weight', 0.5)} × ML_Risk({formula.get('ml_risk', 0)})
                    + {formula.get('rule_weight', 0.5)} × Rule_Score({formula.get('rule_score', 0)})
                    + URL_Residual({formula.get('url_residual_boost', 0)}) = <b style="color:#00D4FF;">{risk_score}/100</b>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with pdf_col:
        if isinstance(scan_id, int):
            pdf_key = f"pdf_bytes_{scan_id}"
            if pdf_key not in st.session_state:
                if st.button("📄 Prepare PDF Report", key=f"prep_pdf_{scan_id}", use_container_width=True, type="primary"):
                    pdf_data, pdf_err = api_download_pdf(scan_id)
                    if pdf_err:
                        st.error(pdf_err)
                    elif pdf_data:
                        st.session_state[pdf_key] = pdf_data
                        st.rerun()
            else:
                st.download_button(
                    label="⬇️ Download PDF Report",
                    data=st.session_state[pdf_key],
                    file_name=f"sms_shield_report_{scan_id}.pdf",
                    mime="application/pdf",
                    use_container_width=True,
                    type="primary",
                    key=f"dl_pdf_{scan_id}",
                )

    # Rule-based findings & URL analysis side-by-side
    left_det, right_det = st.columns([1.15, 1.0])
    with left_det:
        st.markdown('<div class="cyber-card-title">🚨 Rule-Based Detection Findings</div>', unsafe_allow_html=True)
        if rule_findings:
            for rf in rule_findings:
                sev = str(rf.get("severity", "low")).lower()
                st.markdown(
                    f"""
                    <div class="finding-card {sev}">
                        <div class="finding-header">
                            <span class="finding-title">{html.escape(str(rf.get('name', '')))}</span>
                            <span>{severity_badge_html(sev)}</span>
                        </div>
                        <div class="finding-desc">
                            <b>{html.escape(str(rf.get('category', '')))}:</b>
                            {html.escape(str(rf.get('description', '')))}
                        </div>
                        <div class="finding-evidence">Evidence: {html.escape(str(rf.get('evidence', '')))}</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
        else:
            st.markdown(
                """
                <div class="finding-card info">
                    <div class="finding-title">No Rule Indicators Triggered</div>
                    <div class="finding-desc">The rule engine did not detect urgency, account threats, credential harvesting, prize lures, or suspicious URL patterns.</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    with right_det:
        st.markdown('<div class="cyber-card-title">🔗 Static URL Analysis</div>', unsafe_allow_html=True)
        if urls:
            for u in urls:
                u_score = int(u.get("risk_score", 0))
                u_cls = "high" if u_score >= 60 else ("medium" if u_score >= 30 else "low")
                tags = []
                if u.get("is_shortened"):
                    tags.append("SHORTENER")
                if u.get("is_ip_host"):
                    tags.append("IP HOST")
                if u.get("has_suspicious_tld"):
                    tags.append("SUSP TLD")
                if u.get("has_punycode"):
                    tags.append("PUNYCODE")
                if u.get("has_at_symbol"):
                    tags.append("@ TRICK")
                if u.get("brand_impersonation"):
                    tags.append("BRAND LOOKALIKE")
                if not u.get("uses_https"):
                    tags.append("NO HTTPS")
                tag_html = " ".join(f'<span class="badge badge-spam" style="font-size:0.65rem;">{html.escape(t)}</span>' for t in tags)
                issues_html = "".join(f"<li>{html.escape(i)}</li>" for i in u.get("issues", []))
                st.markdown(
                    f"""
                    <div class="finding-card {u_cls}">
                        <div class="finding-header">
                            <span class="finding-title" style="font-family:'JetBrains Mono',monospace;font-size:0.82rem;word-break:break-all;">
                                {html.escape(str(u.get('raw_url', '')))}
                            </span>
                            <span class="badge {'badge-phishing' if u_score >= 60 else ('badge-spam' if u_score >= 30 else 'badge-legit')}">{u_score}/100</span>
                        </div>
                        <div class="finding-desc">
                            Scheme: <code>{html.escape(str(u.get('scheme', '')))}</code> &nbsp;•&nbsp;
                            Host: <code>{html.escape(str(u.get('hostname', '')))}</code>
                        </div>
                        <div style="margin-bottom:0.35rem;">{tag_html}</div>
                        <ul style="margin:0.2rem 0 0 1.1rem; padding:0; color:#CBD5E1; font-size:0.81rem;">
                            {issues_html}
                        </ul>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
        else:
            st.markdown(
                """
                <div class="finding-card info">
                    <div class="finding-title">No URLs Extracted</div>
                    <div class="finding-desc">No web links were detected in this message.</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

        # ML top contributing features
        top_feats = ml_pred.get("top_features") or []
        if top_feats:
            feat_pills = " ".join(
                f'<span class="finding-evidence" style="margin:2px;">{html.escape(f["term"])} (+{f["contribution"]:.2f})</span>'
                for f in top_feats[:6]
            )
            st.markdown(
                f"""
                <div class="cyber-card" style="margin-top:0.75rem;">
                    <div class="cyber-card-title" style="font-size:0.88rem;">🧬 Top ML Lexical Signals ({html.escape(str(ml_pred.get('predicted_class', '')))})</div>
                    <div>{feat_pills}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    # Recommendations
    if recommendations:
        rec_items = "".join(f"<li style='margin-bottom:0.3rem;'>{html.escape(r)}</li>" for r in recommendations)
        st.markdown(
            f"""
            <div class="cyber-card">
                <div class="cyber-card-title">🛡️ Recommended Safety Actions</div>
                <ul style="color:#E2E8F0; font-size:0.9rem; margin:0.2rem 0 0 1.2rem; padding:0;">
                    {rec_items}
                </ul>
            </div>
            """,
            unsafe_allow_html=True,
        )

    # Disclaimers
    if disclaimers:
        disc_html = "<br/>".join(html.escape(d) for d in disclaimers)
        st.markdown(f'<div class="disclaimer-box">ℹ️ {disc_html}</div>', unsafe_allow_html=True)
