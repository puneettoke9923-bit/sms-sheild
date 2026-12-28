"""Professional PDF report generator using ReportLab for SMS Shield."""

from __future__ import annotations

import io
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import (
    HRFlowable,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from backend.config import APP_NAME, APP_SUBTITLE, REPORTS_DIR

# Cybersecurity palette matching the Streamlit dashboard
NAVY = colors.HexColor("#0B1221")
SLATE = colors.HexColor("#162238")
CYAN = colors.HexColor("#00D4FF")
BLUE = colors.HexColor("#2563EB")
TEXT_DARK = colors.HexColor("#1E293B")
TEXT_MUTED = colors.HexColor("#64748B")
BORDER = colors.HexColor("#CBD5E1")
LIGHT_BG = colors.HexColor("#F1F5F9")
GREEN = colors.HexColor("#10B981")
AMBER = colors.HexColor("#F59E0B")
RED = colors.HexColor("#EF4444")


def _safe(text: object) -> str:
    """Escape text for ReportLab XML Paragraph safety."""
    return escape(str(text if text is not None else "")).replace("\n", "<br/>")


def _badge_color(classification: str, risk_score: int) -> colors.Color:
    if risk_score >= 60 or classification.lower() == "phishing":
        return RED
    if risk_score >= 30 or classification.lower() == "spam":
        return AMBER
    return GREEN


def generate_pdf_report_bytes(record: dict) -> bytes:
    """Build a polished PDF report in memory for a saved analysis record."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=1.6 * cm,
        rightMargin=1.6 * cm,
        topMargin=1.6 * cm,
        bottomMargin=1.8 * cm,
        title=f"{APP_NAME} Analysis Report #{record.get('id', 'N/A')}",
        author=APP_NAME,
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "TitleStyle", parent=styles["Heading1"], fontSize=20, leading=24,
        textColor=colors.white, alignment=TA_LEFT, fontName="Helvetica-Bold",
    )
    subtitle_style = ParagraphStyle(
        "SubtitleStyle", parent=styles["Normal"], fontSize=9.5, leading=13,
        textColor=CYAN, alignment=TA_LEFT,
    )
    section_style = ParagraphStyle(
        "SectionStyle", parent=styles["Heading2"], fontSize=11.5, leading=15,
        textColor=NAVY, spaceBefore=12, spaceAfter=5, fontName="Helvetica-Bold",
    )
    body_style = ParagraphStyle(
        "BodyStyle", parent=styles["Normal"], fontSize=9.2, leading=13,
        textColor=TEXT_DARK,
    )
    small_style = ParagraphStyle(
        "SmallStyle", parent=styles["Normal"], fontSize=8.2, leading=11,
        textColor=TEXT_MUTED,
    )
    mono_box_style = ParagraphStyle(
        "MonoBoxStyle", parent=styles["Normal"], fontSize=9.5, leading=13.5,
        textColor=NAVY, fontName="Helvetica",
    )
    tbl_hdr_style = ParagraphStyle(
        "TblHeaderStyle", parent=styles["Normal"], fontSize=9.0, leading=12,
        textColor=colors.white, fontName="Helvetica-Bold",
    )

    full = record.get("full_analysis") or {}
    analysis_id = record.get("id", "N/A")
    timestamp = record.get("timestamp", datetime.now(timezone.utc).isoformat())
    sms_text = record.get("sms_message", full.get("message", ""))
    classification = record.get("classification", full.get("classification", "Unknown"))
    risk_score = int(record.get("risk_score", full.get("risk_score", 0)))
    risk_level = record.get("risk_level", full.get("risk_level", "Unknown"))

    ml_pred = full.get("ml_prediction") or {}
    ml_label = ml_pred.get("predicted_class", record.get("ml_prediction", "Unavailable"))
    ml_conf = float(ml_pred.get("confidence", record.get("ml_confidence", 0.0))) * 100
    ml_probs = ml_pred.get("probabilities") or {}

    rule_findings = full.get("rule_findings") or []
    url_analysis = full.get("url_analysis") or {}
    urls = url_analysis.get("urls") or []
    explanation = full.get("explanation", "No detailed explanation available.")
    recommendations = full.get("recommendations") or []
    disclaimers = full.get("disclaimers") or []

    story = []

    # Header Banner
    banner_data = [[
        Paragraph(f"{APP_NAME}", title_style),
        Paragraph(f"ANALYSIS REPORT #{_safe(analysis_id)}", ParagraphStyle(
            "BannerRight", parent=styles["Normal"], fontSize=10, textColor=colors.white,
            alignment=TA_CENTER, fontName="Helvetica-Bold",
        )),
    ], [
        Paragraph(_safe(APP_SUBTITLE), subtitle_style),
        Paragraph(_safe(timestamp.replace("T", " ")[:19] + " UTC"), ParagraphStyle(
            "BannerDate", parent=styles["Normal"], fontSize=8.5, textColor=colors.HexColor("#CBD5E1"),
            alignment=TA_CENTER,
        )),
    ]]
    banner = Table(banner_data, colWidths=[12.2 * cm, 5.6 * cm])
    banner.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), NAVY),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 14),
        ("RIGHTPADDING", (0, 0), (-1, -1), 14),
        ("TOPPADDING", (0, 0), (-1, 0), 14),
        ("BOTTOMPADDING", (0, 1), (-1, 1), 14),
        ("LINEBELOW", (0, 1), (-1, 1), 2.5, CYAN),
    ]))
    story.append(banner)
    story.append(Spacer(1, 12))

    # Executive Summary Cards Table
    accent = _badge_color(classification, risk_score)
    summary_data = [[
        Paragraph("<b>CLASSIFICATION</b>", small_style),
        Paragraph("<b>RISK SCORE</b>", small_style),
        Paragraph("<b>RISK LEVEL</b>", small_style),
        Paragraph("<b>ML PREDICTION</b>", small_style),
    ], [
        Paragraph(f"<b><font color='{accent.hexval()}'>{_safe(classification.upper())}</font></b>",
                  ParagraphStyle("Val1", parent=body_style, fontSize=13)),
        Paragraph(f"<b><font color='{accent.hexval()}'>{risk_score} / 100</font></b>",
                  ParagraphStyle("Val2", parent=body_style, fontSize=13)),
        Paragraph(f"<b>{_safe(risk_level)}</b>",
                  ParagraphStyle("Val3", parent=body_style, fontSize=11)),
        Paragraph(f"<b>{_safe(ml_label)}</b><br/><font size=8 color='#64748B'>{ml_conf:.1f}% conf.</font>",
                  ParagraphStyle("Val4", parent=body_style, fontSize=10)),
    ]]
    summary_tbl = Table(summary_data, colWidths=[4.45 * cm, 4.45 * cm, 4.45 * cm, 4.45 * cm])
    summary_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), LIGHT_BG),
        ("BOX", (0, 0), (-1, -1), 0.8, BORDER),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, BORDER),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
    ]))
    story.append(summary_tbl)
    story.append(Spacer(1, 10))

    # Submitted SMS Box
    story.append(Paragraph("Submitted SMS Message", section_style))
    msg_tbl = Table([[Paragraph(_safe(sms_text), mono_box_style)]], colWidths=[17.8 * cm])
    msg_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F8FAFC")),
        ("BOX", (0, 0), (-1, -1), 0.8, BORDER),
        ("LINEBEFORE", (0, 0), (0, -1), 3.5, BLUE),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
        ("RIGHTPADDING", (0, 0), (-1, -1), 10),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
    ]))
    story.append(msg_tbl)

    # Explanation
    story.append(Paragraph("Assessment Explanation", section_style))
    story.append(Paragraph(_safe(explanation), body_style))

    # ML Probability Breakdown
    if ml_probs:
        story.append(Paragraph("Machine Learning Prediction Breakdown", section_style))
        prob_rows = [[
            Paragraph("Class", tbl_hdr_style),
            Paragraph("Probability", tbl_hdr_style),
            Paragraph("Assessment Note", tbl_hdr_style),
        ]]
        for cls_name, prob in ml_probs.items():
            note = "Predicted class" if cls_name == ml_label else "Alternative class"
            prob_rows.append([
                Paragraph(_safe(cls_name), body_style),
                Paragraph(f"{float(prob) * 100:.2f}%", body_style),
                Paragraph(note, small_style),
            ])
        prob_tbl = Table(prob_rows, colWidths=[4.2 * cm, 3.6 * cm, 10.0 * cm])
        prob_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), SLATE),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, BORDER),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT_BG]),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ]))
        story.append(prob_tbl)

    # Rule-Based Findings
    story.append(Paragraph("Rule-Based Detection Findings", section_style))
    if rule_findings:
        rf_rows = [[
            Paragraph("Indicator", tbl_hdr_style),
            Paragraph("Category", tbl_hdr_style),
            Paragraph("Severity", tbl_hdr_style),
            Paragraph("Evidence", tbl_hdr_style),
        ]]
        for rf in rule_findings:
            sev = str(rf.get("severity", "low")).upper()
            rf_rows.append([
                Paragraph(f"<b>{_safe(rf.get('name', ''))}</b>", body_style),
                Paragraph(_safe(rf.get("category", "")), small_style),
                Paragraph(_safe(sev), small_style),
                Paragraph(_safe(rf.get("evidence", "")), small_style),
            ])
        rf_tbl = Table(rf_rows, colWidths=[4.5 * cm, 3.2 * cm, 2.0 * cm, 8.1 * cm])
        rf_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), SLATE),
            ("GRID", (0, 0), (-1, -1), 0.5, BORDER),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT_BG]),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ]))
        story.append(rf_tbl)
    else:
        story.append(Paragraph("No rule-based phishing or fraud indicators were triggered.", body_style))

    # Static URL Analysis
    story.append(Paragraph("Static URL Analysis", section_style))
    if urls:
        u_rows = [[
            Paragraph("Extracted URL", tbl_hdr_style),
            Paragraph("Scheme / Host", tbl_hdr_style),
            Paragraph("Risk", tbl_hdr_style),
            Paragraph("Static Findings", tbl_hdr_style),
        ]]
        for u in urls:
            issues_str = "; ".join(u.get("issues", [])[:4])
            u_rows.append([
                Paragraph(_safe(u.get("raw_url", "")), small_style),
                Paragraph(f"{_safe(u.get('scheme', ''))} / {_safe(u.get('hostname', ''))}", small_style),
                Paragraph(f"{u.get('risk_score', 0)}/100 ({_safe(u.get('risk_level', ''))})", small_style),
                Paragraph(_safe(issues_str), small_style),
            ])
        u_tbl = Table(u_rows, colWidths=[4.8 * cm, 3.8 * cm, 2.5 * cm, 6.7 * cm])
        u_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), SLATE),
            ("GRID", (0, 0), (-1, -1), 0.5, BORDER),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT_BG]),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ]))
        story.append(u_tbl)
    else:
        story.append(Paragraph("No URLs were detected in this message.", body_style))

    # Recommendations
    story.append(Paragraph("Security Recommendations", section_style))
    if recommendations:
        for rec in recommendations:
            story.append(Paragraph(f"• {_safe(rec)}", body_style))
    else:
        story.append(Paragraph("• Remain cautious with unsolicited messages and verify claims independently.", body_style))

    # Footer / Disclaimers
    story.append(Spacer(1, 14))
    story.append(HRFlowable(width="100%", thickness=0.7, color=BORDER))
    story.append(Spacer(1, 6))
    for d in disclaimers:
        story.append(Paragraph(f"<i>{_safe(d)}</i>", small_style))
    if not disclaimers:
        story.append(Paragraph(
            "<i>Automated analysis is advisory only. A low-risk result does not guarantee a message is genuine. "
            "Static URL analysis never visits or executes extracted links.</i>",
            small_style,
        ))
    story.append(Spacer(1, 4))
    story.append(Paragraph(
        f"Generated by {APP_NAME} — {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
        ParagraphStyle("FooterMeta", parent=small_style, alignment=TA_CENTER),
    ))

    doc.build(story)
    pdf_bytes = buffer.getvalue()
    buffer.close()
    return pdf_bytes


def save_pdf_report_to_disk(record: dict, output_dir: Path = REPORTS_DIR) -> Path:
    """Generate and persist a PDF report under reports/ directory."""
    output_dir.mkdir(parents=True, exist_ok=True)
    scan_id = record.get("id", "report")
    filename = f"sms_shield_report_{scan_id}.pdf"
    out_path = output_dir / filename
    out_path.write_bytes(generate_pdf_report_bytes(record))
    return out_path
