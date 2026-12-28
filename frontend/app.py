"""SMS SHIELD — AI-Based SMS Phishing Detection and Awareness System.

Streamlit Cybersecurity Frontend Dashboard.
Run with: streamlit run frontend/app.py
"""

from __future__ import annotations

import html
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

# Ensure workspace root is importable when launched via `streamlit run frontend/app.py`
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from frontend.components import (  # noqa: E402
    API_BASE_URL,
    COLOR_BLUE,
    COLOR_CYAN,
    COLOR_LEGIT,
    COLOR_PHISH,
    COLOR_SPAM,
    api_delete,
    api_download_pdf,
    api_get,
    api_post,
    badge_html,
    chart_classification_pie,
    chart_daily_activity,
    chart_legit_vs_suspicious,
    chart_risk_distribution,
    render_analysis_result,
    render_hero,
    render_kpi_card,
)
from frontend.styles import CUSTOM_CSS  # noqa: E402

MAX_SMS_LENGTH = 2000

EXAMPLE_MESSAGES = {
    "Bank KYC Phishing": (
        "Your bank account will be blocked. Complete KYC immediately using this link: "
        "http://sbi-kyc-update.xyz/verify"
    ),
    "Shortened URL Parcel Scam": (
        "URGENT: Your parcel delivery failed due to unpaid customs fee. "
        "Act now and update address today only: https://bit.ly/3xFakeTrack"
    ),
    "Lottery / Prize Fraud": (
        "Congratulations! You have won a cash prize of £5000 in our lucky draw. "
        "Claim your reward immediately by calling 0800123456 or visiting http://192.168.1.45/claim"
    ),
    "OTP Theft Attempt": (
        "Security alert: Unusual activity detected on your account. "
        "Please share your OTP and verify bank details right away to avoid account suspension."
    ),
    "Genuine OTP Alert": (
        "482910 is your OTP for login. It is valid for 10 minutes. "
        "Do not share this OTP with anyone. If you did not request this, contact official support."
    ),
    "Normal Legitimate SMS": (
        "Hey, are we still meeting at the coffee shop at 5 PM? Let me know if you want me to grab a table."
    ),
}

PAGES = [
    "Dashboard",
    "SMS Scanner",
    "Analysis History",
    "Reports",
    "Security Awareness",
    "About Project",
]


def configure_page() -> None:
    st.set_page_config(
        page_title="SMS SHIELD — SMS Phishing Detection",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    st.markdown(CUSTOM_CSS, unsafe_allow_html=True)


def render_sidebar() -> str:
    with st.sidebar:
        st.markdown(
            """
            <div class="shield-brand">
                <div class="shield-logo-row">
                    <div class="shield-icon-badge">🛡️</div>
                    <div>
                        <div class="shield-title">SMS SHIELD</div>
                        <div class="shield-subtitle">Phishing Detection & Awareness</div>
                    </div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        # Navigation
        if "nav_page" not in st.session_state:
            st.session_state["nav_page"] = "Dashboard"

        selected = st.radio(
            "Navigation",
            PAGES,
            index=PAGES.index(st.session_state["nav_page"]),
            format_func=lambda p: {
                "Dashboard": "📊  Dashboard",
                "SMS Scanner": "🔍  SMS Scanner",
                "Analysis History": "🗂️  Analysis History",
                "Reports": "📄  Reports",
                "Security Awareness": "🎓  Security Awareness",
                "About Project": "ℹ️  About Project",
            }[p],
            label_visibility="collapsed",
        )
        st.session_state["nav_page"] = selected

        st.markdown("---")

        # Live backend health indicator
        health, err = api_get("/api/health")
        if err or not health:
            st.markdown(
                """
                <div class="status-pill status-offline">
                    <span class="status-dot" style="background:#EF4444;"></span>
                    API Offline
                </div>
                """,
                unsafe_allow_html=True,
            )
            st.caption(f"Backend: `{API_BASE_URL}`")
        else:
            ml_ready = health.get("ml_model_loaded", False)
            db_ready = health.get("database_ready", False)
            pill_cls = "status-online" if (ml_ready and db_ready) else "status-offline"
            dot_col = "#10B981" if (ml_ready and db_ready) else "#F59E0B"
            label = "System Operational" if (ml_ready and db_ready) else "Degraded Mode"
            st.markdown(
                f"""
                <div class="status-pill {pill_cls}">
                    <span class="status-dot" style="background:{dot_col};"></span>
                    {label}
                </div>
                """,
                unsafe_allow_html=True,
            )
            st.caption(
                f"SQLite DB: {'Ready' if db_ready else 'Error'}  \n"
                f"ML Model: {'Loaded' if ml_ready else 'Missing'}  \n"
                f"API Docs: [{API_BASE_URL}/docs]({API_BASE_URL}/docs)"
            )

        st.markdown("---")
        st.caption(
            "Static URL analysis only — links inside SMS messages are **never** opened or executed."
        )
    return selected


# ---------------------------------------------------------------------------
# Page 1: Dashboard
# ---------------------------------------------------------------------------

def page_dashboard() -> None:
    render_hero(
        "Security Operations Dashboard",
        "Real-time SMS threat telemetry sourced directly from the local SQLite analysis database.",
        icon="📊",
    )

    stats, err = api_get("/api/dashboard")
    if err:
        st.error(f"Unable to load dashboard metrics: {err}")
        st.info("Start the FastAPI backend using `python run.py` or `uvicorn backend.main:app --reload`.")
        return

    total = int(stats.get("total_scanned", 0))
    legit = int(stats.get("legitimate_count", 0))
    spam = int(stats.get("spam_count", 0))
    phishing = int(stats.get("phishing_count", 0))
    avg_risk = float(stats.get("average_risk_score", 0.0))

    # KPI Row
    c1, c2, c3, c4, c5 = st.columns(5)
    with c1:
        render_kpi_card("Total SMS Analysed", str(total), "Stored in SQLite DB", COLOR_CYAN)
    with c2:
        render_kpi_card("Legitimate SMS", str(legit), f"{(legit/total*100):.1f}% of scans" if total else "No scans yet", COLOR_LEGIT)
    with c3:
        render_kpi_card("Spam SMS", str(spam), f"{(spam/total*100):.1f}% of scans" if total else "No scans yet", COLOR_SPAM)
    with c4:
        render_kpi_card("Phishing SMS", str(phishing), f"{(phishing/total*100):.1f}% of scans" if total else "No scans yet", COLOR_PHISH)
    with c5:
        avg_color = COLOR_PHISH if avg_risk >= 60 else (COLOR_SPAM if avg_risk >= 30 else COLOR_BLUE)
        render_kpi_card("Avg Risk Score", f"{avg_risk:.1f}", "Scale: 0 to 100", avg_color)

    # Empty state when no SMS messages have been analysed yet
    if total == 0:
        st.markdown(
            """
            <div class="empty-state">
                <div style="font-size: 2.8rem;">🛡️</div>
                <h3>No SMS Messages Analysed Yet</h3>
                <p>
                    All dashboard metrics and charts come exclusively from real scans stored in SQLite.
                    Head over to the <strong>SMS Scanner</strong> to inspect your first message and populate live threat analytics.
                </p>
            </div>
            """,
            unsafe_allow_html=True,
        )
        col_btn = st.columns([1.5, 1, 1.5])[1]
        with col_btn:
            if st.button("🔍 Go to SMS Scanner", type="primary", use_container_width=True):
                st.session_state["nav_page"] = "SMS Scanner"
                st.rerun()
        return

    st.markdown("")
    # Charts Row 1
    ch1, ch2 = st.columns(2)
    with ch1:
        st.plotly_chart(chart_classification_pie(stats.get("classification_distribution", {})), use_container_width=True)
    with ch2:
        st.plotly_chart(chart_risk_distribution(stats.get("risk_scores", [])), use_container_width=True)

    # Charts Row 2
    ch3, ch4 = st.columns(2)
    with ch3:
        st.plotly_chart(chart_daily_activity(stats.get("daily_activity", [])), use_container_width=True)
    with ch4:
        st.plotly_chart(chart_legit_vs_suspicious(legit, spam, phishing), use_container_width=True)

    # Recent Analysis Activity
    st.markdown("### 🕒 Recent Analysis Activity")
    recent = stats.get("recent_activity", [])
    if recent:
        table_rows = []
        for r in recent:
            msg = r.get("sms_message", "")
            preview = msg if len(msg) <= 78 else msg[:75] + "..."
            table_rows.append({
                "ID": r["id"],
                "Classification": r["classification"],
                "Risk Score": f"{r['risk_score']}/100",
                "ML Prediction": r["ml_prediction"],
                "Message Preview": preview,
                "Timestamp (UTC)": str(r.get("timestamp", "")).replace("T", " ")[:19],
            })
        df = pd.DataFrame(table_rows)
        st.dataframe(df, use_container_width=True, hide_index=True)


# ---------------------------------------------------------------------------
# Page 2: SMS Scanner
# ---------------------------------------------------------------------------

def page_scanner() -> None:
    render_hero(
        "SMS Threat Scanner",
        "Paste any SMS message below to run ML classification, context-aware rule detection, and static URL analysis.",
        icon="🔍",
    )

    if "scanner_input" not in st.session_state:
        st.session_state["scanner_input"] = ""
    if "last_scan_result" not in st.session_state:
        st.session_state["last_scan_result"] = None

    # Example demonstration buttons
    st.markdown("**Quick Demonstration Examples:**")
    ex_cols = st.columns(3)
    for idx, (label, sample_text) in enumerate(EXAMPLE_MESSAGES.items()):
        with ex_cols[idx % 3]:
            if st.button(label, key=f"ex_{idx}", use_container_width=True):
                st.session_state["scanner_input"] = sample_text
                st.session_state["last_scan_result"] = None
                st.rerun()

    st.markdown("")
    sms_text = st.text_area(
        "Paste SMS Message Content",
        key="scanner_input",
        height=155,
        max_chars=MAX_SMS_LENGTH + 50,
        placeholder="e.g., Your bank account will be blocked. Complete KYC immediately using this link...",
    )

    char_count = len(sms_text)
    count_color = "#EF4444" if char_count > MAX_SMS_LENGTH else ("#F59E0B" if char_count > 1400 else "#94A3B8")
    st.markdown(
        f'<div style="text-align:right; font-size:0.8rem; color:{count_color}; margin-top:-0.5rem; margin-bottom:0.65rem;">'
        f'Character count: <b>{char_count}</b> / {MAX_SMS_LENGTH}'
        f'</div>',
        unsafe_allow_html=True,
    )

    btn_scan, btn_clear, _ = st.columns([1.2, 0.85, 2.95])
    with btn_scan:
        scan_clicked = st.button("🔎 Analyse SMS", type="primary", use_container_width=True)
    with btn_clear:
        if st.button("🗑️ Clear Input", use_container_width=True):
            st.session_state["scanner_input"] = ""
            st.session_state["last_scan_result"] = None
            st.rerun()

    if scan_clicked:
        cleaned = sms_text.strip()
        if not cleaned:
            st.warning("⚠️ Please paste or type an SMS message before running analysis.")
        elif len(cleaned) > MAX_SMS_LENGTH:
            st.error(f"⚠️ Message exceeds maximum allowed length of {MAX_SMS_LENGTH} characters (received {len(cleaned)}).")
        else:
            with st.spinner("Running ML classifier, context-aware rule engine, and static URL inspection..."):
                result, err = api_post("/api/scan", {"message": cleaned})
            if err:
                st.error(f"Analysis failed: {err}")
            else:
                st.session_state["last_scan_result"] = result
                st.success(f"Analysis complete — saved as Record #{result['id']} in SQLite.")

    if st.session_state.get("last_scan_result"):
        render_analysis_result(st.session_state["last_scan_result"])


# ---------------------------------------------------------------------------
# Page 3: Analysis History
# ---------------------------------------------------------------------------

def page_history() -> None:
    render_hero(
        "Analysis History",
        "Search, filter, inspect, export, or manage all previously analysed SMS messages stored in SQLite.",
        icon="🗂️",
    )

    # Filter controls
    f1, f2, f3, f4 = st.columns([2.2, 1.1, 1.1, 0.9])
    with f1:
        search_term = st.text_input("Search messages or indicators", placeholder="Search keyword, URL, reason...")
    with f2:
        cls_filter = st.selectbox("Classification", ["All", "Legitimate", "Spam", "Phishing"])
    with f3:
        sort_choice = st.selectbox(
            "Sort by",
            ["Newest First", "Oldest First", "Highest Risk", "Lowest Risk"],
        )
    with f4:
        st.markdown("<div style='height:1.65rem;'></div>", unsafe_allow_html=True)
        confirm_clear_btn = st.button("🧹 Clear All", use_container_width=True)

    sort_map = {
        "Newest First": "date_desc",
        "Oldest First": "date_asc",
        "Highest Risk": "risk_desc",
        "Lowest Risk": "risk_asc",
    }

    if confirm_clear_btn:
        st.session_state["confirm_clear_history"] = True

    if st.session_state.get("confirm_clear_history"):
        st.warning("⚠️ Are you sure you want to permanently delete **all** analysis history records from SQLite?")
        cc1, cc2, _ = st.columns([1, 1, 3])
        with cc1:
            if st.button("✅ Yes, Delete All", type="primary", use_container_width=True):
                res, err = api_delete("/api/history")
                st.session_state["confirm_clear_history"] = False
                if err:
                    st.error(err)
                else:
                    st.success(res.get("message", "History cleared."))
                    st.session_state["last_scan_result"] = None
                    st.rerun()
        with cc2:
            if st.button("Cancel", use_container_width=True):
                st.session_state["confirm_clear_history"] = False
                st.rerun()

    data, err = api_get(
        "/api/history",
        params={
            "search": search_term.strip() or None,
            "classification": None if cls_filter == "All" else cls_filter,
            "sort_by": sort_map[sort_choice],
            "limit": 250,
        },
    )
    if err:
        st.error(f"Could not fetch analysis history: {err}")
        return

    items = data.get("items", [])
    total = data.get("total", 0)
    st.caption(f"Showing **{len(items)}** of **{total}** matching record(s).")

    if not items:
        st.markdown(
            """
            <div class="empty-state">
                <div style="font-size:2.2rem;">📭</div>
                <h3>No Records Found</h3>
                <p>No analysis records match your current filters. Scan a message in the SMS Scanner to build your history.</p>
            </div>
            """,
            unsafe_allow_html=True,
        )
        return

    for item in items:
        rec_id = item["id"]
        cls = item["classification"]
        score = item["risk_score"]
        ts = str(item.get("timestamp", "")).replace("T", " ")[:19]
        snippet = item["sms_message"].replace("\n", " ")
        if len(snippet) > 95:
            snippet = snippet[:92] + "..."

        header = f"#{rec_id}  |  {cls.upper()}  |  Risk: {score}/100  |  {ts} UTC  —  {snippet}"
        with st.expander(header):
            st.markdown(
                f"{badge_html(cls)} &nbsp; **Risk Score:** `{score}/100` &nbsp; **ML Prediction:** `{item['ml_prediction']}` "
                f"({item['ml_confidence']*100:.1f}%) &nbsp; **URLs:** `{len(item.get('extracted_urls', []))}`",
                unsafe_allow_html=True,
            )
            st.code(item["sms_message"], language=None)
            if item.get("detection_reasons"):
                st.markdown("**Detection Reasons:** " + ", ".join(item["detection_reasons"]))

            a1, a2, a3, _ = st.columns([1.2, 1.2, 1.0, 2.0])
            with a1:
                if st.button("🔎 View Full Report", key=f"view_full_{rec_id}", use_container_width=True):
                    st.session_state["selected_history_detail"] = item
            with a2:
                pdf_key = f"hist_pdf_{rec_id}"
                if pdf_key not in st.session_state:
                    if st.button("📄 Generate PDF", key=f"gen_pdf_{rec_id}", use_container_width=True):
                        pdf_bytes, pdf_err = api_download_pdf(rec_id)
                        if pdf_err:
                            st.error(pdf_err)
                        else:
                            st.session_state[pdf_key] = pdf_bytes
                            st.rerun()
                else:
                    st.download_button(
                        "⬇️ Download PDF",
                        data=st.session_state[pdf_key],
                        file_name=f"sms_shield_report_{rec_id}.pdf",
                        mime="application/pdf",
                        key=f"dl_hist_pdf_{rec_id}",
                        use_container_width=True,
                        type="primary",
                    )
            with a3:
                if st.button("🗑️ Delete", key=f"del_{rec_id}", use_container_width=True):
                    _, d_err = api_delete(f"/api/history/{rec_id}")
                    if d_err:
                        st.error(d_err)
                    else:
                        if st.session_state.get("selected_history_detail", {}).get("id") == rec_id:
                            st.session_state.pop("selected_history_detail", None)
                        st.rerun()

    # Detailed view panel when selected
    detail = st.session_state.get("selected_history_detail")
    if detail and detail.get("full_analysis"):
        full = dict(detail["full_analysis"])
        full["id"] = detail["id"]
        full["timestamp"] = detail["timestamp"]
        render_analysis_result(full)


# ---------------------------------------------------------------------------
# Page 4: Reports
# ---------------------------------------------------------------------------

def page_reports() -> None:
    render_hero(
        "PDF Security Reports",
        "Generate professional ReportLab PDF reports for any analysed SMS message stored in SQLite.",
        icon="📄",
    )

    data, err = api_get("/api/history", params={"limit": 200, "sort_by": "date_desc"})
    if err:
        st.error(f"Could not connect to backend: {err}")
        return

    items = data.get("items", [])
    if not items:
        st.markdown(
            """
            <div class="empty-state">
                <div style="font-size:2.4rem;">📄</div>
                <h3>No Analysis Reports Available</h3>
                <p>Analyse an SMS message first to generate downloadable PDF investigation reports.</p>
            </div>
            """,
            unsafe_allow_html=True,
        )
        return

    options = {
        f"#{r['id']} — {r['classification']} ({r['risk_score']}/100) — {r['sms_message'][:55].replace(chr(10), ' ')}": r
        for r in items
    }
    chosen_label = st.selectbox("Select an analysed SMS record to export:", list(options.keys()))
    record = options[chosen_label]

    col_info, col_action = st.columns([2.2, 1.0])
    with col_info:
        st.markdown(
            f"""
            <div class="cyber-card">
                <div class="cyber-card-title">Report Preview — Record #{record['id']}</div>
                <p style="margin:0.2rem 0; color:#CBD5E1;">
                    {badge_html(record['classification'])} &nbsp;
                    <b>Risk Score:</b> {record['risk_score']}/100 ({html.escape(record['risk_level'])}) &nbsp;•&nbsp;
                    <b>ML Prediction:</b> {html.escape(record['ml_prediction'])} ({record['ml_confidence']*100:.1f}%)
                </p>
                <p style="color:#94A3B8; font-size:0.84rem; margin-top:0.5rem;">
                    <b>Message:</b> {html.escape(record['sms_message'])}
                </p>
                <p style="color:#94A3B8; font-size:0.82rem; margin:0;">
                    <b>Triggers:</b> {html.escape(', '.join(record.get('detection_reasons', [])) or 'None')} &nbsp;|&nbsp;
                    <b>URLs:</b> {len(record.get('extracted_urls', []))}
                </p>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with col_action:
        st.markdown(
            """
            <div class="cyber-card">
                <div class="cyber-card-title">Export PDF</div>
                <p style="font-size:0.82rem; color:#94A3B8;">
                    Includes classification badge, ML probabilities, rule findings, static URL audit, and safety guidance.
                </p>
            </div>
            """,
            unsafe_allow_html=True,
        )
        pdf_bytes, pdf_err = api_download_pdf(record["id"])
        if pdf_err:
            st.error(pdf_err)
        elif pdf_bytes:
            st.download_button(
                label=f"⬇️ Download Report #{record['id']} (.pdf)",
                data=pdf_bytes,
                file_name=f"sms_shield_report_{record['id']}.pdf",
                mime="application/pdf",
                type="primary",
                use_container_width=True,
            )

    # Display full visual report preview
    if record.get("full_analysis"):
        full = dict(record["full_analysis"])
        full["id"] = record["id"]
        full["timestamp"] = record["timestamp"]
        render_analysis_result(full)


# ---------------------------------------------------------------------------
# Page 5: Security Awareness
# ---------------------------------------------------------------------------

def page_awareness() -> None:
    render_hero(
        "SMS Security Awareness Center",
        "Learn how smishing attacks operate, recognize common red flags, and protect your personal & financial data.",
        icon="🎓",
    )

    st.markdown(
        """
        <div class="cyber-card" style="border-left: 4px solid #00D4FF;">
            <div class="cyber-card-title">What is SMS Phishing (Smishing)?</div>
            <p style="color:#CBD5E1; font-size:0.93rem; line-height:1.6; margin:0;">
                <b>Smishing</b> (SMS + Phishing) is a social engineering attack where cybercriminals send deceptive text messages
                pretending to be banks, government agencies, delivery companies, or trusted brands. Their goal is to trick you
                into clicking a malicious link, revealing sensitive details (OTPs, passwords, PINs, card numbers), installing malware,
                or sending money.
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    col1, col2 = st.columns(2)
    with col1:
        st.markdown(
            """
            <div class="aware-card">
                <h4>🏦 Fake Bank & Account Block Scams</h4>
                <p>Messages claiming your account, debit card, or net banking is <i>"blocked"</i>, <i>"frozen"</i>, or has
                <i>"unauthorized activity"</i>. Attackers create panic so you click a fake banking portal to steal credentials.</p>
                <p style="color:#38BDF8; font-size:0.82rem;"><b>Tip:</b> Always open your bank's official app manually instead of tapping SMS links.</p>
            </div>
            <div class="aware-card">
                <h4>📦 Fake Parcel & Customs Delivery Scams</h4>
                <p>Fraudsters pose as postal or courier services claiming a package is on hold due to an unpaid fee or invalid address,
                directing you to phishing payment forms that harvest card details.</p>
                <p style="color:#38BDF8; font-size:0.82rem;"><b>Tip:</b> Track deliveries strictly through the official retailer or courier website.</p>
            </div>
            <div class="aware-card">
                <h4>🎁 Lottery, Prize & Refund Lures</h4>
                <p>Unexpected messages promising cash prizes, tax rebates, or free gifts often require a "processing fee" or bank
                account details to "release" winnings that do not exist.</p>
                <p style="color:#38BDF8; font-size:0.82rem;"><b>Tip:</b> You cannot win a lottery or draw you never entered.</p>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with col2:
        st.markdown(
            """
            <div class="aware-card">
                <h4>🪪 Fake KYC / PAN / Identity Update Scams</h4>
                <p>Common across mobile banking and telecom networks: SMS threatens service disconnection unless you "update KYC
                immediately" through a suspicious link or callback number.</p>
                <p style="color:#38BDF8; font-size:0.82rem;"><b>Tip:</b> Legitimate banks never threaten instant closure via a random SMS link.</p>
            </div>
            <div class="aware-card">
                <h4>🔗 Suspicious & Shortened Links</h4>
                <p>Attackers hide phishing sites behind URL shorteners (<code>bit.ly</code>, <code>tinyurl.com</code>), raw IP addresses
                (<code>http://192.x.x.x</code>), misspelled brand names, or cheap high-abuse domains (<code>.xyz</code>, <code>.top</code>, <code>.tk</code>).</p>
                <p style="color:#38BDF8; font-size:0.82rem;"><b>Tip:</b> Hover or inspect URLs carefully—never click unverified links.</p>
            </div>
            <div class="aware-card">
                <h4>🔐 OTP Messages: Alert vs Theft</h4>
                <p>Receiving a genuine OTP alert does <b>not</b> automatically mean the SMS is phishing. However, anyone asking
                you to <i>read out, forward, or enter</i> an OTP over SMS/phone is attempting account takeover.</p>
                <p style="color:#38BDF8; font-size:0.82rem;"><b>Tip:</b> Never share an OTP with anyone—even callers claiming to be bank staff.</p>
            </div>
            """,
            unsafe_allow_html=True,
        )

    c_prot, c_after = st.columns(2)
    with c_prot:
        st.markdown(
            """
            <div class="cyber-card">
                <div class="cyber-card-title">🛡️ How to Protect Personal Information</div>
                <ul style="color:#CBD5E1; font-size:0.89rem; line-height:1.65;">
                    <li>Enable Multi-Factor Authentication (MFA) on banking and email accounts.</li>
                    <li>Never share OTPs, PINs, CVVs, passwords, or identity documents via SMS.</li>
                    <li>Ignore artificial urgency ("act within 10 minutes", "final notice").</li>
                    <li>Check the sender ID and call official helpline numbers listed on your bank card.</li>
                    <li>Keep your phone OS, browser, and security patches up to date.</li>
                </ul>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with c_after:
        st.markdown(
            """
            <div class="cyber-card">
                <div class="cyber-card-title">🚑 What to Do After Receiving a Suspicious SMS</div>
                <ol style="color:#CBD5E1; font-size:0.89rem; line-height:1.65;">
                    <li><b>Stop:</b> Do not click links, reply, or call embedded numbers.</li>
                    <li><b>Verify:</b> Check using the official app/website if you are unsure.</li>
                    <li><b>Report:</b> Forward suspicious SMS to your carrier spam number (e.g., <code>7726</code>) or national cybercrime portal.</li>
                    <li><b>Block & Delete:</b> Block the sender number after saving screenshots if needed.</li>
                    <li><b>If You Clicked/Shared Data:</b> Immediately reset passwords, freeze affected cards, contact your bank, and monitor statements.</li>
                </ol>
            </div>
            """,
            unsafe_allow_html=True,
        )


# ---------------------------------------------------------------------------
# Page 6: About Project
# ---------------------------------------------------------------------------

def page_about() -> None:
    render_hero(
        "About SMS SHIELD",
        "Architecture, hybrid detection methodology, machine learning transparency, and known limitations.",
        icon="ℹ️",
    )

    col_a, col_b = st.columns([1.3, 1.0])
    with col_a:
        st.markdown(
            """
            <div class="cyber-card">
                <div class="cyber-card-title">⚙️ System Architecture & Tech Stack</div>
                <ul style="color:#CBD5E1; font-size:0.9rem; line-height:1.65;">
                    <li><b>Frontend:</b> Python Streamlit, Plotly interactive visualizations, custom dark-navy CSS</li>
                    <li><b>Backend API:</b> FastAPI, Uvicorn, Pydantic v2 validation, RESTful endpoints & Swagger UI (<code>/docs</code>)</li>
                    <li><b>ML Pipeline:</b> Scikit-learn (TF-IDF Vectorizer + balanced Logistic Regression), NumPy, Pandas, Joblib</li>
                    <li><b>Rule Engine:</b> Context-aware regex heuristics covering Urgency, Account Threats, Sensitive Requests, Financial Fraud & URLs</li>
                    <li><b>URL Inspector:</b> Purely static lexical & structural inspection (never resolves or opens URLs)</li>
                    <li><b>Database:</b> SQLite with parameterized SQL queries</li>
                    <li><b>Reporting:</b> ReportLab downloadable PDF investigation reports</li>
                </ul>
            </div>
            """,
            unsafe_allow_html=True,
        )

        st.markdown(
            """
            <div class="cyber-card">
                <div class="cyber-card-title">🧮 Hybrid Risk Scoring Formula</div>
                <p style="color:#CBD5E1; font-size:0.88rem; line-height:1.6;">
                    SMS Shield combines machine learning probabilities with de-duplicated, category-capped rule engine scores
                    to prevent double-counting correlated signals:
                </p>
                <div class="sms-highlight-box" style="font-size:0.82rem;">
ML_Risk     = 100 × (P(Phishing) × 1.00 + P(Spam) × 0.72)
Rule_Score  = Capped Category Sum + Multi-Category Compound Bonus
URL_Resid   = max(0, Max_URL_Risk - 30) × 0.15
Final_Score = clamp(0, 100, 0.50 × ML_Risk + 0.50 × Rule_Score + URL_Resid)

Thresholds (configurable):
  0–29   : Low Risk
  30–59  : Suspicious
  60–100 : High Risk
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with col_b:
        model_info, err = api_get("/api/model-info")
        if err or not model_info or not model_info.get("loaded"):
            st.warning("ML model metadata unavailable. Run `python model/train_model.py` to generate model metrics.")
        else:
            metrics = model_info.get("metrics", {})
            dstats = model_info.get("dataset_stats", {})
            st.markdown(
                f"""
                <div class="cyber-card">
                    <div class="cyber-card-title">🤖 Trained ML Model Metrics (Held-Out Test Split)</div>
                    <p style="font-size:0.82rem; color:#94A3B8; margin-bottom:0.6rem;">
                        {html.escape(str(model_info.get('dataset_source', '')))}
                    </p>
                    <table style="width:100%; font-size:0.86rem; color:#E2E8F0; border-collapse:collapse;">
                        <tr><td style="padding:4px 0; color:#94A3B8;">Unique Samples</td><td style="text-align:right; font-weight:700;">{dstats.get('usable_unique_records', '—')}</td></tr>
                        <tr><td style="padding:4px 0; color:#94A3B8;">Duplicates Removed Pre-Split</td><td style="text-align:right; font-weight:700;">{dstats.get('duplicates_removed_pre_split', '—')}</td></tr>
                        <tr><td style="padding:4px 0; color:#94A3B8;">Vocabulary Size</td><td style="text-align:right; font-weight:700;">{model_info.get('vocabulary_size', '—')}</td></tr>
                        <tr><td style="padding:4px 0; color:#94A3B8;">Held-Out Accuracy</td><td style="text-align:right; font-weight:700; color:#00D4FF;">{metrics.get('accuracy', 0)*100:.2f}%</td></tr>
                        <tr><td style="padding:4px 0; color:#94A3B8;">Macro Precision</td><td style="text-align:right; font-weight:700;">{metrics.get('precision_macro', 0)*100:.2f}%</td></tr>
                        <tr><td style="padding:4px 0; color:#94A3B8;">Macro Recall</td><td style="text-align:right; font-weight:700;">{metrics.get('recall_macro', 0)*100:.2f}%</td></tr>
                        <tr><td style="padding:4px 0; color:#94A3B8;">Macro F1-Score</td><td style="text-align:right; font-weight:700; color:#10B981;">{metrics.get('f1_macro', 0)*100:.2f}%</td></tr>
                        <tr><td style="padding:4px 0; color:#94A3B8;">5-Fold CV Macro F1</td><td style="text-align:right; font-weight:700;">{metrics.get('cv_5fold_f1_macro_mean', 0)*100:.2f}% ± {metrics.get('cv_5fold_f1_macro_std', 0)*100:.2f}%</td></tr>
                    </table>
                </div>
                """,
                unsafe_allow_html=True,
            )

            per_class = metrics.get("per_class", {})
            if per_class:
                pc_df = pd.DataFrame([
                    {
                        "Class": cls,
                        "Precision": f"{vals['precision']*100:.1f}%",
                        "Recall": f"{vals['recall']*100:.1f}%",
                        "F1-Score": f"{vals['f1_score']*100:.1f}%",
                        "Support": vals["support"],
                    }
                    for cls, vals in per_class.items()
                ])
                st.dataframe(pc_df, use_container_width=True, hide_index=True)

            lims = model_info.get("limitations", [])
            if lims:
                lim_html = "".join(f"<li>{html.escape(l)}</li>" for l in lims)
                st.markdown(
                    f"""
                    <div class="disclaimer-box">
                        <b>Known Limitations & Honest Disclosure:</b>
                        <ul style="margin:0.35rem 0 0 1.1rem; padding:0;">{lim_html}</ul>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )


def main() -> None:
    configure_page()
    page = render_sidebar()

    if page == "Dashboard":
        page_dashboard()
    elif page == "SMS Scanner":
        page_scanner()
    elif page == "Analysis History":
        page_history()
    elif page == "Reports":
        page_reports()
    elif page == "Security Awareness":
        page_awareness()
    elif page == "About Project":
        page_about()


if __name__ == "__main__":
    main()
