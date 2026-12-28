"""Custom cybersecurity dark-navy CSS theme for SMS Shield Streamlit UI."""

CUSTOM_CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap');

:root {
    --bg-primary: #060B16;
    --bg-secondary: #0D1526;
    --bg-card: #111C33;
    --bg-card-hover: #162544;
    --border-subtle: rgba(56, 189, 248, 0.16);
    --border-strong: rgba(0, 212, 255, 0.38);
    --accent-cyan: #00D4FF;
    --accent-blue: #2563EB;
    --accent-sky: #38BDF8;
    --text-primary: #F1F5F9;
    --text-secondary: #94A3B8;
    --text-muted: #64748B;
    --safe: #10B981;
    --warn: #F59E0B;
    --danger: #EF4444;
}

html, body, [class*="css"] {
    font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif !important;
    color: var(--text-primary);
}

.stApp {
    background: radial-gradient(circle at 12% 8%, rgba(37, 99, 235, 0.13), transparent 36%),
                radial-gradient(circle at 88% 12%, rgba(0, 212, 255, 0.09), transparent 32%),
                linear-gradient(180deg, #060B16 0%, #091122 100%);
    color: var(--text-primary);
}

/* Hide default Streamlit branding footer & tighten top padding */
#MainMenu {visibility: hidden;}
footer {visibility: hidden;}
header[data-testid="stHeader"] {
    background: rgba(6, 11, 22, 0.65);
    backdrop-filter: blur(8px);
}
.block-container {
    padding-top: 2.2rem;
    padding-bottom: 3rem;
    max-width: 1320px;
}

/* Sidebar styling */
section[data-testid="stSidebar"] {
    background: linear-gradient(180deg, #081020 0%, #0A1429 100%);
    border-right: 1px solid var(--border-subtle);
}
section[data-testid="stSidebar"] .stRadio > div {
    gap: 0.35rem;
}
section[data-testid="stSidebar"] .stRadio label {
    background: transparent;
    border: 1px solid transparent;
    border-radius: 10px;
    padding: 0.58rem 0.85rem;
    transition: all 0.18s ease;
    cursor: pointer;
    color: #CBD5E1 !important;
    font-weight: 500;
}
section[data-testid="stSidebar"] .stRadio label:hover {
    background: rgba(0, 212, 255, 0.08);
    border-color: rgba(0, 212, 255, 0.22);
    color: #FFFFFF !important;
}
section[data-testid="stSidebar"] .stRadio div[role="radiogroup"] > label[data-baseweb="radio"]:has(input:checked) {
    background: linear-gradient(90deg, rgba(37, 99, 235, 0.30) 0%, rgba(0, 212, 255, 0.15) 100%);
    border: 1px solid rgba(0, 212, 255, 0.42);
    color: #FFFFFF !important;
}

/* Brand block */
.shield-brand {
    padding: 0.8rem 0.9rem 1.05rem 0.9rem;
    border-bottom: 1px solid var(--border-subtle);
    margin-bottom: 1rem;
}
.shield-logo-row {
    display: flex;
    align-items: center;
    gap: 0.65rem;
}
.shield-icon-badge {
    width: 40px;
    height: 40px;
    border-radius: 11px;
    background: linear-gradient(135deg, #00D4FF 0%, #2563EB 100%);
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 1.25rem;
    box-shadow: 0 0 18px rgba(0, 212, 255, 0.35);
    flex-shrink: 0;
}
.shield-title {
    font-size: 1.18rem;
    font-weight: 800;
    letter-spacing: 0.06em;
    color: #F8FAFC;
    line-height: 1.1;
}
.shield-subtitle {
    font-size: 0.72rem;
    color: var(--accent-sky);
    letter-spacing: 0.04em;
    margin-top: 2px;
}

/* Hero Banner */
.hero-header {
    background: linear-gradient(135deg, rgba(17, 28, 51, 0.96) 0%, rgba(12, 22, 42, 0.96) 60%, rgba(16, 40, 74, 0.92) 100%);
    border: 1px solid var(--border-subtle);
    border-left: 4px solid var(--accent-cyan);
    border-radius: 14px;
    padding: 1.25rem 1.5rem;
    margin-bottom: 1.35rem;
    box-shadow: 0 10px 30px rgba(0, 0, 0, 0.28);
}
.hero-title {
    font-size: 1.65rem;
    font-weight: 800;
    margin: 0;
    color: #F8FAFC;
    letter-spacing: -0.01em;
}
.hero-sub {
    color: #94A3B8;
    font-size: 0.93rem;
    margin-top: 0.35rem;
    margin-bottom: 0;
}

/* KPI Metric Card */
.kpi-card {
    background: linear-gradient(180deg, rgba(17, 28, 51, 0.95) 0%, rgba(13, 21, 38, 0.95) 100%);
    border: 1px solid var(--border-subtle);
    border-radius: 14px;
    padding: 1.05rem 1.15rem;
    transition: transform 0.16s ease, border-color 0.16s ease;
    box-shadow: 0 6px 20px rgba(0, 0, 0, 0.22);
    height: 100%;
}
.kpi-card:hover {
    border-color: var(--border-strong);
    transform: translateY(-2px);
}
.kpi-label {
    font-size: 0.76rem;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: #94A3B8;
    font-weight: 600;
    margin-bottom: 0.45rem;
}
.kpi-value {
    font-size: 1.95rem;
    font-weight: 800;
    color: #F8FAFC;
    line-height: 1.08;
    font-family: 'Inter', sans-serif;
}
.kpi-note {
    font-size: 0.78rem;
    color: #64748B;
    margin-top: 0.35rem;
}

/* Cyber Card Container */
.cyber-card {
    background: rgba(17, 28, 51, 0.88);
    border: 1px solid var(--border-subtle);
    border-radius: 14px;
    padding: 1.15rem 1.3rem;
    margin-bottom: 1rem;
    box-shadow: 0 8px 24px rgba(0, 0, 0, 0.20);
}
.cyber-card-title {
    font-size: 0.98rem;
    font-weight: 700;
    color: #E2E8F0;
    margin-bottom: 0.55rem;
    display: flex;
    align-items: center;
    gap: 0.45rem;
}

/* Classification & Severity Badges */
.badge {
    display: inline-block;
    padding: 0.3rem 0.78rem;
    border-radius: 999px;
    font-weight: 700;
    font-size: 0.78rem;
    letter-spacing: 0.06em;
    text-transform: uppercase;
}
.badge-lg {
    padding: 0.48rem 1.15rem;
    font-size: 0.95rem;
    letter-spacing: 0.08em;
}
.badge-legit {
    background: rgba(16, 185, 129, 0.16);
    color: #34D399;
    border: 1px solid rgba(16, 185, 129, 0.42);
}
.badge-spam {
    background: rgba(245, 158, 11, 0.16);
    color: #FBBF24;
    border: 1px solid rgba(245, 158, 11, 0.42);
}
.badge-phishing {
    background: rgba(239, 68, 68, 0.18);
    color: #F87171;
    border: 1px solid rgba(239, 68, 68, 0.48);
}
.badge-info {
    background: rgba(56, 189, 248, 0.15);
    color: #7DD3FC;
    border: 1px solid rgba(56, 189, 248, 0.38);
}

/* Highlighted SMS Box */
.sms-highlight-box {
    background: #0A1324;
    border: 1px solid var(--border-subtle);
    border-left: 4px solid #38BDF8;
    border-radius: 10px;
    padding: 1rem 1.15rem;
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.9rem;
    line-height: 1.72;
    color: #E2E8F0;
    white-space: pre-wrap;
    word-break: break-word;
}
.hl-phrase {
    background: rgba(239, 68, 68, 0.25);
    color: #FCA5A5;
    border: 1px solid rgba(239, 68, 68, 0.5);
    padding: 1px 5px;
    border-radius: 4px;
    font-weight: 600;
}

/* Rule Finding Item */
.finding-card {
    background: #0C1628;
    border: 1px solid var(--border-subtle);
    border-radius: 10px;
    padding: 0.85rem 1rem;
    margin-bottom: 0.65rem;
}
.finding-card.high { border-left: 4px solid #EF4444; }
.finding-card.medium { border-left: 4px solid #F59E0B; }
.finding-card.low { border-left: 4px solid #38BDF8; }
.finding-card.info { border-left: 4px solid #10B981; }
.finding-header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 0.5rem;
    margin-bottom: 0.28rem;
}
.finding-title { font-weight: 700; color: #F1F5F9; font-size: 0.93rem; }
.finding-desc { color: #94A3B8; font-size: 0.84rem; margin-bottom: 0.35rem; }
.finding-evidence {
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.78rem;
    color: #7DD3FC;
    background: rgba(0, 212, 255, 0.06);
    border: 1px solid rgba(0, 212, 255, 0.14);
    border-radius: 6px;
    padding: 0.3rem 0.55rem;
    display: inline-block;
    max-width: 100%;
    word-break: break-word;
}

/* Status Pill */
.status-pill {
    display: inline-flex;
    align-items: center;
    gap: 0.42rem;
    padding: 0.28rem 0.7rem;
    border-radius: 999px;
    font-size: 0.76rem;
    font-weight: 600;
    margin-top: 0.4rem;
}
.status-online {
    background: rgba(16, 185, 129, 0.14);
    color: #34D399;
    border: 1px solid rgba(16, 185, 129, 0.35);
}
.status-offline {
    background: rgba(239, 68, 68, 0.14);
    color: #F87171;
    border: 1px solid rgba(239, 68, 68, 0.35);
}
.status-dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    display: inline-block;
}

/* Inputs & Buttons */
.stTextArea textarea {
    background-color: #0A1324 !important;
    color: #F1F5F9 !important;
    border: 1px solid rgba(56, 189, 248, 0.28) !important;
    border-radius: 10px !important;
    font-family: 'Inter', sans-serif !important;
    font-size: 0.95rem !important;
}
.stTextArea textarea:focus {
    border-color: #00D4FF !important;
    box-shadow: 0 0 0 1px rgba(0, 212, 255, 0.35) !important;
}
.stTextInput input {
    background-color: #0A1324 !important;
    color: #F1F5F9 !important;
    border: 1px solid rgba(56, 189, 248, 0.24) !important;
    border-radius: 9px !important;
}
.stButton > button[kind="primary"] {
    background: linear-gradient(90deg, #2563EB 0%, #00A6E6 100%) !important;
    border: none !important;
    color: #FFFFFF !important;
    font-weight: 700 !important;
    border-radius: 10px !important;
    box-shadow: 0 4px 16px rgba(0, 166, 230, 0.28);
    transition: all 0.18s ease;
}
.stButton > button[kind="primary"]:hover {
    filter: brightness(1.08);
    transform: translateY(-1px);
}
.stButton > button[kind="secondary"] {
    background: rgba(17, 28, 51, 0.92) !important;
    border: 1px solid rgba(56, 189, 248, 0.26) !important;
    color: #E2E8F0 !important;
    border-radius: 10px !important;
    font-weight: 600 !important;
}
.stButton > button[kind="secondary"]:hover {
    border-color: #00D4FF !important;
    background: rgba(22, 37, 68, 0.96) !important;
}

/* Awareness Info Cards */
.aware-card {
    background: rgba(17, 28, 51, 0.85);
    border: 1px solid var(--border-subtle);
    border-top: 3px solid var(--accent-cyan);
    border-radius: 12px;
    padding: 1rem 1.15rem;
    margin-bottom: 0.9rem;
    height: 100%;
}
.aware-card h4 {
    margin: 0 0 0.4rem 0;
    color: #F8FAFC;
    font-size: 0.98rem;
}
.aware-card p, .aware-card li {
    color: #CBD5E1;
    font-size: 0.86rem;
    line-height: 1.5;
}

/* Empty state box */
.empty-state {
    background: rgba(17, 28, 51, 0.72);
    border: 1px dashed rgba(56, 189, 248, 0.32);
    border-radius: 16px;
    padding: 2.6rem 1.8rem;
    text-align: center;
    margin: 1rem 0;
}
.empty-state h3 { color: #F1F5F9; margin: 0.4rem 0; }
.empty-state p { color: #94A3B8; font-size: 0.92rem; max-width: 540px; margin: 0.35rem auto 0 auto; }

/* Disclaimer Banner */
.disclaimer-box {
    background: rgba(30, 58, 138, 0.18);
    border: 1px solid rgba(56, 189, 248, 0.25);
    border-left: 3px solid #38BDF8;
    border-radius: 8px;
    padding: 0.68rem 0.95rem;
    font-size: 0.82rem;
    color: #CBD5E1;
    margin-top: 0.75rem;
}
</style>
"""
