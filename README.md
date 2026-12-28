# SMS SHIELD — AI-Based SMS Phishing Detection & Awareness System

A full-stack cybersecurity web application built with **Python**, **Streamlit**, **FastAPI**, **Scikit-learn (TF-IDF + Logistic Regression)**, **SQLite**, **Plotly**, and **ReportLab**.

SMS SHIELD detects potentially fraudulent SMS messages (spam and phishing/smishing) using a hybrid engine combining Machine Learning, context-aware rule heuristics, and static-only URL analysis.

---

## Features

- **Modern Dark-Navy Cybersecurity Dashboard** built with Streamlit, Plotly, and custom CSS.
- **Live SQLite Analytics**: Dashboard metrics, classification distribution, risk score histogram, daily trend, and recent scans are queried directly from SQLite (with a clean empty state when no messages have been scanned).
- **Hybrid Detection Engine**:
  - **Machine Learning**: Trained `TF-IDF + Logistic Regression` classifier saved with Joblib (no retraining on every run).
  - **Context-Aware Rule Engine**: Checks Urgency, Account Threats, Sensitive Information Requests (carefully distinguishing genuine OTP delivery alerts from OTP theft attempts), Financial Fraud, and URL patterns.
  - **Static-Only URL Analyzer**: Inspects protocol scheme, URL shorteners, raw IP hosts, suspicious TLDs, punycode, `@` tricks, excessive subdomains, suspicious keywords, and brand lookalikes **without ever visiting, resolving, or executing submitted links**.
  - **Configurable Risk Formula**: Combines ML probabilities and de-duplicated category-capped rule scores (0–100) into `Low Risk` (0–29), `Suspicious` (30–59), and `High Risk` (60–100).
- **Rich Analysis Result Screen**: Radial risk gauge, classification badge, ML class probabilities, highlighted suspicious phrases (HTML-escaped to prevent XSS), rule findings with evidence, static URL inspection cards, detailed explanation, and safety recommendations.
- **Analysis History**: Search, filter by classification, sort by date or risk score, inspect full results, delete individual records, or clear history with confirmation.
- **PDF Report Generation**: Downloadable ReportLab PDF investigation reports containing full findings, ML breakdown, URL inspection, and recommendations.
- **Security Awareness Center**: Educational content on smishing, fake bank/KYC/parcel scams, suspicious links, OTP safety, and incident response steps.
- **FastAPI REST Backend**: Full Pydantic v2 validation, parameterized SQLite queries, exception handling, and interactive Swagger docs at `/docs`.

---

## Project Structure

```text
SMS-SHEILD/
│
├── frontend/
│   ├── app.py                  # Streamlit multi-page cybersecurity UI
│   ├── components.py           # Plotly charts, API client & UI helpers
│   └── styles.py               # Custom dark-navy CSS theme
│
├── backend/
│   ├── config.py               # Shared paths & configuration
│   ├── main.py                 # FastAPI entrypoint & error handlers
│   ├── database.py             # SQLite parameterized CRUD & dashboard queries
│   ├── schemas.py              # Pydantic request/response schemas
│   ├── pdf_report.py           # ReportLab PDF report generator
│   └── routes/
│       ├── scan.py             # POST /api/scan
│       ├── history.py          # GET/DELETE /api/history & PDF report route
│       └── dashboard.py        # GET /api/dashboard, /api/health, /api/model-info
│
├── detection/
│   ├── preprocessing.py        # Text normalization, URL extraction & ML cleaning
│   ├── tfidf.py                # Pure NumPy/SciPy TF-IDF vectorizer (no _hashing_fast DLL dependency)
│   ├── ml_model.py             # Joblib model loader & inference wrapper
│   ├── rule_engine.py          # Context-aware rule-based indicator engine
│   ├── url_analyzer.py         # Static-only URL inspection utilities
│   └── risk_engine.py          # Configurable hybrid risk scoring engine
│
├── model/
│   ├── train_model.py          # Leakage-free training & evaluation pipeline
│   ├── sms_dataset.csv         # Public labelled dataset (ham/spam/smishing)
│   └── saved_model/            # Persisted vectorizer, classifier & metadata.json
│
├── reports/                    # Generated PDF reports
├── database/                   # SQLite database (sms_shield.db)
├── tests/
│   └── test_sms_shield.py      # Unit & FastAPI integration tests
├── requirements.txt
├── README.md
└── run.py                      # Convenient dual-service launcher
```

---

## Dataset & Machine Learning Disclosure

- **Dataset**: Standardized from the public *SMS Phishing Dataset for Machine Learning and Pattern Recognition* (Mishra & Soni, `Dataset_5971.csv` — Mendeley Data DOI: `10.17632/f45bkkt8pr.1`).
- **Classes Supported**: `Legitimate` (`ham`), `Spam` (`spam`), and `Phishing` (`Smishing`).
- **Leakage Prevention**: Duplicate raw/preprocessed messages are removed **before** the stratified 80/20 train-test split. The TF-IDF vectorizer is fitted strictly on the training set.
- **Limitations**:
  - Historical English SMS corpora do not cover every regional or emerging scam pattern.
  - Class imbalance exists (majority `Legitimate` messages); `class_weight="balanced"` is applied.
  - Reported evaluation metrics reflect a held-out split of this public dataset and **do not guarantee real-world detection accuracy**.
  - Automated classifications are advisory only. A `Low Risk` / `Legitimate` result does **not** guarantee that an SMS is genuine.
  - Static URL inspection never visits or verifies destination servers.

---

## Installation

1. **Create and activate a virtual environment (recommended):**
   ```bash
   python -m venv venv
   # Windows PowerShell:
   venv\Scripts\Activate.ps1
   # macOS / Linux:
   source venv/bin/activate
   ```

2. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

3. **Train the ML model (generates `model/saved_model/`):**
   ```bash
   python model/train_model.py
   ```
   *(Pre-trained artifacts are also generated automatically by `run.py` if missing.)*

---

## Running the Application

### Option 1: Single Command Launcher
```bash
python run.py
```
Starts both FastAPI backend (`http://127.0.0.1:8000`) and Streamlit frontend (`http://127.0.0.1:8501`).

### Option 2: Separate Terminals
**Backend (FastAPI):**
```bash
uvicorn backend.main:app --reload
```
- Swagger API Docs: `http://127.0.0.1:8000/docs`

**Frontend (Streamlit):**
```bash
streamlit run frontend/app.py
```
- Web UI: `http://127.0.0.1:8501`

---

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/scan` | Analyze an SMS message and save result to SQLite |
| `GET` | `/api/history` | List scans (`search`, `classification`, `sort_by`, `limit`, `offset`) |
| `GET` | `/api/history/{id}` | Retrieve a single scan record |
| `GET` | `/api/history/{id}/report` | Download generated ReportLab PDF report |
| `DELETE` | `/api/history/{id}` | Delete an individual scan record |
| `DELETE` | `/api/history` | Clear all analysis history |
| `GET` | `/api/dashboard` | Retrieve live SQLite statistics & chart series |
| `GET` | `/api/health` | Check API, database, and ML model readiness |
| `GET` | `/api/model-info` | View trained ML model metadata and evaluation metrics |
| `GET` | `/docs` | Interactive OpenAPI / Swagger documentation |

---

## Running Tests

```bash
pytest -v
```
"# sms-sheild" 
