# 🛡️ PassiveScanner — Vulnerability Scanner Project

> An educational cybersecurity project featuring an intentionally vulnerable company website and a passive vulnerability scanner with a web dashboard and CVSS scoring.

---

## 📁 Project Structure

```
Vuln scanner/
├── README.md                        ← You are here
│
├── vulnerable-site/                 ← Phase 1: NexaCorp (intentionally vulnerable website)
│   ├── app.py                       ← Flask backend with planted vulnerabilities
│   ├── requirements.txt             ← Python dependencies (Flask)
│   ├── static/
│   │   └── css/style.css            ← Company website styling
│   └── templates/
│       ├── index.html               ← Home page (outdated jQuery, HTML comment with creds)
│       ├── about.html               ← About page (internal URL leaked in comment)
│       ├── contact.html             ← Contact page
│       └── login.html               ← Login page (default creds in HTML comment, insecure cookie)
│
└── scanner/                         ← Phase 2: PassiveScanner web app
    ├── app.py                       ← Flask web app (dashboard + REST API)
    ├── scanner_engine.py            ← Passive scanning logic (all 10 checks)
    ├── n8n_workflow.json            ← n8n workflow (optional, import into n8n)
    ├── requirements.txt             ← Python dependencies (Flask, requests, beautifulsoup4)
    ├── static/
    │   └── css/style.css            ← Dark security dashboard UI
    └── templates/
        ├── index.html               ← Scanner dashboard (URL input)
        └── report.html              ← Scan report (CVSS scores, findings, remediation)
```

---

## Prerequisites

- **Python 3.10+** — [Download here](https://www.python.org/downloads/)
- **pip** — comes with Python
- **n8n** *(optional)* — only needed for the n8n integration feature

---

## Getting Started

### Step 1 — Install Dependencies

Open **two separate terminals**.

**Terminal 1 — Vulnerable site:**
```powershell
cd "Vuln scanner\vulnerable-site"
pip install -r requirements.txt
```

**Terminal 2 — Scanner:**
```powershell
cd "Vuln scanner\scanner"
pip install -r requirements.txt
```

---

### Step 2 — Start the Vulnerable Website

```powershell
cd "Vuln scanner\vulnerable-site"
python app.py
```

The NexaCorp website will be available at:
**http://localhost:5001**

---

### Step 3 — Start the Scanner Dashboard

```powershell
cd "Vuln scanner\scanner"
python app.py
```

The PassiveScanner dashboard will be available at:
**http://localhost:5002**

---

### Step 4 — Run Your First Scan

1. Open **http://localhost:5002** in your browser
2. Enter `http://localhost:5001` in the URL field
3. Click **Scan**
4. The report page loads with all discovered vulnerabilities, CVSS scores, and remediation tips

---

## Phase 1 — NexaCorp Vulnerable Website

NexaCorp is a fake company website built with **Flask** and intentionally configured with **10 real-world security vulnerabilities**. All vulnerabilities are passively detectable — no active exploitation needed.

### Pages

| Route | Description |
|-------|-------------|
| `http://localhost:5001/` | Home page |
| `http://localhost:5001/about` | About page |
| `http://localhost:5001/contact` | Contact page |
| `http://localhost:5001/login` | Login page |
| `http://localhost:5001/robots.txt` | Exposes sensitive paths |
| `http://localhost:5001/backup/` | Simulated directory listing |

### Planted Vulnerabilities

| # | Vulnerability | CVSS Score | Severity | How It's Detected |
|---|--------------|:----------:|:--------:|-------------------|
| 1 | Missing `X-Frame-Options` Header | 6.1 | Medium | HTTP response header check |
| 2 | Missing `Content-Security-Policy` Header | 6.5 | Medium | HTTP response header check |
| 3 | Missing `X-Content-Type-Options` Header | 5.3 | Medium | HTTP response header check |
| 4 | Missing `Strict-Transport-Security` (HSTS) | 7.4 | High | HTTP response header check |
| 5 | Server Version Disclosure | 5.3 | Medium | `Server` response header |
| 6 | Insecure Cookies (no `HttpOnly` / `Secure`) | 7.5 | High | `Set-Cookie` header check |
| 7 | Sensitive Paths in `robots.txt` | 5.3 | Medium | Fetch and parse robots.txt |
| 8 | Directory Listing Enabled at `/backup/` | 7.5 | High | HTML response body check |
| 9 | Credentials/Secrets in HTML Comments | 4.3 | Medium | HTML source inspection |
| 10 | Outdated jQuery 1.6.4 in `<script>` tags | 6.1 | Medium | HTML source inspection |

---

## Phase 2 — PassiveScanner Web App

A clean, dark-themed security dashboard built with **Flask**. Enter any URL and get a full vulnerability report in seconds.

### How It Works

```
User enters URL
      |
      v
Flask app.py receives the form submission
      |
      v
scanner_engine.py runs all 10 passive checks
  |-- Fetches the target URL (HTTP GET only — no active attacks)
  |-- Inspects HTTP response headers
  |-- Parses HTML source with BeautifulSoup
  |-- Fetches /robots.txt
  |-- Probes common paths (/backup/, /uploads/, etc.)
      |
      v
Results collected with CVSS score per finding
      |
      v
Report rendered in report.html
```

### Scanner Checks (Passive Only)

The scanner performs **read-only HTTP requests** — it never modifies data, sends payloads, or performs active attacks.

| Check | What It Looks At |
|-------|-----------------|
| Security Headers | HTTP response headers for `X-Frame-Options`, `CSP`, `X-Content-Type-Options`, `HSTS` |
| Server Disclosure | `Server` header for version numbers (e.g., `Apache/2.2.14`) |
| Cookie Flags | `Set-Cookie` headers for missing `HttpOnly` and `Secure` attributes |
| robots.txt | Fetches `/robots.txt` and scans for sensitive path keywords |
| Directory Listing | Probes `/backup/`, `/uploads/`, `/files/` for open directory listings |
| HTML Comments | Parses HTML source for comments containing passwords, tokens, API keys, internal URLs |
| Outdated Libraries | Scans `<script>` tags for known outdated JS library versions (jQuery, Bootstrap, etc.) |

### CVSS Severity Scale

| Score Range | Severity |
|:-----------:|:--------:|
| 9.0 – 10.0 | Critical |
| 7.0 – 8.9 | High |
| 4.0 – 6.9 | Medium |
| 0.1 – 3.9 | Low |
| 0.0 | None |

### REST API

The scanner also exposes a JSON API — useful for automation or integration with other tools.

**Trigger a scan:**
```http
POST http://localhost:5002/api/scan
Content-Type: application/json

{
  "url": "http://localhost:5001"
}
```

**Example response:**
```json
{
  "scan_id": "abc-123",
  "scanned_at": "2024-01-15 10:30:00",
  "meta": {
    "url": "http://localhost:5001",
    "status": "ok",
    "pages_checked": ["http://localhost:5001", "http://localhost:5001/robots.txt"]
  },
  "summary": {
    "total": 9,
    "critical": 0,
    "high": 3,
    "medium": 6,
    "low": 0,
    "overall_score": 7.5,
    "overall_severity": "High"
  },
  "findings": [
    {
      "id": "insecure_cookie",
      "name": "Insecure Cookie Flags (Missing HttpOnly / Secure)",
      "cvss": 7.5,
      "severity": "High",
      "cwe": "CWE-614",
      "evidence": "session_id (missing: HttpOnly, Secure)",
      "remediation": "Set HttpOnly and Secure flags on all sensitive cookies."
    }
  ]
}
```

**Get a stored result by ID:**
```http
GET http://localhost:5002/api/results/<scan_id>
```

**Health check:**
```http
GET http://localhost:5002/api/health
```

---

## n8n Integration (Optional)

n8n is a workflow automation tool. When connected, scans are routed through an n8n workflow which lets you extend the scanner with notifications, logging, and more.

### Setup

1. Install and run [n8n](https://n8n.io/)
2. In the n8n UI go to **Workflows → Import from JSON**
3. Import `scanner/n8n_workflow.json`
4. Click **Activate** on the workflow
5. In `scanner/app.py`, change:
   ```python
   N8N_ENABLED = False   # change this to True
   ```
6. Restart the scanner

### n8n Workflow Flow

```
[POST /webhook/passive-scan]   <- entry point (n8n webhook)
         |
         v
  Prepare Scan Request         <- extract url + scan_id from body
         |
         v
  Call PassiveScanner API      <- POST http://localhost:5002/api/scan
         |
         v
    Format Results             <- clean up the JSON response
         |
         v
  Respond to Webhook           <- return results to the original caller
```

You can extend this workflow in n8n to add:
- Email alerts for High / Critical findings
- Slack or Teams notifications
- Save results to a database
- Export reports to Google Sheets

---

## Security and Ethical Notice

> **This project is for educational purposes only.**

- The vulnerabilities in `vulnerable-site/` are **intentionally planted** for learning passive scanning
- Only scan websites you **own or have explicit permission** to test
- The scanner performs **passive, read-only** checks only — it does not exploit any vulnerabilities
- Do **not** deploy the vulnerable site on a public server or production environment

---

## Tech Stack

| Component | Technology |
|-----------|-----------|
| Vulnerable Site Backend | Python, Flask |
| Scanner Backend | Python, Flask, Requests, BeautifulSoup4 |
| Frontend / UI | HTML, CSS (custom dark theme) |
| Workflow Automation | n8n (optional) |
| Vulnerability Standard | CVSS v3.1 scores |
| Weakness Classification | CWE (Common Weakness Enumeration) |

---

## Quick Reference

| What | Command / URL |
|------|--------------|
| Start vulnerable site | `python vulnerable-site/app.py` |
| Start scanner | `python scanner/app.py` |
| Open scanner dashboard | http://localhost:5002 |
| Open vulnerable site | http://localhost:5001 |
| Scan via API | `POST http://localhost:5002/api/scan` |
| Health check | `GET http://localhost:5002/api/health` |

---

## 👤 Author

**Shahinsha CK** — [GitHub](https://github.com/shahinsha197) · [LinkedIn](https://www.linkedin.com/in/shahinsha-ck-841923280)
