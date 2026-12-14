# Real-Time Cyber Threat Intelligence and Security Monitoring Platform (AegisPulse SOC)

> **3rd-Year B.E. / B.Tech. CSE (Cyber Security) Engineering Mini-Project**
> A full-stack, working Security Operations Center (SOC) web platform built with React.js, Vite, Tailwind CSS, Flask REST API, MySQL 8.0, Scikit-learn, and ReportLab PDF generation.

---

## 1. Project Introduction
**AegisPulse SOC** is a centralized cybersecurity threat intelligence and monitoring platform designed to assist SOC analysts in collecting, analyzing, classifying, and tracking cyber threat indicators (IPs, URLs, domains, hashes, and network flow anomalies). Unlike static UI templates, it implements full-stack authentication, parameterized MySQL persistence across eight relational tables, passive URL inspection, evidence-based IP reputation lookups, a Scikit-learn intrusion pattern classifier, security alert escalation, incident response tracking, and downloadable PDF/CSV reporting.

---

## 2. Abstract
Modern organizations face high volumes of heterogeneous threat telemetry—malicious IP scanners, credential-harvesting phishing URLs, brute-force authentication bursts, and anomalous network flows. Junior and academic SOC teams often struggle with fragmented CLI utilities and lack a unified console connecting threat intelligence enrichment, machine learning triage, alert monitoring, and incident reporting. This project implements a layered web architecture combining a dark-navy glassmorphic React SOC interface, a rate-limited Python Flask REST API backend, an eight-table MySQL relational database, optional live integrations with VirusTotal, AbuseIPDB, and AlienVault OTX (with clearly labeled simulated demo fallback), and a Scikit-learn classification pipeline evaluated on the public KDD Cup 1999 intrusion dataset.

---

## 3. Problem Statement
Security analysts need a unified, auditable workspace to:
1. Aggregate and filter threat indicators by severity, category, and source authenticity (`Live API` vs `Simulated Demo`).
2. Safely evaluate suspicious IP addresses and URLs without executing active offensive scans or visiting untrusted links.
3. Prioritize alerts and manage incident investigations with persistent history and audit logs.
4. Generate executive-ready PDF and CSV artifacts for academic evaluation and SOC handoffs.

---

## 4. Project Objectives
- Design an interactive, responsive enterprise-grade SOC dashboard with automatic refresh and timestamps.
- Implement authenticated analyst access (`users`) with password hashing and full audit logging (`audit_logs`).
- Integrate external threat intelligence services (VirusTotal, AbuseIPDB, AlienVault OTX) securely through server-side environment variables with rate-limit/error handling and transparent demo fallback.
- Build an evidence-driven IP Reputation Analyzer and a zero-execution passive Malicious URL Analyzer.
- Develop and document a Scikit-learn ML classification and anomaly-detection pipeline trained and evaluated on a publicly available cybersecurity dataset.
- Provide end-to-end Alert Management, Threat Analytics, Incident Tracking, and ReportLab PDF export.

---

## 5. Existing System
Traditional standalone lookup workflows suffer from:
- **Fragmentation:** Checking VirusTotal, AbuseIPDB, and AlienVault OTX manually in separate browser tabs without correlated storage.
- **Lack of Persistence & Auditability:** Ephemeral lookups do not preserve `threat_history`, investigation notes, or analyst `audit_logs`.
- **Unsafe Link Handling:** Inexperienced operators sometimes click or probe suspicious URLs directly instead of performing passive structural analysis.
- **No Closed-Loop Triage:** Threat detections are disconnected from alert acknowledgement and incident lifecycle management.

---

## 6. Proposed System
The proposed **AegisPulse SOC** platform resolves these gaps through:
- **Centralized SOC Console:** Real-time KPI cards, Threat Activity Timeline, Severity/Category charts, Geographic distribution map, and Live Intel Feed.
- **Evidence-Based Analyzers:** Private/clean IPs are never falsely marked malicious; URLs are analyzed strictly passively without outbound HTTP visits.
- **AI/ML Triage Module:** Random Forest multi-class classifier paired with Isolation Forest anomaly detection, reporting held-out test metrics transparently.
- **Relational MySQL Persistence:** Eight normalized tables with foreign keys linking users, threats, analyses, alerts, incidents, threat history, and audit trails.

---

## 7. System Architecture

```text
+-------------------------------------------------------------------+
|                   React 18 + Vite + Tailwind UI                   |
|  Dashboard | Threat Intel | IP/URL Analyzers | AI ML | Alerts/Inc |
+---------------------------------+---------------------------------+
                                  | HTTPS / JSON (JWT Bearer Auth)
                                  v
+-------------------------------------------------------------------+
|                   Flask REST API + Flask-Limiter                  |
|  Auth & RBAC | Validators | PDF Engine | Threat Intel Orchestrator|
+--------+-------------------------+--------------------+-----------+
         |                         |                    |
         v                         v                    v
+-----------------+     +--------------------+   +------------------+
|  MySQL 8.0 DB   |     |  Scikit-learn ML   |   | External Intel   |
| 8 Core Tables & |     | RandomForest +     |   | VirusTotal /     |
| Foreign Keys    |     | IsolationForest    |   | AbuseIPDB / OTX  |
+-----------------+     +--------------------+   +------------------+
```

---

## 8. Hardware Requirements
- **Processor:** Dual-Core / Quad-Core CPU (Intel Core i3 / AMD Ryzen 3 or higher)
- **RAM:** Minimum 4 GB (8 GB recommended for ML training & local dev servers)
- **Storage:** Minimum 2 GB free disk space (for dependencies, dataset cache, and PDF reports)
- **Network:** Internet connection for initial package installation and optional external threat API queries

---

## 9. Software Requirements
- **Operating System:** Windows 10/11, Linux, or macOS
- **Runtime:** Python 3.11+ and Node.js 18+ (`npm` 9+)
- **Database:** MySQL Server 8.0+
- **Browser:** Modern Chromium/Firefox/Edge browser

---

## 10. Technology Stack
| Layer | Technologies |
| --- | --- |
| **Frontend** | React 18, Vite 5, Tailwind CSS 3, Lucide React, Framer Motion, Recharts, Axios |
| **Backend** | Python 3.13, Flask 3.1, Flask-Cors, Flask-Limiter, PyJWT, Werkzeug Security, ReportLab |
| **Database** | MySQL 8.0, PyMySQL (100% parameterized queries) |
| **AI / ML** | Scikit-learn, Pandas, NumPy, Joblib |
| **External APIs** | VirusTotal v3, AbuseIPDB v2, AlienVault OTX (optional; clearly labeled Demo fallback) |

---

## 11. Database Design
Schema defined in [`database/schema.sql`](database/schema.sql) (`cyber_threat_intel`):
1. `users` — Analyst accounts, salted password hashes, roles, timestamps.
2. `threats` — Collected IOCs (`IP`, `URL`, `Domain`, `Hash`), severity, confidence, source, `is_simulated` flag.
3. `ip_analysis` — IPv4/IPv6 validation, ASN/ISP/country metadata, classification, evidence JSON.
4. `url_analysis` — Extracted domain/TLD, passive heuristic findings, risk score (0–100), classification.
5. `security_alerts` — Categorized alerts (`Suspicious IP`, `Malicious URL`, `Phishing Activity`, `Unusual Network Activity`, `Potential Security Incident`) with `New` / `Acknowledged` / `Resolved` status.
6. `incidents` — Investigation reports (`New`, `Investigating`, `Resolved`, `Closed`) with timestamped investigation notes JSON.
7. `threat_history` — Audit trail of severity/status updates per threat (`FOREIGN KEY (threat_id)`).
8. `audit_logs` — Security audit events across logins, registrations, IOC analyses, alert updates, incidents, and PDF exports.

---

## 12. Installation Instructions

### Step 1: Configure Environment Variables
```bash
cd cyber-threat-intelligence
cp .env.example .env
```
Edit `.env` and set your MySQL credentials (`DB_HOST`, `DB_PORT`, `DB_USER`, `DB_PASSWORD`, `DB_NAME`) and strong `SECRET_KEY` / `JWT_SECRET_KEY`. Optionally add `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, or `ALIENVAULT_OTX_API_KEY`.

### Step 2: Initialize MySQL Database
Ensure MySQL 8.0 is running, then load the schema (or let `backend/app.py` initialize it automatically on startup):
```bash
mysql -u root -p < database/schema.sql
```

### Step 3: Backend Setup & ML Training
```bash
cd backend
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m ml.train_pipeline
```

### Step 4: Frontend Setup
```bash
cd ../frontend
npm install
```

---

## 13. Execution Instructions

### Terminal 1 — Start Flask Backend (Port 5000)
```bash
cd cyber-threat-intelligence/backend
.\.venv\Scripts\python.exe app.py
```

### Terminal 2 — Start React Vite Frontend (Port 5173)
```bash
cd cyber-threat-intelligence/frontend
npm run dev
```
Open `http://localhost:5173` in your browser.
Default seeded analyst credentials (auto-seeded on first startup):
- **Email:** `analyst@aegispulse.local`
- **Password:** `Analyst@2026!`

---

## 14. API Documentation
All endpoints except `/api/health`, `/api/auth/login`, and `/api/auth/register` require `Authorization: Bearer <token>`.

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `GET` | `/api/health` | MySQL connectivity & external API configuration check |
| `POST` | `/api/auth/register` | Register a new SOC analyst |
| `POST` | `/api/auth/login` | Authenticate analyst and issue JWT |
| `POST` | `/api/auth/logout` | Log sign-out audit event |
| `GET` / `PATCH` | `/api/auth/me`, `/api/auth/profile` | Fetch / update analyst profile |
| `GET` | `/api/dashboard` | Top 6 KPIs, timeline, severity/category/geo charts, live feed |
| `GET` / `POST` | `/api/threats` | List, filter, sort, or add IOC records |
| `PATCH` / `GET` | `/api/threats/<id>`, `/api/threats/<id>/history` | Update threat status and view history |
| `POST` | `/api/threats/sync` | Sync live AbuseIPDB blacklist or simulated demo feed |
| `POST` / `GET` | `/api/ip/analyze`, `/api/ip/history` | Validate & inspect IP reputation |
| `POST` / `GET` | `/api/url/analyze`, `/api/url/history` | Passive URL validation, domain extraction & phishing analysis |
| `GET` / `POST` | `/api/ml/metrics`, `/api/ml/classify` | Retrieve ML test metrics & classify threat feature vectors |
| `GET` / `POST` / `PATCH` | `/api/alerts`, `/api/alerts/<id>` | Create, filter, acknowledge, or resolve alerts |
| `GET` | `/api/analytics` | Daily/weekly/monthly trend statistics & top IOCs |
| `GET` / `POST` / `PATCH` | `/api/incidents`, `/api/incidents/<id>` | Incident lifecycle & investigation notes |
| `GET` / `POST` | `/api/reports`, `/api/reports/generate` | Generate & list ReportLab PDF reports |
| `GET` | `/api/reports/download/<filename>` | Download generated PDF report |
| `GET` | `/api/search?q=<term>` | Global search across Threats, IPs, URLs, Alerts, Incidents |

---

## 15. Testing Details
Automated integration and security tests reside in `backend/tests/test_soc_platform.py`.
Run with:
```bash
cd cyber-threat-intelligence/backend
.\.venv\Scripts\python.exe -m pytest -v
```
Covered scenarios:
- MySQL connectivity and presence of all 8 required tables
- User registration validation, password hashing, login, and protected route enforcement
- Dashboard KPI and visualization payloads
- IP validation (`999.999.999.999` rejected, `192.168.1.50` private, `8.8.8.8` never falsely flagged)
- Passive URL validation (`javascript:` rejected, safe vs phishing classification)
- Scikit-learn ML classification & held-out evaluation metrics
- Security alert creation, acknowledgement, and resolution
- Incident creation, status transition, and investigation note logging
- PDF generation (`%PDF` header validation) and download
- Analytics & global search endpoints
- Upstream external API timeout/error fallback to clearly labeled simulated mode

---

## 16. Future Enhancements
- Real-time WebSocket push streaming for sub-second SOC event ingestion.
- Integration with SIEM log forwarders (Syslog / Elastic / Wazuh).
- STIX 2.1 / TAXII 2.1 standardized threat indicator import and export.
- Multi-factor authentication (TOTP) and granular role-based approval workflows.

---

## 17. Conclusion
**AegisPulse SOC** delivers a complete, working, full-stack cybersecurity monitoring platform tailored for undergraduate cybersecurity demonstration and real operational workflows—combining disciplined input validation, MySQL auditability, transparent threat intelligence integration, ML pattern classification, and executive reporting.
