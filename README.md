# Security Log Analyzer

A centralized SOC dashboard for log monitoring, threat detection and incident analysis.

Security Log Analyzer is a defensive security project designed to collect, analyze and monitor security logs through a centralized dashboard. It helps security analysts identify suspicious activities, investigate alerts and manage security incidents.

## Key Features

- **Log Analysis:** Parse and analyze SSH and Apache logs.
- **Threat Detection:** Rule-based detection of suspicious activities.
- **Alert Management:** Identify and review security alerts.
- **Risk Scoring:** Assign risk scores and severity levels.
- **Incident Management:** Track and investigate security incidents.
- **Threat Intelligence:** Provider-independent threat intelligence integration with local and VirusTotal support.
- **MITRE ATT&CK Mapping:** Map detected activities to relevant techniques.
- **Real-Time Updates:** WebSocket-based communication.
- **SOC Dashboard:** Visualize security events and incident information.
- **Authentication:** Secure API authentication.

## Technology Stack

| Component | Technologies |
|---|---|
| Frontend | React, Vite, JavaScript |
| Backend | Python, FastAPI |
| Database | PostgreSQL |
| ORM | SQLAlchemy |
| HTTP Client | HTTPX |
| Threat Intelligence | VirusTotal API (optional) |
| Real-Time Communication | WebSockets |
| Styling & Charts | CSS, Recharts |

## Project Structure

```text
security-log-analyzer/
├── app/
│   ├── analytics.py
│   ├── correlator.py
│   ├── detector.py
│   ├── ioc.py
│   ├── mitre.py
│   ├── parser.py
│   └── scoring.py
├── backend/
│   ├── auth.py
│   ├── database.py
│   ├── incident_store.py
│   ├── main.py
│   ├── models.py
│   ├── risk_enrichment.py
│   ├── threat_intelligence.py
│   ├── threat_intelligence_router.py
│   ├── websocket_manager.py
│   └── requirements.txt
├── frontend/
│   ├── public/
│   ├── src/
│   ├── package.json
│   └── package-lock.json
├── .env.example
├── .gitignore
├── main.py
└── README.md
```

## Prerequisites

- Python 3.10 or later
- Node.js and npm
- PostgreSQL
- Git

## Installation and Setup

### 1. Clone the repository

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
cd security-log-analyzer
```

### 2. Create a Python virtual environment

```bash
python -m venv venv
```

Activate it on Windows PowerShell:

```powershell
.\venv\Scripts\Activate.ps1
```

### 3. Install backend dependencies

```bash
pip install -r backend/requirements.txt
```

### 4. Configure environment variables

Create a `.env` file in the project root using `.env.example` as a reference.

Configure your PostgreSQL connection:

```env
DATABASE_URL=postgresql+psycopg2://postgres:YOUR_PASSWORD@localhost:5432/security_log_analyzer
THREAT_INTEL_PROVIDER=local
THREAT_INTEL_CACHE_HOURS=24
VIRUSTOTAL_API_KEY=
```

Replace the placeholder with your own database credentials. Never commit your actual `.env` file.

### 5. Start the backend

```bash
uvicorn backend.main:app --reload
```

API documentation:

```text
http://127.0.0.1:8000/docs
```

### 6. Install frontend dependencies

Open another terminal:

```bash
cd frontend
npm install
```

### 7. Start the frontend

```bash
npm run dev
```

Open the local URL displayed by Vite in your terminal.

## Security Notes

- Never upload `.env` files or API keys.
- Use strong database credentials.
- Keep dependencies updated.
- Use sanitized sample logs for demonstrations.
- Run this project only in authorized environments.
- VirusTotal integration requires an appropriately configured API key.

## Detection Capabilities

The project includes rule-based detection for suspicious activities such as:

- SSH brute-force attempts
- Password spraying
- HTTP 404 enumeration
- Suspicious web requests
- Sensitive endpoint access

Detection results are based on configured rules and analysis logic; this project does not claim to use a trained machine-learning model.

## Project Status

Development project — features and integrations are subject to testing and improvement.

## Disclaimer

This project is developed for educational and defensive cybersecurity purposes. Use it only on systems and logs you are authorized to monitor.

## Author

**Siddharth Singh**

Cybersecurity Student | Aspiring Security Analyst
