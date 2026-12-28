# CyberGuard Backend — AI-Enhanced Cybersecurity Assessment Platform

[![Python 3.12](https://img.shields.io/badge/python-3.12-blue.svg)](https://www.python.org/downloads/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110+-009688.svg)](https://fastapi.tiangolo.com)
[![Pydantic v2](https://img.shields.io/badge/Pydantic-v2.7+-E92063.svg)](https://docs.pydantic.dev/)
[![Tests](https://img.shields.io/badge/tests-70%20passed-brightgreen.svg)]()
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Backend API service for **CyberGuard**, a full-stack AI-enhanced cybersecurity assessment platform developed as a **Final Year Project (Software Engineering, University of Sargodha)**.

The system evaluates everyday user cybersecurity across passwords, URLs, emails, and security habits, combining them into an explainable composite risk score alongside ML model verdicts, cryptographic demonstrations, and anomaly telemetry.

---

## Key Architectural Principles

1. **Strict Client-Side Password Analysis:** Raw passwords are never transmitted across the network or stored in databases. The `/analyze/password` endpoint enforces this at the schema validation layer: any payload containing a `password` field is rejected with HTTP `422 Unprocessable Entity` (`RAW_PASSWORD_NOT_ALLOWED`). Only client-extracted feature vectors are accepted.
2. **String-Only URL Inspection:** The URL analyzer never performs DNS resolution, HTTP fetches, or socket connections to candidate URLs. All analyses are strictly lexical, structural, and heuristic.
3. **100% Offline & Local Operation:** No external paid APIs, no third-party cloud analytics, and no secret keys in source control. ML models and metrics are trained offline and served locally from disk.
4. **Dual MongoDB & In-Memory Storage Adapter:** Automatically connects to local MongoDB via `AsyncIOMotorClient`, or gracefully falls back to a thread-safe asynchronous in-memory datastore when running in air-gapped or containerless development environments.
5. **Exact Frontend API Parity:** Fully swappable with the finished React 18 + Vite frontend adapter (`src/api/client.js`). Setting `VITE_USE_MOCK=false` and `VITE_API_BASE_URL=http://localhost:8000` allows the frontend to run end-to-end against this backend with zero frontend code modifications.

---

## Tech Stack

| Layer | Technology |
|---|---|
| **Framework** | FastAPI, Uvicorn, Starlette |
| **Data Validation** | Pydantic v2, Pydantic-Settings |
| **Database** | MongoDB via PyMongo & Motor (`AsyncIOMotorClient`) with in-memory fallback |
| **Authentication** | Argon2id (`argon2-cffi`), JWT (`PyJWT[crypto]`), HTTP Bearer |
| **Rate Limiting** | SlowAPI (in-memory sliding window) |
| **Cryptography** | Python `cryptography` (AES-256-GCM, RSA-OAEP, ECDSA P-256, PBKDF2), `hashlib` (SHA-256, SHA-512, SHA-3, MD5) |
| **Machine Learning** | scikit-learn, XGBoost, NumPy, Pandas, Joblib, `zxcvbn` |
| **Quality & Tests** | pytest, pytest-asyncio, HTTPX, Ruff, Black |

---

## Directory Structure

```
cyberguard-backend/
├── app/
│   ├── core/
│   │   ├── config.py         # Pydantic v2 application settings (.env support)
│   │   ├── deps.py           # Dependency injection (DB, auth)
│   │   ├── logging.py        # Request logging middleware with credential redaction
│   │   ├── rate_limit.py     # SlowAPI limiter configuration
│   │   └── security.py       # Argon2id password hashing and JWT token handling
│   ├── db/
│   │   ├── mongo.py          # MongoDB client with async in-memory fallback
│   │   └── indexes.py        # Database indexing setup
│   ├── schemas/              # Pydantic request/response schemas (camelCase + snake_case)
│   │   ├── auth.py
│   │   ├── analyze.py
│   │   ├── risk.py
│   │   ├── crypto.py
│   │   ├── ml.py
│   │   └── anomaly.py
│   ├── services/             # Core cybersecurity algorithms & logic
│   │   ├── entropy.py        # Shannon entropy & pattern detection
│   │   ├── levenshtein.py    # Normalized homoglyph Levenshtein distance
│   │   ├── keyword_scan.py   # Multi-pattern Aho-Corasick keyword scanner
│   │   ├── bloom_filter.py   # Bit-array Bloom filter for common passwords
│   │   ├── url_heuristics.py # String-only URL inspection engine
│   │   ├── practices.py      # Questionnaire scoring logic
│   │   ├── recommendations.py# Prioritized recommendation generation
│   │   ├── risk_engine.py    # Weighted composite scoring & ML risk prediction
│   │   ├── crypto_ops.py     # Cryptographic lab mirror operations
│   │   ├── ml_metrics.py     # ML Lab training metrics metadata
│   │   └── model_registry.py # Local ML model runtime loader
│   ├── routers/              # API endpoints
│   │   ├── auth.py           # /auth/register, /auth/login, /auth/me
│   │   ├── analyze.py        # /analyze/password, /analyze/url, /analyze/email
│   │   ├── risk.py           # /risk/assess, /risk/history, DELETE /risk/history/{id}
│   │   ├── crypto.py         # /crypto/{operation}
│   │   ├── ml.py             # /ml/metrics/{module}
│   │   └── anomaly.py        # /anomaly/events
│   ├── __init__.py
│   └── main.py               # FastAPI application entry point, CORS, exception handlers
├── artifacts/                # Persisted ML and algorithmic artifacts
│   ├── models/               # Serialized .joblib trained models
│   ├── metrics/              # JSON training metrics for ML Lab tabs
│   └── bloom/                # Serialized common_passwords.bloom bit-array
├── ml/                       # Offline machine learning training pipeline
│   ├── common.py             # Feature extraction and synthetic generators
│   ├── train_url.py          # URL phishing classifier
│   ├── train_email.py        # Email threat NLP classifier
│   ├── train_password.py     # Password structural resilience classifier
│   ├── train_anomaly.py      # IAM login anomaly Isolation Forest
│   ├── train_risk.py         # Compound cyber risk Decision Tree
│   └── train_intrusion.py    # Network intrusion detection model
├── scripts/
│   ├── seed_demo.py          # Seeds canonical demo accounts
│   └── train_all.py          # Orchestrates training of all ML models
├── tests/
│   ├── conftest.py           # Pytest fixtures and test environment setup
│   ├── test_algorithms.py    # Unit tests for algorithms (entropy, levenshtein, etc.)
│   └── test_api.py           # API integration and contract tests
├── Dockerfile                # Production container specification
├── docker-compose.yml        # Orchestration with MongoDB 7.0
├── Makefile                  # Developer workflow commands
├── pytest.ini                # Pytest configuration
├── requirements.txt          # Python dependencies
└── .env.example              # Environment variables template
```

---

## API Contract Specification

All endpoints communicate via JSON without a version prefix.

### 1. Authentication
- `POST /auth/register` — Create a new account (`email`, `password`, `name`). Returns `201 Created` with `{ "token": "...", "user": {...} }`.
- `POST /auth/login` — Authenticate user. Returns `{ "token": "...", "user": {...} }`.
- `GET /auth/me` — Return authenticated user profile. Requires Bearer token.

**Pre-seeded Demo Accounts:**
- `demo@cyberguard.io` / `CyberGuard!2026`
- `demo@cyberguard.app` / `Demo@12345`

### 2. Analyzers
- `POST /analyze/password` — Accepts structural feature vectors only:
  ```json
  {
    "length": 14,
    "upper": 2,
    "lower": 8,
    "digits": 2,
    "symbols": 2,
    "entropy": 3.8,
    "hasRepeats": false,
    "hasSequences": false,
    "isCommon": false
  }
  ```
  *Note:* Submitting a `"password"` field returns HTTP `422` with code `RAW_PASSWORD_NOT_ALLOWED`.
- `POST /analyze/url` — Accepts `{ "url": "..." }`. Returns heuristic indicators, typosquatting checks, domain entropy, and blended phishing probability. The URL is never fetched.
- `POST /analyze/email` — Accepts `{ "text": "..." }`. Runs multi-pattern Aho-Corasick matching and returns character offsets (`startIndex`, `endIndex`) for inline highlighting alongside NLP classification signals.

### 3. Risk Engine
- `POST /risk/assess` — Accepts individual module scores and optional weights:
  ```json
  {
    "scores": { "password": 75, "url": 80, "email": 65, "practices": 85 },
    "weights": { "password": 0.25, "url": 0.25, "email": 0.25, "practices": 0.25 }
  }
  ```
  Returns `compositeScore`, `mlRiskScore`, `riskLevel` (`Low` / `Moderate` / `High` / `Critical`), and prioritized recommendations. Saves record to history.
- `GET /risk/history` — Returns assessment records. Returns `AssessmentRecord[]` array by default (matching frontend mock) or paginated `{ "items": [...], "total": ... }` if `limit`/`offset`/`paged=true` is passed.
- `DELETE /risk/history/{id}` — Delete a specific assessment record.

### 4. Crypto & Hash Lab
- `POST /crypto/{operation}`:
  - `hash` — SHA-256, SHA-512, SHA-3, MD5 & SHA-1 (with deprecation warnings).
  - `hmac` — Secret-keyed message authentication code.
  - `aes-encrypt` / `aes-decrypt` — AES-256-GCM authenticated encryption with PBKDF2 key derivation.
  - `rsa-keygen` — 2048-bit RSA-OAEP keypair generation in PEM format.
  - `password-benchmark` — PBKDF2-HMAC-SHA256 iteration timing benchmark.

### 5. ML Lab & Anomaly Telemetry
- `GET /ml/metrics/{module}` — Returns dataset metadata, confusion matrix, ROC curve coordinates, feature importances, and model comparisons for `url`, `email`, `password`, `login-anomaly`, and `intrusion`.
- `GET /anomaly/events` — Returns simulated enterprise IAM login telemetry with anomaly scores and suspicious indicators.

---

## Getting Started

### Prerequisites
- Python 3.11 or higher
- (Optional) Docker and Docker Compose

### Local Development Setup

1. **Clone the repository and navigate to the backend:**
   ```bash
   cd cyberguard-backend
   ```

2. **Create and activate a virtual environment:**
   ```bash
   # Windows PowerShell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1

   # Linux / macOS
   python3 -m venv .venv
   source .venv/bin/activate
   ```

3. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

4. **Configure environment variables:**
   ```bash
   copy .env.example .env
   ```

5. **Train offline ML models (optional, fallback models are built-in):**
   ```bash
   python -m scripts.train_all --synthetic
   ```

6. **Seed demo user accounts:**
   ```bash
   python -m scripts.seed_demo
   ```

7. **Run the development server:**
   ```bash
   uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
   ```
   The interactive Swagger documentation will be available at [http://localhost:8000/docs](http://localhost:8000/docs).

---

## Running Tests

Run the complete test suite (70 tests covering algorithms and API endpoints):
```bash
pytest -v
```

Run algorithm unit tests only:
```bash
pytest tests/test_algorithms.py -v
```

Run API integration and contract tests:
```bash
pytest tests/test_api.py -v
```

---

## Docker Deployment

To launch the full stack with MongoDB and the API container:
```bash
docker compose up -d --build
```
Verify logs:
```bash
docker compose logs -f api
```

---

## Connecting the Frontend

In the `cyberguard-frontend` project:
1. Open `.env` (or create one):
   ```ini
   VITE_USE_MOCK=false
   VITE_API_BASE_URL=http://localhost:8000
   ```
2. Start the frontend:
   ```bash
   npm run dev
   ```
3. Navigate to `http://localhost:5173`. The application is now fully communicating with this FastAPI backend!
