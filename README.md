# FraudShield — Transaction Anomaly Detection Engine

A prototype backend service and investigation dashboard that evaluates payment transactions against configurable anomaly detection rules, assigns risk scores (`0–100`) and risk levels (`LOW`, `MEDIUM`, `HIGH`), explains rule-level score contributions, performs rolling time-window analysis, and manages an analyst review workflow with a tamper-evident SHA-256 audit log.

> **Disclaimer:** Prototype for transaction anomaly detection and review workflows — not a production payment decision system.

---

## Key Features
- **Transaction Ingestion & Idempotency**: `POST /transactions` and `POST /transactions/batch` with optional `external_id` deduplication.
- **Dry-Run Scoring**: `POST /transactions/score` evaluates a transaction against user history without persisting.
- **7 Configurable Detection Rules** (`GET /rules`, `PUT /rules`):
  1. `HIGH_AMOUNT` — Single transaction exceeds configurable threshold (default `5000.0`).
  2. `USER_AMOUNT_SPIKE` — Amount exceeds multiplier of the user's historical average (default `3.0x`).
  3. `RAPID_REPEATED_TRANSACTIONS` — Burst of transactions within a rolling time window (default `3+` in `300s`).
  4. `SUDDEN_LOCATION_CHANGE` — Location change within a rolling window (default `3600s`).
  5. `ROLLING_WINDOW_VOLUME` — Cumulative rolling 24h volume exceeds threshold (default `10000.0`).
  6. `STATISTICAL_ZSCORE_ANOMALY` — Pure-Python Z-score deviation vs user's historical distribution (default `>= 2.5`).
  7. `STRUCTURING_DETECTION` — Detects smurfing (multiple near-threshold transactions between `70%–99.9%` of `high_amount_threshold`).
- **Explainable Scoring & Actionability**: Returns `risk_score`, `risk_level`, `recommended_action` (`AUTO_APPROVE`, `QUEUE_FOR_REVIEW`, `HOLD_AND_ESCALATE`), `summary`, and per-rule `rule_contributions`.
- **Analyst Review Workflow & SHA-256 Audit Chain**: `PATCH /transactions/{tx_id}/review` marks flagged transactions as `REVIEWED`, `CONFIRMED_SUSPICIOUS`, or `CLEARED` while chaining every transition in a verifiable SHA-256 audit log (`GET /audit/verify`).
- **Security Controls**: `X-API-Key` authentication on privileged endpoints (`FRAUDSHIELD_API_KEY`, default `fraudshield-dev-key`), sliding-window rate limiting (`429 Too Many Requests`), strict `Content-Security-Policy` headers, XSS-escaped dashboard UI, and SQLite WAL persistence.
- **Interactive Dashboard & API Docs**: Glassmorphism UI at `/`, Swagger UI at `/docs`, ReDoc at `/redoc`, and Postman collection at `docs/postman_collection.json`.

---

## Build & Run Instructions

### 1. Install Dependencies
```bash
cd FraudShield
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# macOS/Linux:
# source .venv/bin/activate

pip install -r requirements.txt
```

### 2. Start the Server
```bash
uvicorn app.main:app --reload
```
- **Dashboard UI**: `http://127.0.0.1:8000/`
- **Swagger UI**: `http://127.0.0.1:8000/docs`
- **ReDoc**: `http://127.0.0.1:8000/redoc`

### 3. Run Automated Tests
```bash
python -m pytest -v
```

---

## API Testing Examples (cURL)

Protected endpoints (`/dataset/load`, `/transactions/{id}/review`, `PUT /rules`) require `X-API-Key: fraudshield-dev-key` (override via `FRAUDSHIELD_API_KEY` env var).

### Load Supplied Sample Dataset (`data/sample_transactions.json`)
```bash
curl -X POST http://127.0.0.1:8000/dataset/load \
  -H "X-API-Key: fraudshield-dev-key"
```

### Submit & Score a Transaction
```bash
curl -X POST http://127.0.0.1:8000/transactions \
  -H "Content-Type: application/json" \
  -d '{
    "external_id": "demo-tx-100",
    "user": "alice",
    "amount": 6500.0,
    "timestamp": "2026-12-09T10:00:00Z",
    "location": "London",
    "channel": "web"
  }'
```

### Dry-Run Score (No Persistence)
```bash
curl -X POST http://127.0.0.1:8000/transactions/score \
  -H "Content-Type: application/json" \
  -d '{
    "user": "alice",
    "amount": 6500.0,
    "timestamp": "2026-12-09T10:00:00Z",
    "location": "London",
    "channel": "web"
  }'
```

### Search Flagged Transactions
```bash
curl "http://127.0.0.1:8000/transactions?flagged=true&risk_level=HIGH"
```

### Get User History & Rolling Window Stats
```bash
curl http://127.0.0.1:8000/users/alice/history
```

### Review a Flagged Transaction
```bash
curl -X PATCH http://127.0.0.1:8000/transactions/4/review \
  -H "Content-Type: application/json" \
  -H "X-API-Key: fraudshield-dev-key" \
  -d '{
    "status": "CONFIRMED_SUSPICIOUS",
    "notes": "Verified anomalous location jump and amount spike",
    "reviewed_by": "analyst"
  }'
```

### Verify SHA-256 Audit Chain Integrity
```bash
curl http://127.0.0.1:8000/audit/verify
```

### Postman Collection
Import [docs/postman_collection.json](docs/postman_collection.json) into Postman (`baseUrl` = `http://127.0.0.1:8000`, `apiKey` = `fraudshield-dev-key`).
