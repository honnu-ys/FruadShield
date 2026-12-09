# FraudShield — Digital Threat Intelligence Platform

FraudShield analyses suspicious URLs, SMS/chat messages, and payment requests using a static Python heuristic detection engine, local SQLite persistence for development, and an AWS-ready serverless architecture (API Gateway, AWS Lambda, DynamoDB, and S3).

## Architecture Overview

- **Frontend (`src/`)**: React + Vite + TypeScript + Tailwind CSS + Framer Motion (`motion/react`).
- **Detection Engine (`backend/fraud_engine.py`)**: Pure-Python static lexical and social-engineering rule engine. URLs are never opened or fetched.
- **Storage Layer (`backend/storage.py`)**: Local SQLite (`fraudshield_local.db`) for zero-cloud development, or AWS DynamoDB + S3 archival when `DYNAMODB_TABLE` is configured.
- **Unified Dev Server (`server.ts`)**: Express + Vite server on port `3000` exposing `/api/health`, `/api/scan`, `/api/report`, `/api/reports`, `/api/history`, and `/api/stats` directly wired to the Python engine and SQLite.
- **Standalone Python FastAPI (`backend/local_server.py`)**: Optional standalone Python API server on port `8000` with CORS enabled for Vite.
- **AWS Lambda Handler (`backend/lambda_handler.py` & `infra/template.yaml`)**: API Gateway proxy handler reusing `backend/fraud_engine.py` and `backend/storage.py`.

---

## Local Development (Windows PowerShell)

### Option A — Unified App + Python Engine (Recommended, Single Port `3000`)

```powershell
# 1. Install frontend/server dependencies
npm install

# 2. Verify Python detection engine tests
python -m unittest discover -s backend/tests -v

# 3. Start unified FraudShield server (React + Express + Python engine + SQLite)
npm run dev
```

Open `http://localhost:3000`. Leave `VITE_API_BASE_URL` empty to use the same-origin `/api` proxy.

### Option B — Standalone FastAPI Backend (`8000`) + React Frontend (`3000`)

**Terminal 1 — Python FastAPI Backend:**

```powershell
# 1. Create and activate virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Install backend dependencies
pip install -r backend/requirements.txt

# 3. Start FastAPI backend on port 8000
uvicorn backend.local_server:app --reload --host 127.0.0.1 --port 8000
```

**Terminal 2 — React Frontend:**

```powershell
# 1. Point Vite to the standalone Python backend
$env:VITE_API_BASE_URL="http://127.0.0.1:8000"

# 2. Start the Vite + Express frontend
npm run dev
```

### Verify Endpoints in Windows PowerShell

```powershell
# 4. Test health endpoint
Invoke-RestMethod -Uri "http://127.0.0.1:8000/health" -Method Get

# 5. Test POST /scan
$body = @{
  content = "URGENT: Your bank account will be blocked in 2 hours. Share your OTP at http://192.168.1.45/verify"
  content_type = "auto"
} | ConvertTo-Json

Invoke-RestMethod -Uri "http://127.0.0.1:8000/scan" -Method Post -ContentType "application/json" -Body $body

# 6. Test unified port 3000 health & scan
Invoke-RestMethod -Uri "http://localhost:3000/api/health" -Method Get
Invoke-RestMethod -Uri "http://localhost:3000/api/scan" -Method Post -ContentType "application/json" -Body $body
```

---

## Deploying to AWS (API Gateway + Lambda + DynamoDB + S3)

1. Deploy `infra/template.yaml` using AWS SAM (`sam build && sam deploy --guided`).
2. Copy the outputted `ApiEndpoint` into `.env` as `VITE_API_BASE_URL`.
3. Rebuild the frontend (`npm run build`).
