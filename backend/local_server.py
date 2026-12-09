"""Local FastAPI development server for FraudShield.

Run locally with:
    uvicorn backend.local_server:app --reload --host 0.0.0.0 --port 8000
"""

from __future__ import annotations

import os
from typing import Literal, Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from backend.fraud_engine import analyze_content
from backend.storage import FraudShieldStore, get_storage_backend_name

app = FastAPI(
    title="FraudShield Local Threat Intelligence API",
    version="1.0.0",
    description="Local FastAPI backend reusing the Python heuristic detection engine and SQLite persistence.",
)

raw_origins = os.environ.get(
    "CORS_ALLOWED_ORIGINS",
    "http://localhost:3000,http://127.0.0.1:3000,http://localhost:5173,http://127.0.0.1:5173",
)
allowed_origins = [o.strip() for o in raw_origins.split(",") if o.strip()]

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)

store = FraudShieldStore()


class ScanRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=10000)
    content_type: Literal["auto", "url", "message"] = "auto"


class ReportRequest(BaseModel):
    category: str = Field(..., min_length=2, max_length=80)
    content_type: Literal["auto", "url", "message"] = "auto"
    target_preview: str = Field(..., min_length=2, max_length=1000)
    description: str = Field(..., min_length=4, max_length=800)
    reporter_region: Optional[str] = Field(default="Community Submission", max_length=60)


@app.get("/health")
@app.get("/api/health")
def health_check():
    return {
        "status": "ok",
        "service": "fraudshield-fastapi-local",
        "storage_backend": get_storage_backend_name(),
        "engine": "python_heuristic_engine",
    }


@app.post("/scan")
@app.post("/api/scan")
def scan_threat(payload: ScanRequest):
    try:
        result = analyze_content(
            content=payload.content,
            content_type=payload.content_type,
            storage_backend=store.backend,
            analysis_mode="python_heuristic_engine",
        )
        store.save_scan(result)
        return result
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/report", status_code=201)
@app.post("/api/report", status_code=201)
def submit_report(payload: ReportRequest):
    try:
        scan_eval = analyze_content(
            content=payload.target_preview,
            content_type=payload.content_type,
            storage_backend=store.backend,
        )
        record = store.save_report(
            category=payload.category,
            content_type=scan_eval["content_type"],
            target_preview=payload.target_preview,
            description=payload.description,
            risk_level=scan_eval["risk_level"],
            risk_score=scan_eval["risk_score"],
            reporter_region=payload.reporter_region or "Community Submission",
        )
        return record
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/reports")
@app.get("/api/reports")
def list_reports(limit: int = Query(default=25, ge=1, le=100)):
    return {
        "items": store.get_reports(limit=limit),
        "storage_backend": store.backend,
    }


@app.get("/history")
@app.get("/api/history")
def list_history(limit: int = Query(default=25, ge=1, le=100)):
    return {
        "items": store.get_history(limit=limit),
        "storage_backend": store.backend,
    }


@app.get("/stats")
@app.get("/api/stats")
def dashboard_stats():
    scans = store.get_history(limit=100)
    reports = store.get_reports(limit=100)
    live_scans = [s for s in scans if not s.get("is_demo")]
    demo_scans = [s for s in scans if s.get("is_demo")]
    avg_score = round(sum(int(s["risk_score"]) for s in scans) / len(scans)) if scans else 0
    return {
        "total_scans": len(scans),
        "live_scan_count": len(live_scans),
        "demo_scan_count": len(demo_scans),
        "total_reports": len(reports),
        "live_report_count": len([r for r in reports if not r.get("is_demo")]),
        "high_risk_count": len([s for s in scans if s["risk_level"] == "HIGH"]),
        "medium_risk_count": len([s for s in scans if s["risk_level"] == "MEDIUM"]),
        "low_risk_count": len([s for s in scans if s["risk_level"] == "LOW"]),
        "average_risk_score": avg_score,
        "channel_split": {
            "url": len([s for s in scans if s["content_type"] == "url"]),
            "message": len([s for s in scans if s["content_type"] == "message"]),
        },
        "storage_backend": store.backend,
        "has_demo_records": len(demo_scans) > 0,
    }
