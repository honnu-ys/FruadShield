"""AWS Lambda Handler for FraudShield API Gateway Integration.

Handles API Gateway REST (v1) and HTTP API (v2) proxy events for:
- GET  /health
- POST /scan
- POST /report
- GET  /reports
- GET  /history

Reuses `backend.fraud_engine` and `backend.storage` (DynamoDB + optional S3).
"""

from __future__ import annotations

import base64
import json
import os
from typing import Any, Dict

from backend.fraud_engine import analyze_content
from backend.storage import FraudShieldStore, get_storage_backend_name

ALLOWED_ORIGIN = os.environ.get("CORS_ALLOW_ORIGIN", "*")


def _response(status_code: int, body: Any) -> Dict[str, Any]:
    return {
        "statusCode": status_code,
        "headers": {
            "Content-Type": "application/json",
            "Access-Control-Allow-Origin": ALLOWED_ORIGIN,
            "Access-Control-Allow-Headers": "Content-Type,Authorization",
            "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
        },
        "body": json.dumps(body, default=str),
    }


def _parse_body(event: Dict[str, Any]) -> Dict[str, Any]:
    raw_body = event.get("body") or "{}"
    if event.get("isBase64Encoded"):
        raw_body = base64.b64decode(raw_body).decode("utf-8")
    if isinstance(raw_body, dict):
        return raw_body
    return json.loads(raw_body)


def handler(event: Dict[str, Any], context: Any = None) -> Dict[str, Any]:  # noqa: ARG001
    http_method = (
        event.get("httpMethod")
        or event.get("requestContext", {}).get("http", {}).get("method")
        or "GET"
    ).upper()
    raw_path = event.get("rawPath") or event.get("path") or "/"
    # Strip stage prefix if present (e.g. /prod/scan -> /scan)
    path = "/" + raw_path.strip("/").split("/")[-1] if raw_path.strip("/") else "/"

    if http_method == "OPTIONS":
        return _response(200, {"ok": True})

    store = FraudShieldStore()

    try:
        if http_method == "GET" and path == "/health":
            return _response(
                200,
                {
                    "status": "ok",
                    "service": "fraudshield-lambda",
                    "storage_backend": get_storage_backend_name(),
                    "engine": "python_heuristic_engine",
                },
            )

        if http_method == "POST" and path == "/scan":
            payload = _parse_body(event)
            content = str(payload.get("content", "")).strip()
            content_type = str(payload.get("content_type", "auto")).lower()
            if content_type not in ("auto", "url", "message"):
                return _response(400, {"error": "content_type must be 'auto', 'url', or 'message'."})

            result = analyze_content(
                content=content,
                content_type=content_type,  # type: ignore[arg-type]
                storage_backend=store.backend,
                analysis_mode="python_heuristic_engine",
            )
            store.save_scan(result)
            return _response(200, result)

        if http_method == "POST" and path == "/report":
            payload = _parse_body(event)
            target = str(payload.get("target_preview") or payload.get("content") or "").strip()
            description = str(payload.get("description") or "").strip()
            if not target or not description:
                return _response(400, {"error": "Both target_preview and description are required."})

            scan_eval = analyze_content(
                content=target,
                content_type=payload.get("content_type", "auto"),
                storage_backend=store.backend,
            )
            record = store.save_report(
                category=str(payload.get("category") or "Suspicious Scam Report"),
                content_type=scan_eval["content_type"],
                target_preview=target,
                description=description,
                risk_level=scan_eval["risk_level"],
                risk_score=scan_eval["risk_score"],
                reporter_region=str(payload.get("reporter_region") or "Community Submission"),
            )
            return _response(201, record)

        if http_method == "GET" and path == "/reports":
            query = event.get("queryStringParameters") or {}
            limit = int(query.get("limit", 25))
            items = store.get_reports(limit=limit)
            return _response(200, {"items": items, "storage_backend": store.backend})

        if http_method == "GET" and path == "/history":
            query = event.get("queryStringParameters") or {}
            limit = int(query.get("limit", 25))
            items = store.get_history(limit=limit)
            return _response(200, {"items": items, "storage_backend": store.backend})

        return _response(404, {"error": f"Route not found: {http_method} {path}"})
    except ValueError as exc:
        return _response(400, {"error": str(exc)})
    except json.JSONDecodeError:
        return _response(400, {"error": "Invalid JSON request body."})
    except Exception as exc:  # noqa: BLE001
        return _response(500, {"error": f"Internal Lambda error: {exc}"})
