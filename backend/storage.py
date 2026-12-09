"""Storage abstraction for FraudShield.

Supports:
1. Local SQLite (`fraudshield_local.db`) for zero-cloud local development.
2. AWS DynamoDB (+ optional S3 audit archive) when `DYNAMODB_TABLE` is configured.
"""

from __future__ import annotations

import json
import os
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

DEFAULT_SQLITE_PATH = os.environ.get("SQLITE_DB_PATH", "fraudshield_local.db")


def get_storage_backend_name() -> str:
    requested = os.environ.get("FRAUDSHIELD_STORAGE", "").strip().lower()
    table_name = os.environ.get("DYNAMODB_TABLE", "").strip()
    if requested == "dynamodb" or (table_name and requested != "local_sqlite"):
        return "aws_dynamodb"
    return "local_sqlite"


def _connect_sqlite(db_path: Optional[str] = None) -> sqlite3.Connection:
    path = db_path or DEFAULT_SQLITE_PATH
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS scans (
            scan_id TEXT PRIMARY KEY,
            timestamp TEXT NOT NULL,
            content_type TEXT NOT NULL,
            input_preview TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            risk_level TEXT NOT NULL,
            summary TEXT NOT NULL,
            indicators_json TEXT NOT NULL,
            recommendations_json TEXT NOT NULL,
            analysis_mode TEXT NOT NULL,
            storage_backend TEXT NOT NULL,
            is_demo INTEGER NOT NULL DEFAULT 0
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS community_reports (
            report_id TEXT PRIMARY KEY,
            timestamp TEXT NOT NULL,
            category TEXT NOT NULL,
            content_type TEXT NOT NULL,
            target_preview TEXT NOT NULL,
            description TEXT NOT NULL,
            risk_level TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            reporter_region TEXT NOT NULL,
            storage_backend TEXT NOT NULL,
            is_demo INTEGER NOT NULL DEFAULT 0
        )
        """
    )
    conn.commit()
    return conn


class FraudShieldStore:
    """Unified persistence layer for local SQLite and AWS DynamoDB."""

    def __init__(self, sqlite_path: Optional[str] = None) -> None:
        self.sqlite_path = sqlite_path or DEFAULT_SQLITE_PATH
        self.backend = get_storage_backend_name()
        self.dynamodb_table = os.environ.get("DYNAMODB_TABLE", "").strip()
        self.s3_bucket = os.environ.get("S3_ARCHIVE_BUCKET", "").strip()
        self.aws_region = os.environ.get("AWS_REGION", "ap-south-1")

    def _get_dynamo_table(self):
        import boto3  # type: ignore

        resource = boto3.resource("dynamodb", region_name=self.aws_region)
        return resource.Table(self.dynamodb_table)

    def _archive_to_s3(self, prefix: str, record_id: str, payload: Dict[str, Any]) -> None:
        if not self.s3_bucket or self.backend != "aws_dynamodb":
            return
        try:
            import boto3  # type: ignore

            s3 = boto3.client("s3", region_name=self.aws_region)
            key = f"{prefix}/{datetime.now(timezone.utc).strftime('%Y/%m/%d')}/{record_id}.json"
            s3.put_object(
                Bucket=self.s3_bucket,
                Key=key,
                Body=json.dumps(payload).encode("utf-8"),
                ContentType="application/json",
            )
        except Exception:
            # S3 audit archival is non-blocking for primary scan response.
            pass

    def save_scan(self, scan_result: Dict[str, Any], is_demo: bool = False) -> Dict[str, Any]:
        scan_result["storage_backend"] = self.backend
        if self.backend == "aws_dynamodb" and self.dynamodb_table:
            table = self._get_dynamo_table()
            item = {
                "pk": "SCAN",
                "sk": f"{scan_result['timestamp']}#{scan_result['scan_id']}",
                **scan_result,
                "is_demo": is_demo,
            }
            table.put_item(Item=item)
            self._archive_to_s3("scans", scan_result["scan_id"], scan_result)
            return scan_result

        with _connect_sqlite(self.sqlite_path) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO scans (
                    scan_id, timestamp, content_type, input_preview,
                    risk_score, risk_level, summary, indicators_json,
                    recommendations_json, analysis_mode, storage_backend, is_demo
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_result["scan_id"],
                    scan_result["timestamp"],
                    scan_result["content_type"],
                    scan_result["input_preview"],
                    int(scan_result["risk_score"]),
                    scan_result["risk_level"],
                    scan_result["summary"],
                    json.dumps(scan_result.get("indicators", [])),
                    json.dumps(scan_result.get("recommendations", [])),
                    scan_result.get("analysis_mode", "python_heuristic_engine"),
                    "local_sqlite",
                    1 if is_demo else 0,
                ),
            )
            conn.commit()
        return scan_result

    def get_history(self, limit: int = 25) -> List[Dict[str, Any]]:
        safe_limit = max(1, min(100, int(limit)))
        if self.backend == "aws_dynamodb" and self.dynamodb_table:
            from boto3.dynamodb.conditions import Key  # type: ignore

            table = self._get_dynamo_table()
            resp = table.query(
                KeyConditionExpression=Key("pk").eq("SCAN"),
                ScanIndexForward=False,
                Limit=safe_limit,
            )
            return resp.get("Items", [])

        with _connect_sqlite(self.sqlite_path) as conn:
            rows = conn.execute(
                """
                SELECT scan_id, timestamp, content_type, input_preview,
                       risk_score, risk_level, summary, indicators_json,
                       recommendations_json, analysis_mode, storage_backend, is_demo
                FROM scans
                ORDER BY timestamp DESC
                LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()

        results: List[Dict[str, Any]] = []
        for row in rows:
            results.append(
                {
                    "scan_id": row["scan_id"],
                    "timestamp": row["timestamp"],
                    "content_type": row["content_type"],
                    "input_preview": row["input_preview"],
                    "risk_score": row["risk_score"],
                    "risk_level": row["risk_level"],
                    "summary": row["summary"],
                    "indicators": json.loads(row["indicators_json"]),
                    "recommendations": json.loads(row["recommendations_json"]),
                    "analysis_mode": row["analysis_mode"],
                    "storage_backend": row["storage_backend"],
                    "is_demo": bool(row["is_demo"]),
                }
            )
        return results

    def save_report(
        self,
        *,
        category: str,
        content_type: str,
        target_preview: str,
        description: str,
        risk_level: str = "HIGH",
        risk_score: int = 75,
        reporter_region: str = "Community Submission",
        is_demo: bool = False,
    ) -> Dict[str, Any]:
        now = datetime.now(timezone.utc)
        report_id = f"REP-{now.strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
        record = {
            "report_id": report_id,
            "timestamp": now.isoformat(),
            "category": category.strip()[:80],
            "content_type": content_type.strip()[:20],
            "target_preview": target_preview.strip()[:180],
            "description": description.strip()[:800],
            "risk_level": risk_level,
            "risk_score": int(risk_score),
            "reporter_region": reporter_region.strip()[:60],
            "storage_backend": self.backend,
            "is_demo": is_demo,
        }

        if self.backend == "aws_dynamodb" and self.dynamodb_table:
            table = self._get_dynamo_table()
            table.put_item(
                Item={
                    "pk": "REPORT",
                    "sk": f"{record['timestamp']}#{report_id}",
                    **record,
                }
            )
            self._archive_to_s3("reports", report_id, record)
            return record

        with _connect_sqlite(self.sqlite_path) as conn:
            conn.execute(
                """
                INSERT INTO community_reports (
                    report_id, timestamp, category, content_type,
                    target_preview, description, risk_level, risk_score,
                    reporter_region, storage_backend, is_demo
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["report_id"],
                    record["timestamp"],
                    record["category"],
                    record["content_type"],
                    record["target_preview"],
                    record["description"],
                    record["risk_level"],
                    record["risk_score"],
                    record["reporter_region"],
                    "local_sqlite",
                    1 if is_demo else 0,
                ),
            )
            conn.commit()
        return record

    def get_reports(self, limit: int = 25) -> List[Dict[str, Any]]:
        safe_limit = max(1, min(100, int(limit)))
        if self.backend == "aws_dynamodb" and self.dynamodb_table:
            from boto3.dynamodb.conditions import Key  # type: ignore

            table = self._get_dynamo_table()
            resp = table.query(
                KeyConditionExpression=Key("pk").eq("REPORT"),
                ScanIndexForward=False,
                Limit=safe_limit,
            )
            return resp.get("Items", [])

        with _connect_sqlite(self.sqlite_path) as conn:
            rows = conn.execute(
                """
                SELECT report_id, timestamp, category, content_type,
                       target_preview, description, risk_level, risk_score,
                       reporter_region, storage_backend, is_demo
                FROM community_reports
                ORDER BY timestamp DESC
                LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()

        return [
            {
                "report_id": row["report_id"],
                "timestamp": row["timestamp"],
                "category": row["category"],
                "content_type": row["content_type"],
                "target_preview": row["target_preview"],
                "description": row["description"],
                "risk_level": row["risk_level"],
                "risk_score": row["risk_score"],
                "reporter_region": row["reporter_region"],
                "storage_backend": row["storage_backend"],
                "is_demo": bool(row["is_demo"]),
            }
            for row in rows
        ]
