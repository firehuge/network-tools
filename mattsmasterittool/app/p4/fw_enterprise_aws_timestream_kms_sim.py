"""AWS Timestream Database KMS Encryption Auditor (sandbox Moto).

Audits Timestream databases via timestream-write.list_databases for databases
encrypted with the default service key instead of a customer managed KMS key.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("database_name", "Timestream database name", "text"),
    ("kms_key_id", "KMS key ARN or ID protecting the database", "text"),
    ("customer_managed_kms", "Whether a customer managed KMS key is used", "bool"),
    ("risk_level", "Overall Timestream encryption risk level", "enum"),
    ("findings", "List of Timestream KMS encryption findings", "list"),
]


def _is_customer_managed(kms_key_id: str) -> bool:
    key = (kms_key_id or "").strip()
    if not key:
        return False
    tail = key.rsplit("/", 1)[-1].lower()
    return tail not in ("default_key", "default") and "aws/timestream" not in key.lower()


def evaluate_timestream_databases(databases: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for item in databases:
        if not isinstance(item, dict):
            continue
        dname = str(item.get("DatabaseName") or item.get("database_name") or "")
        kms = str(item.get("KmsKeyId") or "")
        cmk = _is_customer_managed(kms)

        findings: list[str] = []
        if not cmk:
            findings.append(f"Timestream database '{dname}' is encrypted with the default service key; use a customer managed KMS key")

        rows.append({
            "database_name": dname,
            "kms_key_id": kms,
            "customer_managed_kms": cmk,
            "risk_level": "pass" if cmk else "medium",
            "findings": findings,
        })

    return {
        "auditor": "fw_enterprise_aws_timestream_kms_sim",
        "mode": "sandbox",
        "database_count": len(rows),
        "default_key_count": sum(1 for r in rows if not r["customer_managed_kms"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_timestream_databases(timestream_client: Any) -> dict[str, Any]:
    databases: list[dict[str, Any]] = []
    token: str | None = None
    while True:
        kwargs = {"NextToken": token} if token else {}
        page = timestream_client.list_databases(**kwargs)
        databases.extend(page.get("Databases", []))
        token = page.get("NextToken")
        if not token:
            break
    return evaluate_timestream_databases(databases)


@router.post("/api/v1/network/aws-timestream-kms/audit")
async def api_aws_timestream_kms_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    databases = payload.get("databases") if isinstance(payload, dict) and isinstance(payload.get("databases"), list) else []
    return JSONResponse(evaluate_timestream_databases(databases))


@router.get("/network/aws-timestream-kms/report.md")
async def ui_aws_timestream_kms_markdown() -> PlainTextResponse:
    sample = evaluate_timestream_databases([
        {"DatabaseName": "metrics-prod", "KmsKeyId": "arn:aws:kms:us-east-1:123456789012:key/cmk-metrics"}
    ])
    lines = ["# AWS Timestream KMS Encryption Audit (sandbox)", "", "| Database | Customer Managed KMS | Risk |", "| --- | --- | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['database_name']} | {r['customer_managed_kms']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
