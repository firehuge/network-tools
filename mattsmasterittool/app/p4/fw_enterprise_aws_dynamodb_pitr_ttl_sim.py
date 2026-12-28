"""AWS DynamoDB Point-in-Time Recovery (PITR) & Deletion Protection Auditor (sandbox Moto).

Audits DynamoDB tables via dynamodb.list_tables, dynamodb.describe_continuous_backups,
and dynamodb.describe_table for disabled Point-in-Time Recovery (NIST CP-9/CP-10)
and missing DeletionProtectionEnabled guardrails.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("table_name", "DynamoDB table name", "text"),
    ("pitr_enabled", "Whether Point-in-Time Recovery (PITR) is ENABLED", "bool"),
    ("deletion_protection", "Whether DeletionProtectionEnabled is true", "bool"),
    ("billing_mode", "DynamoDB billing mode (PAY_PER_REQUEST / PROVISIONED)", "text"),
    ("risk_level", "Overall DynamoDB backup resilience risk level", "enum"),
    ("findings", "List of DynamoDB PITR and deletion protection findings", "list"),
]


def evaluate_dynamodb_pitr(tables: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for item in tables:
        tname = str(item.get("table_name") or "")
        pitr_status = str(item.get("pitr_status") or "DISABLED").upper()
        pitr_on = pitr_status == "ENABLED"
        del_prot = bool(item.get("deletion_protection", False))
        billing = str(item.get("billing_mode") or "PROVISIONED")
        findings: list[str] = []

        if not pitr_on:
            findings.append(f"DynamoDB table '{tname}' has Point-in-Time Recovery (PITR) disabled (NIST CP-9)")
        if not del_prot:
            findings.append(f"DynamoDB table '{tname}' lacks DeletionProtectionEnabled guardrail")

        if not pitr_on and not del_prot:
            risk = "high"
        elif findings:
            risk = "medium"
        else:
            risk = "pass"

        rows.append(
            {
                "table_name": tname,
                "pitr_enabled": pitr_on,
                "deletion_protection": del_prot,
                "billing_mode": billing,
                "risk_level": risk,
                "findings": findings,
            }
        )

    return {
        "auditor": "fw_enterprise_aws_dynamodb_pitr_ttl_sim",
        "mode": "sandbox",
        "table_count": len(rows),
        "pitr_disabled_count": sum(1 for r in rows if not r["pitr_enabled"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_dynamodb_pitr(ddb_client: Any) -> dict[str, Any]:
    names = list(ddb_client.list_tables().get("TableNames") or [])
    records: list[dict[str, Any]] = []
    for n in names:
        cb = ddb_client.describe_continuous_backups(TableName=n).get("ContinuousBackupsDescription") or {}
        pitr = (cb.get("PointInTimeRecoveryDescription") or {}).get("PointInTimeRecoveryStatus") or "DISABLED"
        td = ddb_client.describe_table(TableName=n).get("Table") or {}
        bm = (td.get("BillingModeSummary") or {}).get("BillingMode") or "PROVISIONED"
        records.append(
            {
                "table_name": n,
                "pitr_status": pitr,
                "deletion_protection": bool(td.get("DeletionProtectionEnabled", False)),
                "billing_mode": bm,
            }
        )
    return evaluate_dynamodb_pitr(records)


@router.post("/api/v1/network/aws-dynamodb-pitr/audit")
async def api_aws_dynamodb_pitr_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    tables = payload.get("tables")
    if isinstance(tables, list):
        return JSONResponse(evaluate_dynamodb_pitr(tables))
    return JSONResponse(evaluate_dynamodb_pitr([]))


@router.get("/network/aws-dynamodb-pitr/export.md")
async def ui_aws_dynamodb_pitr_export(request: Request) -> PlainTextResponse:
    md = (
        "# AWS DynamoDB PITR & Deletion Protection Auditor (sandbox)\n\n"
        "Audits DynamoDB tables for Point-in-Time Recovery (PITR) and deletion protection guardrails.\n"
    )
    return PlainTextResponse(md, media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
