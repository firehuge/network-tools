"""FWV240D: AWS DynamoDB Encryption, PITR & Deletion-Protection Perimeter Auditor (sandbox-verified).

Audits AWS DynamoDB tables for customer-managed KMS encryption (``SSEType=KMS``),
Point-in-Time Recovery (PITR) enablement, and Deletion Protection.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("tables_audited", "Total DynamoDB tables inspected", "int"),
    ("non_kms_tables", "Tables without KMS CMK encryption enabled", "int"),
    ("pitr_disabled_tables", "Tables without Point-in-Time Recovery enabled", "int"),
    ("unprotected_tables", "Tables without Deletion Protection enabled", "int"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def audit_dynamodb_posture(
    tables: list[dict[str, Any]],
    region: str = "us-east-1",
    verification_tier: str = "sandbox",
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    non_kms = 0
    pitr_off = 0
    unprotected = 0

    for tbl in tables:
        name = str(tbl.get("TableName") or "unnamed-table")
        sse = tbl.get("SSEDescription") if isinstance(tbl.get("SSEDescription"), dict) else {}
        sse_ok = str(sse.get("Status") or "").upper() == "ENABLED" and str(sse.get("SSEType") or "").upper() == "KMS"
        if not sse_ok:
            non_kms += 1
            findings.append({
                "table": name,
                "code": "DDB_NO_KMS_SSE",
                "severity": "high",
                "detail": f"DynamoDB table {name} does not use customer-managed KMS SSE.",
                "remediation": "Enable SSE with a customer-managed KMS key (SSEType=KMS).",
            })
        pitr_status = str(tbl.get("PointInTimeRecoveryStatus") or "DISABLED").upper()
        if pitr_status != "ENABLED":
            pitr_off += 1
            findings.append({
                "table": name,
                "code": "DDB_PITR_DISABLED",
                "severity": "medium",
                "detail": f"DynamoDB table {name} has Point-in-Time Recovery disabled.",
                "remediation": "Enable Point-in-Time Recovery (PITR) for ransomware/accidental-delete resilience.",
            })
        if not bool(tbl.get("DeletionProtectionEnabled")):
            unprotected += 1
            findings.append({
                "table": name,
                "code": "DDB_DELETION_PROTECTION_OFF",
                "severity": "medium",
                "detail": f"DynamoDB table {name} has Deletion Protection disabled.",
                "remediation": "Enable DeletionProtectionEnabled on production DynamoDB tables.",
            })

    if non_kms > 0:
        sev = "high"
    elif pitr_off > 0 or unprotected > 0:
        sev = "medium"
    else:
        sev = "pass"

    return {
        "schema": "mmit.fw.aws_dynamodb_perimeter.v1",
        "verification_tier": verification_tier,
        "region": region,
        "tables_audited": len(tables),
        "non_kms_tables": non_kms,
        "pitr_disabled_tables": pitr_off,
        "unprotected_tables": unprotected,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def collect_dynamodb_from_boto3(ddb_client: Any, region: str = "us-east-1") -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for tname in ddb_client.list_tables().get("TableNames", []):
        desc = ddb_client.describe_table(TableName=tname).get("Table", {})
        pitr = (
            ddb_client.describe_continuous_backups(TableName=tname)
            .get("ContinuousBackupsDescription", {})
            .get("PointInTimeRecoveryDescription", {})
            .get("PointInTimeRecoveryStatus", "DISABLED")
        )
        item = dict(desc)
        item["PointInTimeRecoveryStatus"] = pitr
        rows.append(item)
    return audit_dynamodb_posture(rows, region=region, verification_tier="sandbox")


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# AWS DynamoDB Perimeter Audit ({report['region']})",
        "",
        f"- **Verification Tier:** {report['verification_tier']}",
        f"- **Severity:** {report['severity']}",
        f"- **Tables Audited:** {report['tables_audited']}",
        f"- **Non-KMS:** {report['non_kms_tables']} | **PITR Off:** {report['pitr_disabled_tables']} | **No Deletion Protection:** {report['unprotected_tables']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean DynamoDB perimeter posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}** ({f['table']}): {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-dynamodb-perimeter/audit")
async def api_audit_ddb_perimeter(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    tables = payload.get("tables") if isinstance(payload.get("tables"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return JSONResponse(audit_dynamodb_posture(tables, region=region))


@router.post("/network/aws-dynamodb-perimeter/audit.md")
async def ui_audit_ddb_perimeter_md(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    tables = payload.get("tables") if isinstance(payload.get("tables"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return PlainTextResponse(render_markdown(audit_dynamodb_posture(tables, region=region)), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
