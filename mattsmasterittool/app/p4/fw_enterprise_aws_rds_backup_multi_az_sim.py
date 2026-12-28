"""FWV257C: Moto Sandbox AWS RDS Deletion Protection, Multi-AZ & Backup Retention Auditor."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("total_db_instances", "Total RDS DB instances inspected", "int"),
    ("single_az_instances", "RDS instances without Multi-AZ HA", "int"),
    ("no_deletion_protection_instances", "RDS instances without DeletionProtection", "int"),
    ("short_backup_retention_instances", "RDS instances with BackupRetentionPeriod < 7 days", "int"),
    ("unencrypted_storage_instances", "RDS instances with StorageEncrypted=False", "int"),
    ("posture_score", "RDS resilience & encryption posture score (0-100)", "int"),
    ("severity", "Highest finding severity", "text"),
    ("findings", "Actionable RDS resilience findings", "list"),
    ("verification_tier", "Verification tier label (sandbox)", "text"),
]


def audit_aws_rds_backup_multi_az(
    rds_client: Any = None,
    region: str = "us-east-1",
    sample_dbs: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    if sample_dbs is not None:
        dbs = sample_dbs
    else:
        if rds_client is None:
            import boto3

            rds_client = boto3.client("rds", region_name=region)
        dbs = rds_client.describe_db_instances().get("DBInstances", [])

    single_az = 0
    no_del = 0
    short_bak = 0
    unenc = 0
    findings: list[str] = []

    for db in dbs:
        did = str(db.get("DBInstanceIdentifier", "unknown"))
        if not bool(db.get("MultiAZ", False)):
            single_az += 1
            findings.append(f"RDS instance '{did}' is single-AZ (MultiAZ=False; enable Multi-AZ HA).")
        if not bool(db.get("DeletionProtection", False)):
            no_del += 1
            findings.append(f"RDS instance '{did}' has DeletionProtection=False (NIST CP-9 / change safety).")
        if int(db.get("BackupRetentionPeriod", 0) or 0) < 7:
            short_bak += 1
            findings.append(f"RDS instance '{did}' has BackupRetentionPeriod < 7 days.")
        if not bool(db.get("StorageEncrypted", False)):
            unenc += 1
            findings.append(f"RDS instance '{did}' has StorageEncrypted=False (CIS AWS 2.3.1 / NIST SC-28).")

    score = max(0, 100 - (unenc * 30) - (no_del * 20) - (single_az * 15) - (short_bak * 15))
    severity = "HIGH" if (unenc > 0 or no_del > 0) else ("MEDIUM" if (single_az > 0 or short_bak > 0) else "PASS")
    return {
        "region": region,
        "total_db_instances": len(dbs),
        "single_az_instances": single_az,
        "no_deletion_protection_instances": no_del,
        "short_backup_retention_instances": short_bak,
        "unencrypted_storage_instances": unenc,
        "posture_score": score,
        "severity": severity,
        "findings": findings,
        "verification_tier": "sandbox (Simulated / automated tests)",
    }


def render_markdown(res: dict[str, Any]) -> str:
    lines = [
        f"# AWS RDS Multi-AZ, Deletion Protection & Backup Audit (`{res['region']}`)",
        f"- **Verification Tier:** {res['verification_tier']}",
        f"- **Score:** {res['posture_score']}/100 ({res['severity']})",
        f"- **DBs:** `{res['total_db_instances']}` | **Single-AZ:** `{res['single_az_instances']}` | **No Del-Prot:** `{res['no_deletion_protection_instances']}` | **Unencrypted:** `{res['unencrypted_storage_instances']}`",
        "",
        "## Findings",
    ]
    for f in res["findings"] or ["All RDS instances enforce Multi-AZ, deletion protection, encryption, and >=7-day backups."]:
        lines.append(f"- {f}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-rds-backup-multi-az-sim/audit")
async def api_audit_rds(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    res = audit_aws_rds_backup_multi_az(
        region=str(payload.get("region", "us-east-1")),
        sample_dbs=payload.get("sample_dbs") if isinstance(payload.get("sample_dbs"), list) else [],
    )
    return JSONResponse(res)


@router.get("/network/aws-rds-backup-multi-az-sim/audit.md")
async def ui_audit_rds_md(request: Request, region: str = "us-east-1"):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    res = audit_aws_rds_backup_multi_az(region=region, sample_dbs=[])
    return PlainTextResponse(render_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
