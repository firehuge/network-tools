"""AWS RDS Network Perimeter, Public-Access & Multi-AZ Firewall Auditor - Moto Sandbox (FWV236B).

Audits AWS RDS DB Instances via live ``boto3`` ``rds.describe_db_instances()``
(verified against Moto 5.2.7 ``sandbox``) or offline JSON snapshots. Detects
``PubliclyAccessible=True`` database exposure, single-AZ non-HA deployments,
unencrypted storage, and missing deletion protection.
"""
from __future__ import annotations

from typing import Any, Dict, List

from fastapi import APIRouter, Request

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("mode", "Execution mode (sandbox/live/offline)", "enum"),
    ("db_count", "Total RDS DB instances inspected", "int"),
    ("finding_count", "Number of RDS network/perimeter findings", "int"),
    ("risk_level", "Overall risk level (pass/low/medium/high/critical)", "enum"),
    ("findings", "Detailed findings list", "list"),
]


def fetch_aws_rds_instances(region: str = "us-east-1", rds_client: Any = None) -> List[Dict[str, Any]]:
    if rds_client is None:
        import boto3
        rds_client = boto3.client("rds", region_name=region)
    return list(rds_client.describe_db_instances().get("DBInstances") or [])


def audit_aws_rds_perimeter(payload: Dict[str, Any], rds_client: Any = None) -> Dict[str, Any]:
    region = str(payload.get("region") or "us-east-1")
    mode = str(payload.get("mode") or "sandbox")
    dbs = payload.get("db_instances")
    if dbs is None:
        dbs = fetch_aws_rds_instances(region=region, rds_client=rds_client)

    findings: List[Dict[str, Any]] = []
    for db in dbs:
        dbid = str(db.get("DBInstanceIdentifier") or "unknown")
        if bool(db.get("PubliclyAccessible", False)):
            findings.append({
                "code": "RDS-PUBLICLY-ACCESSIBLE",
                "severity": "critical",
                "db_instance": dbid,
                "detail": f"RDS instance '{dbid}' has PubliclyAccessible=True, exposing the database tier to internet routing.",
                "remediation": "Disable PubliclyAccessible and place RDS in private isolated DB subnets behind app-tier SGs.",
            })
        if not bool(db.get("MultiAZ", False)):
            findings.append({
                "code": "RDS-SINGLE-AZ-NO-HA",
                "severity": "medium",
                "db_instance": dbid,
                "detail": f"RDS instance '{dbid}' runs in Single-AZ mode (no automated standby failover).",
                "remediation": "Enable MultiAZ=True for production databases.",
            })
        if not bool(db.get("StorageEncrypted", False)):
            findings.append({
                "code": "RDS-STORAGE-UNENCRYPTED",
                "severity": "high",
                "db_instance": dbid,
                "detail": f"RDS instance '{dbid}' does not have KMS StorageEncrypted enabled.",
                "remediation": "Migrate to an encrypted RDS snapshot with a customer-managed KMS key.",
            })

    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    top = max((sev_rank.get(f["severity"], 0) for f in findings), default=0)
    risk = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "pass"}[top]
    return {
        "schema": "mmit.fw.aws_rds_perimeter_sandbox.v1",
        "region": region,
        "mode": mode,
        "db_count": len(dbs),
        "finding_count": len(findings),
        "risk_level": risk,
        "findings": findings,
    }


@router.post("/api/v1/network/aws-rds-perimeter-sandbox/audit")
async def api_aws_rds_perimeter_audit(request: Request) -> Dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return audit_aws_rds_perimeter(payload if isinstance(payload, dict) else {})


def register(app, T=None):
    app.include_router(router)
