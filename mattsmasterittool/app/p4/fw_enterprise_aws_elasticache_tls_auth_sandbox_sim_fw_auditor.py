"""AWS ElastiCache Redis/Valkey In-Transit TLS, Auth-Token & At-Rest Perimeter Auditor (sandbox Moto sim, FWV237D)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited (sandbox)", "text"),
    ("replication_group_count", "Total ElastiCache replication groups audited", "int"),
    ("transit_tls_disabled_count", "Replication groups without TransitEncryptionEnabled", "int"),
    ("at_rest_unencrypted_count", "Replication groups without AtRestEncryptionEnabled", "int"),
    ("auth_token_disabled_count", "Replication groups without AuthTokenEnabled", "int"),
    ("auto_failover_disabled_count", "Replication groups without AutomaticFailoverEnabled", "int"),
    ("finding_count", "Total ElastiCache perimeter security findings", "int"),
    ("posture_score", "ElastiCache perimeter posture score (0-100)", "int"),
    ("grade", "Letter grade (A-F)", "text"),
    ("environment_tier", "Verification tier label (sandbox)", "text"),
]


def audit_aws_elasticache_tls_auth(
    elasticache_client: Any = None,
    region: str = "us-east-1",
    snapshot: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Audit ElastiCache replication groups for TLS in transit, KMS at rest, AUTH token, and HA failover."""
    findings: list[dict[str, str]] = []
    groups: list[dict[str, Any]] = []

    if snapshot is not None:
        groups = list(snapshot.get("ReplicationGroups") or [])
    elif elasticache_client is not None:
        groups = list((elasticache_client.describe_replication_groups() or {}).get("ReplicationGroups") or [])

    no_tls = 0
    no_rest = 0
    no_auth = 0
    no_ha = 0

    for rg in groups:
        rg_id = str(rg.get("ReplicationGroupId", "unknown"))
        if not bool(rg.get("TransitEncryptionEnabled", False)):
            no_tls += 1
            findings.append({
                "severity": "critical",
                "control": "NIST-SC-8-ELASTICACHE-TLS-DISABLED",
                "detail": f"ElastiCache replication group {rg_id} has TransitEncryptionEnabled=False.",
                "remediation": "Enable TransitEncryptionEnabled=True (TLS) on the replication group.",
            })
        if not bool(rg.get("AtRestEncryptionEnabled", False)):
            no_rest += 1
            findings.append({
                "severity": "high",
                "control": "NIST-SC-28-ELASTICACHE-AT-REST-UNENCRYPTED",
                "detail": f"ElastiCache replication group {rg_id} has AtRestEncryptionEnabled=False.",
                "remediation": "Enable AtRestEncryptionEnabled=True with a customer-managed KMS key.",
            })
        if not bool(rg.get("AuthTokenEnabled", False)):
            no_auth += 1
            findings.append({
                "severity": "high",
                "control": "CIS-AWS-ELASTICACHE-AUTH-DISABLED",
                "detail": f"ElastiCache replication group {rg_id} has AuthTokenEnabled=False (no Redis AUTH/RBAC).",
                "remediation": "Require AuthToken or Redis RBAC user groups alongside TLS in transit.",
            })
        if str(rg.get("AutomaticFailover", "disabled")).lower() != "enabled":
            no_ha += 1
            findings.append({
                "severity": "medium",
                "control": "NIST-CP-10-ELASTICACHE-NO-AUTO-FAILOVER",
                "detail": f"ElastiCache replication group {rg_id} does not have AutomaticFailover enabled.",
                "remediation": "Enable Multi-AZ AutomaticFailover for resilient cache availability.",
            })

    deduction = sum(
        30 if f["severity"] == "critical" else 20 if f["severity"] == "high" else 10
        for f in findings
    )
    score = max(0, 100 - deduction)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"

    return {
        "region": region,
        "replication_group_count": len(groups),
        "transit_tls_disabled_count": no_tls,
        "at_rest_unencrypted_count": no_rest,
        "auth_token_disabled_count": no_auth,
        "auto_failover_disabled_count": no_ha,
        "finding_count": len(findings),
        "posture_score": score,
        "grade": grade,
        "environment_tier": "sandbox",
        "findings": findings,
    }


@router.post("/api/v1/network/aws-elasticache-tls-auth-sandbox/audit")
async def api_audit_aws_elasticache_tls_auth(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    region = str(payload.get("region") or "us-east-1")
    snapshot = payload.get("snapshot") if isinstance(payload.get("snapshot"), dict) else {}
    return audit_aws_elasticache_tls_auth(region=region, snapshot=snapshot)


def register(app, T=None):
    app.include_router(router)
