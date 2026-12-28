"""AWS Redshift Cluster Public-Access, Enhanced VPC Routing & SSL Perimeter Auditor (sandbox Moto sim, FWV237C)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited (sandbox)", "text"),
    ("cluster_count", "Total Redshift clusters audited", "int"),
    ("public_cluster_count", "Redshift clusters marked PubliclyAccessible", "int"),
    ("unencrypted_count", "Redshift clusters without at-rest encryption", "int"),
    ("enhanced_vpc_routing_disabled", "Clusters without EnhancedVpcRouting enabled", "int"),
    ("require_ssl_missing_count", "Clusters whose parameter group lacks require_ssl=true", "int"),
    ("finding_count", "Total Redshift perimeter security findings", "int"),
    ("posture_score", "Redshift perimeter posture score (0-100)", "int"),
    ("grade", "Letter grade (A-F)", "text"),
    ("environment_tier", "Verification tier label (sandbox)", "text"),
]


def audit_aws_redshift_public_vpc_ssl(
    redshift_client: Any = None,
    region: str = "us-east-1",
    snapshot: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Audit Redshift clusters for public accessibility, encryption, enhanced VPC routing, and SSL."""
    findings: list[dict[str, str]] = []
    clusters: list[dict[str, Any]] = []
    pg_ssl_map: dict[str, bool] = {}

    if snapshot is not None:
        clusters = list(snapshot.get("Clusters") or [])
        pg_ssl_map = {str(k): bool(v) for k, v in (snapshot.get("ParameterGroupRequireSsl") or {}).items()}
    elif redshift_client is not None:
        clusters = list((redshift_client.describe_clusters() or {}).get("Clusters") or [])
        pg_names: set[str] = set()
        for cl in clusters:
            for pg in cl.get("ClusterParameterGroups") or []:
                name = str(pg.get("ParameterGroupName", ""))
                if name:
                    pg_names.add(name)
        for name in sorted(pg_names):
            ssl_ok = False
            try:
                params = (redshift_client.describe_cluster_parameters(ParameterGroupName=name) or {}).get("Parameters") or []
                for p in params:
                    if str(p.get("ParameterName", "")).lower() == "require_ssl" and str(p.get("ParameterValue", "")).lower() == "true":
                        ssl_ok = True
                        break
            except Exception:
                ssl_ok = False
            pg_ssl_map[name] = ssl_ok

    public_cnt = 0
    unenc_cnt = 0
    evr_disabled = 0
    ssl_missing = 0

    for cl in clusters:
        cid = str(cl.get("ClusterIdentifier", "unknown"))
        if bool(cl.get("PubliclyAccessible", False)):
            public_cnt += 1
            findings.append({
                "severity": "critical",
                "control": "CIS-AWS-REDSHIFT-PUBLIC-ACCESS",
                "detail": f"Redshift cluster {cid} has PubliclyAccessible=True.",
                "remediation": "Set PubliclyAccessible=False and place the cluster in private subnets.",
            })
        if not bool(cl.get("Encrypted", False)):
            unenc_cnt += 1
            findings.append({
                "severity": "high",
                "control": "NIST-SC-28-REDSHIFT-UNENCRYPTED",
                "detail": f"Redshift cluster {cid} is not encrypted at rest.",
                "remediation": "Enable KMS encryption at rest on the Redshift cluster.",
            })
        if not bool(cl.get("EnhancedVpcRouting", False)):
            evr_disabled += 1
            findings.append({
                "severity": "medium",
                "control": "AWS-REDSHIFT-ENHANCED-VPC-ROUTING",
                "detail": f"Redshift cluster {cid} has EnhancedVpcRouting disabled, allowing COPY/UNLOAD to bypass VPC egress controls.",
                "remediation": "Enable EnhancedVpcRouting so data transfers traverse VPC endpoints and firewall inspection.",
            })
        pgs = [str(pg.get("ParameterGroupName", "")) for pg in (cl.get("ClusterParameterGroups") or [])]
        if not any(pg_ssl_map.get(n, False) for n in pgs):
            ssl_missing += 1
            findings.append({
                "severity": "high",
                "control": "NIST-SC-8-REDSHIFT-REQUIRE-SSL",
                "detail": f"Redshift cluster {cid} parameter group(s) {pgs or ['none']} do not enforce require_ssl=true.",
                "remediation": "Set require_ssl=true in the cluster's custom Redshift parameter group.",
            })

    deduction = sum(
        30 if f["severity"] == "critical" else 20 if f["severity"] == "high" else 10
        for f in findings
    )
    score = max(0, 100 - deduction)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"

    return {
        "region": region,
        "cluster_count": len(clusters),
        "public_cluster_count": public_cnt,
        "unencrypted_count": unenc_cnt,
        "enhanced_vpc_routing_disabled": evr_disabled,
        "require_ssl_missing_count": ssl_missing,
        "finding_count": len(findings),
        "posture_score": score,
        "grade": grade,
        "environment_tier": "sandbox",
        "findings": findings,
    }


@router.post("/api/v1/network/aws-redshift-public-vpc-ssl-sandbox/audit")
async def api_audit_aws_redshift_public_vpc_ssl(request: Request):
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
    return audit_aws_redshift_public_vpc_ssl(region=region, snapshot=snapshot)


def register(app, T=None):
    app.include_router(router)
