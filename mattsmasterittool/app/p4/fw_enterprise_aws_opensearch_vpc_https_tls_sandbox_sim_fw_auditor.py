"""AWS OpenSearch Domain VPC Isolation, Enforce-HTTPS & TLS Perimeter Auditor (sandbox Moto sim, FWV239B)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited (sandbox)", "text"),
    ("domain_count", "Total OpenSearch domains audited", "int"),
    ("public_endpoint_count", "Domains without VPC isolation (public internet endpoint)", "int"),
    ("https_not_enforced_count", "Domains without EnforceHTTPS=True", "int"),
    ("weak_tls_policy_count", "Domains using pre-TLS-1.2 security policy", "int"),
    ("node_encryption_disabled_count", "Domains without NodeToNodeEncryption enabled", "int"),
    ("finding_count", "Total OpenSearch perimeter security findings", "int"),
    ("posture_score", "OpenSearch perimeter posture score (0-100)", "int"),
    ("grade", "Letter grade (A-F)", "text"),
    ("environment_tier", "Verification tier label (sandbox)", "text"),
]


def audit_aws_opensearch_vpc_https_tls(
    opensearch_client: Any = None,
    region: str = "us-east-1",
    snapshot: dict[str, Any] | None = None,
) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    domains: list[dict[str, Any]] = []

    if snapshot is not None:
        domains = list(snapshot.get("Domains") or [])
    elif opensearch_client is not None:
        names = [
            str(d.get("DomainName", ""))
            for d in ((opensearch_client.list_domain_names() or {}).get("DomainNames") or [])
            if d.get("DomainName")
        ]
        for name in names:
            st = (opensearch_client.describe_domain(DomainName=name) or {}).get("DomainStatus") or {}
            if st:
                domains.append(st)

    pub_cnt = 0
    https_off = 0
    weak_tls = 0
    n2n_off = 0

    for d in domains:
        dname = str(d.get("DomainName", "unknown"))
        vpc = d.get("VPCOptions") or {}
        if not str(vpc.get("VPCId", "")).strip():
            pub_cnt += 1
            findings.append({
                "severity": "critical",
                "control": "CIS-AWS-OPENSEARCH-PUBLIC-ENDPOINT",
                "detail": f"OpenSearch domain {dname} is deployed outside a VPC with a public endpoint.",
                "remediation": "Deploy OpenSearch inside private VPC subnets behind security groups.",
            })
        ep = d.get("DomainEndpointOptions") or {}
        if not bool(ep.get("EnforceHTTPS", False)):
            https_off += 1
            findings.append({
                "severity": "high",
                "control": "NIST-SC-8-OPENSEARCH-ENFORCE-HTTPS",
                "detail": f"OpenSearch domain {dname} does not set EnforceHTTPS=True.",
                "remediation": "Enable DomainEndpointOptions.EnforceHTTPS=True.",
            })
        tls_pol = str(ep.get("TLSSecurityPolicy", "") or "")
        if "TLS-1-2" not in tls_pol and "TLS-1-3" not in tls_pol:
            weak_tls += 1
            findings.append({
                "severity": "high",
                "control": "NIST-SC-8-OPENSEARCH-WEAK-TLS",
                "detail": f"OpenSearch domain {dname} uses weak or unset TLS policy ({tls_pol or 'unset'}).",
                "remediation": "Set TLSSecurityPolicy to Policy-Min-TLS-1-2-PFS-2023-10 or Policy-Min-TLS-1-3.",
            })
        n2n = d.get("NodeToNodeEncryptionOptions") or {}
        if not bool(n2n.get("Enabled", False)):
            n2n_off += 1
            findings.append({
                "severity": "high",
                "control": "NIST-SC-8-OPENSEARCH-NODE-ENCRYPTION",
                "detail": f"OpenSearch domain {dname} has NodeToNodeEncryption disabled.",
                "remediation": "Enable NodeToNodeEncryptionOptions.Enabled=True for east-west cluster traffic.",
            })

    deduction = sum(30 if f["severity"] == "critical" else 20 for f in findings)
    score = max(0, 100 - deduction)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"

    return {
        "region": region,
        "domain_count": len(domains),
        "public_endpoint_count": pub_cnt,
        "https_not_enforced_count": https_off,
        "weak_tls_policy_count": weak_tls,
        "node_encryption_disabled_count": n2n_off,
        "finding_count": len(findings),
        "posture_score": score,
        "grade": grade,
        "environment_tier": "sandbox",
        "findings": findings,
    }


@router.post("/api/v1/network/aws-opensearch-vpc-https-tls-sandbox/audit")
async def api_audit_aws_opensearch_vpc_https_tls(request: Request):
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
    return audit_aws_opensearch_vpc_https_tls(region=region, snapshot=snapshot)


def register(app, T=None):
    app.include_router(router)
