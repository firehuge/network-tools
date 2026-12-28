"""AWS S3 Edge Network Perimeter, Public-Access-Block & TLS Policy Auditor - Moto Sandbox (FWV236C).

Audits AWS S3 buckets via live ``boto3`` ``s3.list_buckets()``,
``get_public_access_block()``, and ``get_bucket_policy()`` (verified against
Moto 5.2.7 ``sandbox``) or offline JSON snapshots. Detects missing/partial
Public Access Block, wildcard ``Principal:*`` public Allow statements, and
missing ``aws:SecureTransport=false`` explicit HTTP Deny rules.
"""
from __future__ import annotations

import json
from typing import Any, Dict, List

from fastapi import APIRouter, Request

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("mode", "Execution mode (sandbox/live/offline)", "enum"),
    ("bucket_count", "Total S3 buckets inspected", "int"),
    ("finding_count", "Number of S3 network perimeter findings", "int"),
    ("risk_level", "Overall risk level (pass/low/medium/high/critical)", "enum"),
    ("findings", "Detailed findings list", "list"),
]


def fetch_aws_s3_bucket_perimeters(region: str = "us-east-1", s3_client: Any = None) -> List[Dict[str, Any]]:
    if s3_client is None:
        import boto3
        s3_client = boto3.client("s3", region_name=region)
    buckets = list(s3_client.list_buckets().get("Buckets") or [])
    out: List[Dict[str, Any]] = []
    for b in buckets:
        name = str(b.get("Name") or "")
        pab = {}
        try:
            pab = s3_client.get_public_access_block(Bucket=name).get("PublicAccessBlockConfiguration") or {}
        except Exception:
            pab = {}
        pol = None
        try:
            pol = s3_client.get_bucket_policy(Bucket=name).get("Policy")
        except Exception:
            pol = None
        out.append({"Name": name, "PublicAccessBlock": pab, "Policy": pol})
    return out


def audit_aws_s3_perimeter(payload: Dict[str, Any], s3_client: Any = None) -> Dict[str, Any]:
    region = str(payload.get("region") or "us-east-1")
    mode = str(payload.get("mode") or "sandbox")
    buckets = payload.get("buckets")
    if buckets is None:
        buckets = fetch_aws_s3_bucket_perimeters(region=region, s3_client=s3_client)

    findings: List[Dict[str, Any]] = []
    for b in buckets:
        name = str(b.get("Name") or "unknown")
        pab = b.get("PublicAccessBlock") or {}
        if not (
            bool(pab.get("BlockPublicAcls", False))
            and bool(pab.get("IgnorePublicAcls", False))
            and bool(pab.get("BlockPublicPolicy", False))
            and bool(pab.get("RestrictPublicBuckets", False))
        ):
            findings.append({
                "code": "S3-PUBLIC-ACCESS-BLOCK-INCOMPLETE",
                "severity": "high",
                "bucket": name,
                "detail": f"S3 bucket '{name}' does not enable all 4 PublicAccessBlock controls.",
                "remediation": "Enable BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, and RestrictPublicBuckets.",
            })

        raw_pol = b.get("Policy")
        has_tls_deny = False
        if raw_pol:
            try:
                pol = json.loads(raw_pol) if isinstance(raw_pol, str) else raw_pol
            except Exception:
                pol = {}
            stmts = pol.get("Statement") or []
            if isinstance(stmts, dict):
                stmts = [stmts]
            for st in stmts:
                eff = str(st.get("Effect") or "").lower()
                princ = st.get("Principal")
                cond_raw = json.dumps(st.get("Condition") or {}).lower()
                if eff == "allow" and (princ == "*" or (isinstance(princ, dict) and princ.get("AWS") == "*")):
                    if "aws:sourcevpce" not in cond_raw and "aws:sourcevpc" not in cond_raw and "aws:principalorgid" not in cond_raw:
                        findings.append({
                            "code": "S3-WILDCARD-PUBLIC-BUCKET-POLICY",
                            "severity": "critical",
                            "bucket": name,
                            "detail": f"S3 bucket '{name}' allows Principal:* without VPC/Org condition guardrails.",
                            "remediation": "Remove Principal:* Allow statements or restrict to aws:SourceVpce / aws:PrincipalOrgID.",
                        })
                if eff == "deny" and "aws:securetransport" in cond_raw:
                    has_tls_deny = True

        if not has_tls_deny:
            findings.append({
                "code": "S3-TLS-SECURE-TRANSPORT-NOT-ENFORCED",
                "severity": "medium",
                "bucket": name,
                "detail": f"S3 bucket '{name}' policy lacks an explicit Deny when aws:SecureTransport is false.",
                "remediation": "Add a bucket policy statement denying all s3:* requests when aws:SecureTransport is false.",
            })

    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    top = max((sev_rank.get(f["severity"], 0) for f in findings), default=0)
    risk = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "pass"}[top]
    return {
        "schema": "mmit.fw.aws_s3_perimeter_sandbox.v1",
        "region": region,
        "mode": mode,
        "bucket_count": len(buckets),
        "finding_count": len(findings),
        "risk_level": risk,
        "findings": findings,
    }


@router.post("/api/v1/network/aws-s3-perimeter-sandbox/audit")
async def api_aws_s3_perimeter_audit(request: Request) -> Dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return audit_aws_s3_perimeter(payload if isinstance(payload, dict) else {})


def register(app, T=None):
    app.include_router(router)
