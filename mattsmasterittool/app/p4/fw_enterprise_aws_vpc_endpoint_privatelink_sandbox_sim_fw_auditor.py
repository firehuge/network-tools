"""AWS VPC Endpoint & PrivateLink Policy Lockdown Auditor - Moto Sandbox (FWV232B).

Audits AWS VPC Gateway and Interface Endpoints (PrivateLink) via live ``boto3``
``ec2.describe_vpc_endpoints()`` (verified against Moto 5.2.7 ``sandbox``) or
offline JSON snapshots. Detects wildcard data-exfiltration policies
(``Principal:*`` + ``Action:*`` + ``Resource:*``), missing ``aws:PrincipalOrgID``
condition guardrails, disabled ``PrivateDnsEnabled`` on Interface endpoints,
and unattached security groups.
"""
from __future__ import annotations

import json
from typing import Any, Dict, List

from fastapi import APIRouter, Request

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("mode", "Execution mode (sandbox/live/offline)", "enum"),
    ("endpoint_count", "Total VPC endpoints inspected", "int"),
    ("finding_count", "Number of PrivateLink/VPC-endpoint policy findings", "int"),
    ("risk_level", "Overall risk level (pass/low/medium/high/critical)", "enum"),
    ("findings", "Detailed findings list", "list"),
]


def fetch_aws_vpc_endpoints(region: str = "us-east-1", ec2_client: Any = None) -> List[Dict[str, Any]]:
    """Fetch VPC endpoints using boto3 EC2 client (supports Moto sandbox)."""
    if ec2_client is None:
        import boto3
        ec2_client = boto3.client("ec2", region_name=region)
    resp = ec2_client.describe_vpc_endpoints()
    return list(resp.get("VpcEndpoints") or [])


def _has_org_guardrail(stmt: Dict[str, Any]) -> bool:
    cond = stmt.get("Condition") or {}
    raw = json.dumps(cond).lower()
    return "aws:principalorgid" in raw or "aws:resourceorgid" in raw


def audit_aws_vpc_endpoints(payload: Dict[str, Any], ec2_client: Any = None) -> Dict[str, Any]:
    region = str(payload.get("region") or "us-east-1")
    mode = str(payload.get("mode") or "sandbox")
    endpoints = payload.get("vpc_endpoints")
    if endpoints is None:
        endpoints = fetch_aws_vpc_endpoints(region=region, ec2_client=ec2_client)

    findings: List[Dict[str, Any]] = []
    for ep in endpoints:
        ep_id = str(ep.get("VpcEndpointId") or "unknown")
        ep_type = str(ep.get("VpcEndpointType") or "Gateway")
        svc = str(ep.get("ServiceName") or "")
        raw_pol = ep.get("PolicyDocument")
        if raw_pol:
            try:
                pol = json.loads(raw_pol) if isinstance(raw_pol, str) else raw_pol
            except Exception:
                pol = {}
            stmts = pol.get("Statement") or []
            if isinstance(stmts, dict):
                stmts = [stmts]
            for st in stmts:
                if str(st.get("Effect", "")).lower() != "allow":
                    continue
                princ = st.get("Principal")
                act = st.get("Action")
                res = st.get("Resource")
                wild_p = princ == "*" or (isinstance(princ, dict) and princ.get("AWS") == "*")
                wild_a = act == "*" or (isinstance(act, list) and "*" in act)
                wild_r = res == "*" or (isinstance(res, list) and "*" in res)
                if wild_p and wild_a and wild_r and not _has_org_guardrail(st):
                    findings.append({
                        "code": "VPCE-WILDCARD-EXFIL-POLICY",
                        "severity": "high",
                        "endpoint_id": ep_id,
                        "service": svc,
                        "detail": f"VPC endpoint {ep_id} ({svc}) allows Principal:*/Action:*/Resource:* without aws:PrincipalOrgID.",
                        "remediation": "Restrict PolicyDocument to explicit account/org principals and approved bucket/service ARNs.",
                    })
        else:
            findings.append({
                "code": "VPCE-POLICY-MISSING",
                "severity": "medium",
                "endpoint_id": ep_id,
                "service": svc,
                "detail": f"VPC endpoint {ep_id} ({svc}) has no explicit resource PolicyDocument.",
                "remediation": "Attach a least-privilege VPC endpoint policy scoped with aws:PrincipalOrgID.",
            })

        if ep_type.lower() == "interface":
            if not bool(ep.get("PrivateDnsEnabled", False)):
                findings.append({
                    "code": "VPCE-PRIVATE-DNS-DISABLED",
                    "severity": "medium",
                    "endpoint_id": ep_id,
                    "service": svc,
                    "detail": f"Interface endpoint {ep_id} has PrivateDnsEnabled=False; traffic may hairpin to public endpoints.",
                    "remediation": "Enable PrivateDnsEnabled so AWS SDK traffic stays inside PrivateLink.",
                })
            if not (ep.get("Groups") or []):
                findings.append({
                    "code": "VPCE-SECURITY-GROUP-MISSING",
                    "severity": "high",
                    "endpoint_id": ep_id,
                    "service": svc,
                    "detail": f"Interface endpoint {ep_id} has no attached Security Groups.",
                    "remediation": "Attach a dedicated Security Group restricting TCP/443 to approved workload subnets.",
                })

    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    top = max((sev_rank.get(f["severity"], 0) for f in findings), default=0)
    risk = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "pass"}[top]
    return {
        "schema": "mmit.fw.aws_vpce_privatelink_sandbox.v1",
        "region": region,
        "mode": mode,
        "endpoint_count": len(endpoints),
        "finding_count": len(findings),
        "risk_level": risk,
        "findings": findings,
    }


@router.post("/api/v1/network/aws-vpce-privatelink-sandbox/audit")
async def api_aws_vpce_privatelink_audit(request: Request) -> Dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return audit_aws_vpc_endpoints(payload if isinstance(payload, dict) else {})


def register(app, T=None):
    app.include_router(router)
