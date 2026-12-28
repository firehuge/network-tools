"""AWS Classic Load Balancer (ELB) Deprecation & TLS Auditor - Moto Sandbox (FWV233D).

Audits legacy AWS Classic Load Balancers via live ``boto3``
``elb.describe_load_balancers()`` (verified against Moto 5.2.7 ``sandbox``) or
offline JSON snapshots. Flags deprecated Classic ELB usage (cannot attach
AWS WAFv2 directly), cleartext HTTP/TCP listeners, and legacy SSL policies.
"""
from __future__ import annotations

from typing import Any, Dict, List

from fastapi import APIRouter, Request

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("mode", "Execution mode (sandbox/live/offline)", "enum"),
    ("clb_count", "Total Classic Load Balancers inspected", "int"),
    ("finding_count", "Number of Classic ELB deprecation/TLS findings", "int"),
    ("risk_level", "Overall risk level (pass/low/medium/high/critical)", "enum"),
    ("findings", "Detailed findings list", "list"),
]


def fetch_aws_classic_elbs(region: str = "us-east-1", elb_client: Any = None) -> List[Dict[str, Any]]:
    if elb_client is None:
        import boto3
        elb_client = boto3.client("elb", region_name=region)
    resp = elb_client.describe_load_balancers()
    return list(resp.get("LoadBalancerDescriptions") or [])


def audit_aws_classic_elbs(payload: Dict[str, Any], elb_client: Any = None) -> Dict[str, Any]:
    region = str(payload.get("region") or "us-east-1")
    mode = str(payload.get("mode") or "sandbox")
    clbs = payload.get("classic_elbs")
    if clbs is None:
        clbs = fetch_aws_classic_elbs(region=region, elb_client=elb_client)

    findings: List[Dict[str, Any]] = []
    for clb in clbs:
        name = str(clb.get("LoadBalancerName") or "unknown")
        findings.append({
            "code": "CLB-LEGACY-NO-WAFV2",
            "severity": "medium",
            "load_balancer": name,
            "detail": f"Classic Load Balancer '{name}' is legacy and does not support AWS WAFv2 WebACL attachment.",
            "remediation": "Migrate Classic ELB to Application Load Balancer (ALB) with AWS WAFv2 and TLS 1.3.",
        })
        for ld in (clb.get("ListenerDescriptions") or []):
            lst = ld.get("Listener") or {}
            proto = str(lst.get("Protocol") or "").upper()
            port = int(lst.get("LoadBalancerPort") or 0)
            if proto in ("HTTP", "TCP"):
                findings.append({
                    "code": "CLB-CLEARTEXT-LISTENER",
                    "severity": "high",
                    "load_balancer": name,
                    "port": port,
                    "detail": f"Classic ELB '{name}' exposes unencrypted {proto} listener on port {port}.",
                    "remediation": "Terminate HTTPS (TLS 1.2+) on an ALB and redirect HTTP/80 to HTTPS/443.",
                })
            pols = [str(p) for p in (ld.get("PolicyNames") or [])]
            for pol in pols:
                if "2011-" in pol or "2014-" in pol or "2015-" in pol or "TLS-1-0" in pol or "TLS-1-1" in pol:
                    findings.append({
                        "code": "CLB-WEAK-SSL-POLICY",
                        "severity": "high",
                        "load_balancer": name,
                        "policy": pol,
                        "detail": f"Classic ELB '{name}' uses legacy SSL policy '{pol}'.",
                        "remediation": "Upgrade to TLS 1.2+/1.3 security policy on ALB/NLB.",
                    })

    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    top = max((sev_rank.get(f["severity"], 0) for f in findings), default=0)
    risk = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "pass"}[top]
    return {
        "schema": "mmit.fw.aws_classic_elb_sandbox.v1",
        "region": region,
        "mode": mode,
        "clb_count": len(clbs),
        "finding_count": len(findings),
        "risk_level": risk,
        "findings": findings,
    }


@router.post("/api/v1/network/aws-classic-elb-sandbox/audit")
async def api_aws_classic_elb_audit(request: Request) -> Dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return audit_aws_classic_elbs(payload if isinstance(payload, dict) else {})


def register(app, T=None):
    app.include_router(router)
