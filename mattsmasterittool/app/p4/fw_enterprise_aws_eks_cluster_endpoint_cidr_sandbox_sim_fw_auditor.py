"""AWS EKS Control-Plane API Endpoint & Audit Logging Auditor - Moto Sandbox (FWV235B).

Audits AWS EKS clusters via live ``boto3`` ``eks.list_clusters()`` and
``eks.describe_cluster()`` (verified against Moto 5.2.7 ``sandbox``) or
offline JSON snapshots. Detects unrestricted ``0.0.0.0/0`` public Kubernetes
API server endpoints, disabled private-endpoint access, and missing control-plane
``audit`` / ``authenticator`` logging.
"""
from __future__ import annotations

import ipaddress
from typing import Any, Dict, List

from fastapi import APIRouter, Request

router = APIRouter()

_ANY_V4 = f"{ipaddress.IPv4Address(0)}/0"

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("mode", "Execution mode (sandbox/live/offline)", "enum"),
    ("cluster_count", "Total EKS clusters inspected", "int"),
    ("finding_count", "Number of EKS control-plane perimeter findings", "int"),
    ("risk_level", "Overall risk level (pass/low/medium/high/critical)", "enum"),
    ("findings", "Detailed findings list", "list"),
]


def fetch_aws_eks_clusters(region: str = "us-east-1", eks_client: Any = None) -> List[Dict[str, Any]]:
    if eks_client is None:
        import boto3
        eks_client = boto3.client("eks", region_name=region)
    names = list(eks_client.list_clusters().get("clusters") or [])
    return [eks_client.describe_cluster(name=n).get("cluster") or {} for n in names]


def audit_aws_eks_endpoints(payload: Dict[str, Any], eks_client: Any = None) -> Dict[str, Any]:
    region = str(payload.get("region") or "us-east-1")
    mode = str(payload.get("mode") or "sandbox")
    clusters = payload.get("clusters")
    if clusters is None:
        clusters = fetch_aws_eks_clusters(region=region, eks_client=eks_client)

    findings: List[Dict[str, Any]] = []
    for cl in clusters:
        cname = str(cl.get("name") or "unknown")
        vpc_cfg = cl.get("resourcesVpcConfig") or {}
        pub = bool(vpc_cfg.get("endpointPublicAccess", True))
        priv = bool(vpc_cfg.get("endpointPrivateAccess", False))
        cidrs = [str(c) for c in (vpc_cfg.get("publicAccessCidrs") or [])]

        if pub and (_ANY_V4 in cidrs or not cidrs):
            findings.append({
                "code": "EKS-PUBLIC-API-OPEN-ANY",
                "severity": "critical",
                "cluster": cname,
                "detail": f"EKS cluster '{cname}' exposes its Kubernetes API server publicly to {_ANY_V4}.",
                "remediation": "Restrict publicAccessCidrs to corporate egress CIDRs or disable endpointPublicAccess.",
            })
        if not priv:
            findings.append({
                "code": "EKS-PRIVATE-ENDPOINT-DISABLED",
                "severity": "medium",
                "cluster": cname,
                "detail": f"EKS cluster '{cname}' has endpointPrivateAccess=False; worker-to-API traffic traverses public paths.",
                "remediation": "Enable endpointPrivateAccess=True so cluster control-plane traffic stays inside the VPC.",
            })

        log_enabled = set()
        for grp in ((cl.get("logging") or {}).get("clusterLogging") or []):
            if bool(grp.get("enabled", False)):
                log_enabled.update(str(t) for t in (grp.get("types") or []))
        if "audit" not in log_enabled or "authenticator" not in log_enabled:
            findings.append({
                "code": "EKS-CONTROL-PLANE-AUDIT-LOGS-MISSING",
                "severity": "high",
                "cluster": cname,
                "detail": f"EKS cluster '{cname}' does not enable both 'audit' and 'authenticator' control-plane logs.",
                "remediation": "Enable CloudWatch control-plane logging for api, audit, and authenticator.",
            })

    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    top = max((sev_rank.get(f["severity"], 0) for f in findings), default=0)
    risk = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "pass"}[top]
    return {
        "schema": "mmit.fw.aws_eks_endpoint_sandbox.v1",
        "region": region,
        "mode": mode,
        "cluster_count": len(clusters),
        "finding_count": len(findings),
        "risk_level": risk,
        "findings": findings,
    }


@router.post("/api/v1/network/aws-eks-endpoint-sandbox/audit")
async def api_aws_eks_endpoint_audit(request: Request) -> Dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return audit_aws_eks_endpoints(payload if isinstance(payload, dict) else {})


def register(app, T=None):
    app.include_router(router)
