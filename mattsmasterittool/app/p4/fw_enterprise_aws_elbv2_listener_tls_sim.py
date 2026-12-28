"""Moto sandbox AWS ELBv2 ALB/NLB listener cleartext HTTP redirect and TLS policy auditor."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("load_balancer_name", "ELBv2 load balancer name", "text"),
    ("scheme", "internet-facing or internal", "text"),
    ("verification_tier", "Verification tier", "text"),
    ("listener_count", "Total listeners", "int"),
    ("cleartext_non_redirect_count", "HTTP listeners without HTTPS redirect", "int"),
    ("legacy_tls_policy_count", "Listeners using legacy TLS 1.0/1.1 policy", "int"),
    ("risk_level", "Overall risk rating", "enum"),
    ("findings", "Audit findings", "list"),
]

_LEGACY_POLICIES = (
    "ELBSecurityPolicy-2016-08",
    "ELBSecurityPolicy-TLS-1-0",
    "ELBSecurityPolicy-TLS-1-1",
    "ELBSecurityPolicy-2015-05",
)


def audit_aws_elbv2_listener_tls(
    region: str = "us-east-1",
    client: Any = None,
) -> dict[str, Any]:
    if client is None:
        import boto3
        client = boto3.client("elbv2", region_name=region)
    lbs = client.describe_load_balancers().get("LoadBalancers") or []
    rows: list[dict[str, Any]] = []
    for lb in lbs:
        name = str(lb.get("LoadBalancerName", ""))
        arn = str(lb.get("LoadBalancerArn", ""))
        scheme = str(lb.get("Scheme", "internal"))
        listeners = client.describe_listeners(LoadBalancerArn=arn).get("Listeners") or []
        cleartext = 0
        legacy_tls = 0
        findings: list[str] = []
        for lis in listeners:
            proto = str(lis.get("Protocol", "")).upper()
            port = int(lis.get("Port", 0) or 0)
            ssl_pol = str(lis.get("SslPolicy", "") or "")
            actions = lis.get("DefaultActions") or []
            if proto == "HTTP":
                redirects_https = any(
                    str(a.get("Type", "")) == "redirect"
                    and str((a.get("RedirectConfig") or {}).get("Protocol", "")).upper() == "HTTPS"
                    for a in actions
                )
                if not redirects_https:
                    cleartext += 1
                    findings.append(f"Cleartext HTTP listener on port {port} does not redirect to HTTPS")
            if proto in ("HTTPS", "TLS") and ssl_pol and any(ssl_pol.startswith(lp) for lp in _LEGACY_POLICIES):
                legacy_tls += 1
                findings.append(f"Listener on port {port} uses deprecated TLS policy {ssl_pol}")
        if (cleartext > 0 and scheme == "internet-facing") or legacy_tls > 0:
            risk = "high"
        elif cleartext > 0:
            risk = "medium"
        else:
            risk = "low"
        rows.append({
            "load_balancer_name": name,
            "scheme": scheme,
            "verification_tier": "sandbox",
            "listener_count": len(listeners),
            "cleartext_non_redirect_count": cleartext,
            "legacy_tls_policy_count": legacy_tls,
            "risk_level": risk,
            "findings": findings,
        })
    return {
        "module": "fw_enterprise_aws_elbv2_listener_tls_sim",
        "verification_tier": "sandbox",
        "total_load_balancers": len(rows),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "rows": rows,
    }


@router.post("/api/v1/network/aws-elbv2-listener-tls-sim/audit")
async def api_audit_aws_elbv2_listener_tls(request: Request) -> dict[str, Any]:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    region = str(payload.get("region", "us-east-1")) if isinstance(payload, dict) else "us-east-1"
    return audit_aws_elbv2_listener_tls(region=region)


def register(app, T=None):
    app.include_router(router)
