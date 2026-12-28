"""Moto sandbox AWS Route 53 Health Check TLS, SNI, and failover threshold auditor."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("health_check_id", "Route 53 health check ID", "text"),
    ("verification_tier", "Verification tier", "text"),
    ("check_type", "Health check protocol type", "text"),
    ("target", "FQDN or IP target", "text"),
    ("port", "Target port", "int"),
    ("enable_sni", "TLS SNI enabled", "bool"),
    ("failure_threshold", "Consecutive failures before unhealthy", "int"),
    ("disabled", "Health check disabled flag", "bool"),
    ("inverted", "Health check inverted flag", "bool"),
    ("risk_level", "Overall risk rating", "enum"),
    ("findings", "Audit findings", "list"),
]


def audit_aws_route53_healthchecks(
    region: str = "us-east-1",
    client: Any = None,
) -> dict[str, Any]:
    if client is None:
        import boto3
        client = boto3.client("route53", region_name=region)
    resp = client.list_health_checks()
    checks = resp.get("HealthChecks") or []
    rows: list[dict[str, Any]] = []
    for hc in checks:
        hc_id = str(hc.get("Id", ""))
        cfg = hc.get("HealthCheckConfig") or {}
        ctype = str(cfg.get("Type", "UNKNOWN"))
        target = str(cfg.get("FullyQualifiedDomainName") or cfg.get("IPAddress") or "calculated")
        port = int(cfg.get("Port", 0) or 0)
        sni = bool(cfg.get("EnableSNI", False))
        threshold = int(cfg.get("FailureThreshold", 3) or 3)
        disabled = bool(cfg.get("Disabled", False))
        inverted = bool(cfg.get("Inverted", False))
        findings: list[str] = []
        if ctype in ("HTTP", "HTTP_STR_MATCH"):
            findings.append(f"Cleartext {ctype} health check exposes probes and lacks TLS validation")
        if ctype in ("HTTPS", "HTTPS_STR_MATCH") and not sni:
            findings.append("HTTPS health check has EnableSNI disabled; multi-tenant TLS endpoints may misroute")
        if disabled:
            findings.append("Health check is disabled; DNS failover protection is inactive")
        if threshold > 5:
            findings.append(f"High FailureThreshold ({threshold}) delays failover detection")
        if inverted:
            findings.append("Health check is inverted; verify failover logic is intentional")
        if ctype in ("HTTP", "HTTP_STR_MATCH") or disabled:
            risk = "high"
        elif findings:
            risk = "medium"
        else:
            risk = "low"
        rows.append({
            "health_check_id": hc_id,
            "verification_tier": "sandbox",
            "check_type": ctype,
            "target": target,
            "port": port,
            "enable_sni": sni,
            "failure_threshold": threshold,
            "disabled": disabled,
            "inverted": inverted,
            "risk_level": risk,
            "findings": findings,
        })
    return {
        "module": "fw_enterprise_aws_route53_healthcheck_sim",
        "verification_tier": "sandbox",
        "total_health_checks": len(rows),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "rows": rows,
    }


@router.post("/api/v1/network/aws-route53-healthcheck-sim/audit")
async def api_audit_aws_route53_healthchecks(request: Request) -> dict[str, Any]:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    region = str(payload.get("region", "us-east-1")) if isinstance(payload, dict) else "us-east-1"
    return audit_aws_route53_healthchecks(region=region)


def register(app, T=None):
    app.include_router(router)
