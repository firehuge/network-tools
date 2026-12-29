"""AWS ELBv2 Deletion Protection Auditor (sandbox Moto).

Audits load balancers via elbv2.describe_load_balancers and
elbv2.describe_load_balancer_attributes for deletion protection that is disabled.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("load_balancer", "Load balancer name", "text"),
    ("load_balancer_type", "Load balancer type", "text"),
    ("deletion_protection_enabled", "Whether deletion_protection.enabled is true", "bool"),
    ("risk_level", "Overall load balancer deletion protection risk level", "enum"),
    ("findings", "List of deletion protection findings", "list"),
]


def _attr(lb: dict[str, Any], key: str) -> str:
    attrs = lb.get("Attributes") if isinstance(lb.get("Attributes"), list) else []
    for a in attrs:
        if isinstance(a, dict) and a.get("Key") == key:
            return str(a.get("Value") or "").lower()
    return ""


def evaluate_elbv2_deletion_protection(load_balancers: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for lb in load_balancers:
        if not isinstance(lb, dict):
            continue
        name = str(lb.get("LoadBalancerName") or lb.get("load_balancer") or "")
        enabled = _attr(lb, "deletion_protection.enabled") == "true"
        findings: list[str] = []
        if not enabled:
            findings.append(f"Load balancer '{name}' does not have deletion protection enabled")
        rows.append({
            "load_balancer": name,
            "load_balancer_type": str(lb.get("Type") or ""),
            "deletion_protection_enabled": enabled,
            "risk_level": "pass" if enabled else "medium",
            "findings": findings,
        })
    return {
        "auditor": "fw_enterprise_aws_elbv2_deletion_protection_sim",
        "mode": "sandbox",
        "load_balancer_count": len(rows),
        "unprotected_count": sum(1 for r in rows if not r["deletion_protection_enabled"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_elbv2_deletion_protection(elbv2_client: Any) -> dict[str, Any]:
    detailed: list[dict[str, Any]] = []
    for lb in elbv2_client.describe_load_balancers().get("LoadBalancers", []):
        arn = lb.get("LoadBalancerArn")
        attrs: list[dict[str, Any]] = []
        if arn:
            attrs = elbv2_client.describe_load_balancer_attributes(LoadBalancerArn=arn).get("Attributes", [])
        detailed.append({**lb, "Attributes": attrs})
    return evaluate_elbv2_deletion_protection(detailed)


@router.post("/api/v1/network/aws-elbv2-deletion-protection/audit")
async def api_aws_elbv2_deletion_protection_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    lbs = payload.get("load_balancers") if isinstance(payload, dict) and isinstance(payload.get("load_balancers"), list) else []
    return JSONResponse(evaluate_elbv2_deletion_protection(lbs))


@router.get("/network/aws-elbv2-deletion-protection/report.md")
async def ui_aws_elbv2_deletion_protection_markdown() -> PlainTextResponse:
    sample = evaluate_elbv2_deletion_protection([{"LoadBalancerName": "alb-protected", "Type": "application", "Attributes": [{"Key": "deletion_protection.enabled", "Value": "true"}]}])
    lines = ["# AWS ELBv2 Deletion Protection Audit (sandbox)", "", "| Load Balancer | Type | Protected | Risk |", "| --- | --- | --- | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['load_balancer']} | {r['load_balancer_type']} | {r['deletion_protection_enabled']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
