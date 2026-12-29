"""AWS ELBv2 WAF Fail-Open Auditor (sandbox Moto).

Audits Application Load Balancers via elbv2.describe_load_balancers and
elbv2.describe_load_balancer_attributes for waf.fail_open.enabled set to true,
which forwards requests when the associated WAF is unavailable.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("load_balancer", "Application Load Balancer name", "text"),
    ("waf_fail_open_enabled", "Whether waf.fail_open.enabled is true", "bool"),
    ("risk_level", "Overall ALB WAF fail-open risk level", "enum"),
    ("findings", "List of ALB WAF fail-open findings", "list"),
]


def _attr(lb: dict[str, Any], key: str) -> str:
    attrs = lb.get("Attributes") if isinstance(lb.get("Attributes"), list) else []
    for a in attrs:
        if isinstance(a, dict) and a.get("Key") == key:
            return str(a.get("Value") or "").lower()
    return ""


def evaluate_elbv2_waf_fail_open(load_balancers: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for lb in load_balancers:
        if not isinstance(lb, dict):
            continue
        if str(lb.get("Type") or "application").lower() != "application":
            continue
        name = str(lb.get("LoadBalancerName") or lb.get("load_balancer") or "")
        fail_open = _attr(lb, "waf.fail_open.enabled") == "true"
        findings: list[str] = []
        if fail_open:
            findings.append(f"Application Load Balancer '{name}' has WAF fail-open enabled and forwards traffic when WAF is unavailable")
        rows.append({
            "load_balancer": name,
            "waf_fail_open_enabled": fail_open,
            "risk_level": "high" if fail_open else "pass",
            "findings": findings,
        })
    return {
        "auditor": "fw_enterprise_aws_elbv2_waf_fail_open_sim",
        "mode": "sandbox",
        "load_balancer_count": len(rows),
        "fail_open_count": sum(1 for r in rows if r["waf_fail_open_enabled"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_elbv2_waf_fail_open(elbv2_client: Any) -> dict[str, Any]:
    detailed: list[dict[str, Any]] = []
    for lb in elbv2_client.describe_load_balancers().get("LoadBalancers", []):
        arn = lb.get("LoadBalancerArn")
        attrs: list[dict[str, Any]] = []
        if arn:
            attrs = elbv2_client.describe_load_balancer_attributes(LoadBalancerArn=arn).get("Attributes", [])
        detailed.append({**lb, "Attributes": attrs})
    return evaluate_elbv2_waf_fail_open(detailed)


@router.post("/api/v1/network/aws-elbv2-waf-fail-open/audit")
async def api_aws_elbv2_waf_fail_open_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    lbs = payload.get("load_balancers") if isinstance(payload, dict) and isinstance(payload.get("load_balancers"), list) else []
    return JSONResponse(evaluate_elbv2_waf_fail_open(lbs))


@router.get("/network/aws-elbv2-waf-fail-open/report.md")
async def ui_aws_elbv2_waf_fail_open_markdown() -> PlainTextResponse:
    sample = evaluate_elbv2_waf_fail_open([{"LoadBalancerName": "alb-closed", "Type": "application", "Attributes": []}])
    lines = ["# AWS ELBv2 WAF Fail-Open Audit (sandbox)", "", "| Load Balancer | Fail Open | Risk |", "| --- | --- | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['load_balancer']} | {r['waf_fail_open_enabled']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
