"""AWS ELBv2 Desync Mitigation Mode Auditor (sandbox Moto).

Audits Application Load Balancers via elbv2.describe_load_balancers and
elbv2.describe_load_balancer_attributes for HTTP desync mitigation mode that is
not set to strictest or defensive.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

SAFE_MODES = ("strictest", "defensive")

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("load_balancer", "Application Load Balancer name", "text"),
    ("desync_mitigation_mode", "routing.http.desync_mitigation_mode attribute value", "text"),
    ("desync_protected", "Whether desync mitigation mode is strictest or defensive", "bool"),
    ("risk_level", "Overall ALB desync mitigation risk level", "enum"),
    ("findings", "List of ALB desync mitigation findings", "list"),
]


def evaluate_elbv2_desync(load_balancers: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for lb in load_balancers:
        if not isinstance(lb, dict):
            continue
        if str(lb.get("Type") or "application").lower() != "application":
            continue
        name = str(lb.get("LoadBalancerName") or lb.get("load_balancer") or "")
        attrs = lb.get("Attributes") if isinstance(lb.get("Attributes"), list) else []
        mode = ""
        for a in attrs:
            if isinstance(a, dict) and a.get("Key") == "routing.http.desync_mitigation_mode":
                mode = str(a.get("Value") or "").lower()
        if not mode:
            mode = str(lb.get("desync_mitigation_mode") or "defensive").lower()
        protected = mode in SAFE_MODES

        findings: list[str] = []
        if not protected:
            findings.append(f"Application Load Balancer '{name}' desync mitigation mode is '{mode}', not strictest or defensive")

        rows.append({
            "load_balancer": name,
            "desync_mitigation_mode": mode,
            "desync_protected": protected,
            "risk_level": "pass" if protected else "high",
            "findings": findings,
        })

    return {
        "auditor": "fw_enterprise_aws_elbv2_desync_sim",
        "mode": "sandbox",
        "load_balancer_count": len(rows),
        "monitor_mode_count": sum(1 for r in rows if not r["desync_protected"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_elbv2_desync(elbv2_client: Any) -> dict[str, Any]:
    detailed: list[dict[str, Any]] = []
    for lb in elbv2_client.describe_load_balancers().get("LoadBalancers", []):
        arn = lb.get("LoadBalancerArn")
        attrs: list[dict[str, Any]] = []
        if arn:
            attrs = elbv2_client.describe_load_balancer_attributes(LoadBalancerArn=arn).get("Attributes", [])
        detailed.append({**lb, "Attributes": attrs})
    return evaluate_elbv2_desync(detailed)


@router.post("/api/v1/network/aws-elbv2-desync/audit")
async def api_aws_elbv2_desync_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    lbs = payload.get("load_balancers") if isinstance(payload, dict) and isinstance(payload.get("load_balancers"), list) else []
    return JSONResponse(evaluate_elbv2_desync(lbs))


@router.get("/network/aws-elbv2-desync/report.md")
async def ui_aws_elbv2_desync_markdown() -> PlainTextResponse:
    sample = evaluate_elbv2_desync([
        {"LoadBalancerName": "alb-strict", "Type": "application", "Attributes": [{"Key": "routing.http.desync_mitigation_mode", "Value": "strictest"}]}
    ])
    lines = ["# AWS ELBv2 Desync Mitigation Audit (sandbox)", "", "| Load Balancer | Mode | Protected | Risk |", "| --- | --- | --- | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['load_balancer']} | {r['desync_mitigation_mode']} | {r['desync_protected']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
