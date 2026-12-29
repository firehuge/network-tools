"""AWS ELBv2 X-Forwarded-For Header Processing Auditor (sandbox Moto).

Audits Application Load Balancers via elbv2.describe_load_balancers and
elbv2.describe_load_balancer_attributes for X-Forwarded-For processing mode set
to preserve, which forwards client-supplied X-Forwarded-For values unchanged.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("load_balancer", "Application Load Balancer name", "text"),
    ("xff_processing_mode", "routing.http.xff_header_processing.mode value (default append)", "text"),
    ("xff_preserved", "Whether client-supplied X-Forwarded-For headers are preserved", "bool"),
    ("risk_level", "Overall ALB X-Forwarded-For handling risk level", "enum"),
    ("findings", "List of ALB X-Forwarded-For handling findings", "list"),
]


def evaluate_elbv2_xff(load_balancers: list[dict[str, Any]]) -> dict[str, Any]:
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
            if isinstance(a, dict) and a.get("Key") == "routing.http.xff_header_processing.mode":
                mode = str(a.get("Value") or "").lower()
        if not mode:
            mode = str(lb.get("xff_processing_mode") or "append").lower()
        preserved = mode == "preserve"

        findings: list[str] = []
        if preserved:
            findings.append(f"Application Load Balancer '{name}' preserves client-supplied X-Forwarded-For headers, allowing client IP spoofing")

        rows.append({
            "load_balancer": name,
            "xff_processing_mode": mode,
            "xff_preserved": preserved,
            "risk_level": "high" if preserved else "pass",
            "findings": findings,
        })

    return {
        "auditor": "fw_enterprise_aws_elbv2_xff_sim",
        "mode": "sandbox",
        "load_balancer_count": len(rows),
        "xff_preserved_count": sum(1 for r in rows if r["xff_preserved"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_elbv2_xff(elbv2_client: Any) -> dict[str, Any]:
    detailed: list[dict[str, Any]] = []
    for lb in elbv2_client.describe_load_balancers().get("LoadBalancers", []):
        arn = lb.get("LoadBalancerArn")
        attrs: list[dict[str, Any]] = []
        if arn:
            attrs = elbv2_client.describe_load_balancer_attributes(LoadBalancerArn=arn).get("Attributes", [])
        detailed.append({**lb, "Attributes": attrs})
    return evaluate_elbv2_xff(detailed)


@router.post("/api/v1/network/aws-elbv2-xff/audit")
async def api_aws_elbv2_xff_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    lbs = payload.get("load_balancers") if isinstance(payload, dict) and isinstance(payload.get("load_balancers"), list) else []
    return JSONResponse(evaluate_elbv2_xff(lbs))


@router.get("/network/aws-elbv2-xff/report.md")
async def ui_aws_elbv2_xff_markdown() -> PlainTextResponse:
    sample = evaluate_elbv2_xff([{"LoadBalancerName": "alb-append", "Type": "application", "Attributes": []}])
    lines = ["# AWS ELBv2 X-Forwarded-For Audit (sandbox)", "", "| Load Balancer | Mode | Preserved | Risk |", "| --- | --- | --- | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['load_balancer']} | {r['xff_processing_mode']} | {r['xff_preserved']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
