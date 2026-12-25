"""Multi-Cloud Transit Gateway, Azure Virtual WAN & VPC Peering Guard.

Audits AWS Transit Gateway, Azure Virtual WAN, and GCP NCC/VPC peering
attachments against NIST SC-7, FedRAMP High, and CIS Multi-Cloud Network
benchmarks for:
- Transitive non-prod -> prod route leaks bypassing inline firewall inspection
- Uninspected default-route (0.0.0.0/0) cloud internet egress
- Unencrypted inter-region/hybrid transit links
- Disabled VPC/VNet Flow Logs.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_CLOUD_TRANSIT = [
    ("attachments_evaluated", "Total cloud transit/peering attachments audited", "int"),
    ("transit_score", "Multi-cloud transit segmentation & inspection score (0-100)", "int"),
    ("uninspected_prod_paths", "Non-prod -> prod transit paths lacking inline firewall inspection", "int"),
    ("uninspected_egress_count", "Attachments with uninspected internet egress", "int"),
    ("missing_flow_logs", "Attachments missing VPC/VNet flow logging", "int"),
    ("transit_compliant", "True when transit_score >= 85 and zero uninspected prod paths", "bool"),
]


def audit_cloud_transit_peering(attachments: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = list(attachments or [])
    findings: list[dict[str, Any]] = []
    uninspected_prod = 0
    uninspected_egress = 0
    no_logs = 0
    penalties = 0

    for a in items:
        name = str(a.get("name", "unnamed-attachment"))
        cloud = str(a.get("cloud", "aws")).lower()
        env = str(a.get("env", "nonprod")).lower()
        routes_prod = bool(a.get("routes_to_prod", False))
        inline_fw = bool(a.get("inspection_firewall_inline", False))
        encrypted = bool(a.get("encrypted_in_transit", True))
        egress_ok = bool(a.get("default_route_egress_inspected", False))
        logs = bool(a.get("flow_logs_enabled", False))

        issues: list[str] = []
        sev = "low"

        if env != "prod" and routes_prod and not inline_fw:
            uninspected_prod += 1
            penalties += 30
            sev = "critical"
            issues.append("Non-prod attachment routes to prod without inline firewall inspection")
        if not egress_ok:
            uninspected_egress += 1
            penalties += 20
            if sev != "critical":
                sev = "high"
            issues.append("Internet egress bypasses centralized inspection VPC/vHub firewall")
        if not encrypted:
            penalties += 15
            if sev == "low":
                sev = "high"
            issues.append("Inter-region/hybrid transit link lacks IPsec/MACsec encryption")
        if not logs:
            no_logs += 1
            penalties += 10
            if sev == "low":
                sev = "medium"
            issues.append("VPC/VNet Flow Logs disabled")

        if issues:
            findings.append({"attachment": name, "cloud": cloud, "env": env, "severity": sev, "issues": issues})

    score = max(0, 100 - min(100, penalties)) if items else 100
    return {
        "attachments_evaluated": len(items),
        "transit_score": score,
        "uninspected_prod_paths": uninspected_prod,
        "uninspected_egress_count": uninspected_egress,
        "missing_flow_logs": no_logs,
        "transit_compliant": score >= 85 and uninspected_prod == 0,
        "findings": findings,
    }


def render_cloud_transit_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Multi-Cloud Transit Gateway & Peering Audit",
        f"- **Attachments Audited:** `{res['attachments_evaluated']}` | **Transit Score:** `{res['transit_score']}/100` (Compliant: `{res['transit_compliant']}`)",
        f"- **Uninspected Prod Paths:** `{res['uninspected_prod_paths']}` | **Uninspected Egress:** `{res['uninspected_egress_count']}` | **Missing Flow Logs:** `{res['missing_flow_logs']}`",
        "",
    ]
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] `{f['attachment']}`** (`{f['cloud']}/{f['env']}`): {'; '.join(f['issues'])}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/cloud-transit-peering/audit")
async def api_audit_cloud_transit(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_cloud_transit_peering(body.get("attachments"))
    return JSONResponse(res)


@router.post("/network/cloud-transit-peering/audit.md")
async def ui_audit_cloud_transit_md(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_cloud_transit_peering(body.get("attachments"))
    return PlainTextResponse(render_cloud_transit_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
