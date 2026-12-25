"""Cloud Network Egress, NAT Gateway & Cross-AZ Data-Transfer FinOps Auditor.

Evaluates AWS/Azure/GCP network spend hygiene: idle NAT Gateways or unattached
public IPs, Gateway/PrivateLink endpoints bypassing per-GB NAT fees, cross-AZ
data-transfer share (<=20%), private interconnect arbitrage, and egress budget alerts.
Aligned with FinOps Foundation Framework, NIST CM-8, and CIS Cloud Benchmarks.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_NET_FINOPS = [
    ("cloud_account", "Cloud account or subscription name", "text"),
    ("provider", "Cloud provider (AWS, Azure, GCP)", "text"),
    ("idle_nat_or_eip_count", "Count of idle NAT Gateways or unattached public IPs", "int"),
    ("storage_gateway_endpoints", "S3/Storage Gateway endpoints bypass paid NAT per-GB fees", "bool"),
    ("cross_az_traffic_pct", "Percent of inter-service traffic crossing AZ boundaries (<=20%)", "int"),
    ("private_interconnect_used", "High-volume egress uses Direct Connect / ExpressRoute", "bool"),
    ("egress_anomaly_alerting", "Automated daily network-egress FinOps anomaly alerts enabled", "bool"),
    ("risk_score", "Computed waste/risk score (0-100)", "int"),
    ("grade", "FinOps posture grade (A-F)", "text"),
    ("findings", "Identified cloud network FinOps findings", "text"),
]

_DEMO_ACCOUNTS = [
    {
        "cloud_account": "prod-core-aws-us-east",
        "provider": "AWS",
        "idle_nat_or_eip_count": 0,
        "storage_gateway_endpoints": True,
        "cross_az_traffic_pct": 9,
        "private_interconnect_used": True,
        "egress_anomaly_alerting": True,
    },
    {
        "cloud_account": "analytics-sandbox-azure",
        "provider": "Azure",
        "idle_nat_or_eip_count": 6,
        "storage_gateway_endpoints": False,
        "cross_az_traffic_pct": 48,
        "private_interconnect_used": False,
        "egress_anomaly_alerting": False,
    },
]


def _grade(score: int) -> str:
    if score <= 10:
        return "A"
    if score <= 25:
        return "B"
    if score <= 45:
        return "C"
    if score <= 70:
        return "D"
    return "F"


def audit_cloud_egress_finops(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_ACCOUNTS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        idle = int(item.get("idle_nat_or_eip_count", 0))
        if idle > 0:
            risk += 25
            notes.append(f"{idle} idle NAT Gateways or unattached public IPs burning spend")
        if not item.get("storage_gateway_endpoints", False):
            risk += 25
            notes.append("Object storage traffic paying NAT per-GB fees (add Gateway/PrivateLink endpoint)")
        xaz = int(item.get("cross_az_traffic_pct", 0))
        if xaz > 20:
            risk += 20
            notes.append(f"Cross-AZ data transfer {xaz}% exceeds 20% FinOps threshold")
        if not item.get("private_interconnect_used", False):
            risk += 15
            notes.append("High-volume egress over public internet instead of Direct Connect/ExpressRoute")
        if not item.get("egress_anomaly_alerting", False):
            risk += 15
            notes.append("Missing automated daily network-egress FinOps anomaly alerts")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "cloud_account": str(item.get("cloud_account", "unknown")),
            "provider": str(item.get("provider", "unknown")),
            "idle_nat_or_eip_count": idle,
            "storage_gateway_endpoints": bool(item.get("storage_gateway_endpoints", False)),
            "cross_az_traffic_pct": xaz,
            "private_interconnect_used": bool(item.get("private_interconnect_used", False)),
            "egress_anomaly_alerting": bool(item.get("egress_anomaly_alerting", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_cloud_network_egress_finops_waste_auditor",
        "standards": ["FinOps Foundation Framework", "CIS Cloud Benchmarks", "NIST CM-8"],
        "total_accounts": len(results),
        "critical_accounts": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Cloud Network Egress & NAT FinOps Waste Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Waste/Risk: {report['average_risk_score']}/100)",
        f"- **Accounts Audited:** {report['total_accounts']} ({report['critical_accounts']} critical)",
        "",
        "| Account | Cloud | Idle NAT/EIP | Storage EP | Cross-AZ % | Private Link | Grade | Findings |",
        "| --- | --- | ---: | :---: | ---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['cloud_account']} | {r['provider']} | {r['idle_nat_or_eip_count']} | "
            f"{'Yes' if r['storage_gateway_endpoints'] else 'No'} | {r['cross_az_traffic_pct']}% | "
            f"{'Yes' if r['private_interconnect_used'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/cloud-egress-finops-waste/audit")
async def api_audit_net_finops(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_cloud_egress_finops(body.get("items"))


@router.post("/network/cloud-egress-finops-waste.md", response_class=PlainTextResponse)
async def md_audit_net_finops(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_cloud_egress_finops(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
