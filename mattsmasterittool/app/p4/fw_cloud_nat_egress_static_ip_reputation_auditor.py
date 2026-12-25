"""Cloud NAT Gateway Egress & Static IP Reputation Governance Auditor.

Evaluates cloud NAT and corporate static egress IP pools for prod/dev NAT pool
separation, automated RBL/AbuseIPDB reputation checks, NAT port-exhaustion and
anomaly alerting, outbound SMTP/25 + cryptomining blocks, and Flow Log private
instance attribution.
Aligned with NIST SP 800-53 SI-4 and CIS Cloud Benchmarks.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_NAT_REP = [
    ("nat_pool", "Cloud NAT gateway or static egress IP pool name", "text"),
    ("cloud_region", "Cloud/Region (AWS us-east-1, Azure EastUS, On-Prem DC)", "text"),
    ("prod_dev_nat_separated", "Production and dev/sandbox workloads use separate NAT IP pools", "bool"),
    ("rbl_reputation_monitored", "Automated RBL/AbuseIPDB reputation checks run on egress IPs", "bool"),
    ("port_exhaustion_alerted", "NAT port-exhaustion and destination-spike alerts active", "bool"),
    ("smtp25_mining_blocked", "Outbound TCP/25 SMTP and cryptomining pools blocked at NAT", "bool"),
    ("flow_attributed_to_host", "NAT translation/Flow Logs map public sessions to private host ID", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified NAT egress IP governance findings", "text"),
]

_DEMO_NAT = [
    {
        "nat_pool": "aws-prod-nat-gw-us-east-1",
        "cloud_region": "AWS us-east-1",
        "prod_dev_nat_separated": True,
        "rbl_reputation_monitored": True,
        "port_exhaustion_alerted": True,
        "smtp25_mining_blocked": True,
        "flow_attributed_to_host": True,
    },
    {
        "nat_pool": "shared-corp-dev-single-nat",
        "cloud_region": "Shared Cloud/Branch NAT",
        "prod_dev_nat_separated": False,
        "rbl_reputation_monitored": False,
        "port_exhaustion_alerted": False,
        "smtp25_mining_blocked": False,
        "flow_attributed_to_host": False,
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


def audit_cloud_nat_ip_reputation(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_NAT
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("prod_dev_nat_separated", False):
            risk += 20
            notes.append("Prod and dev/sandbox share NAT egress IPs (blocklist blast radius)")
        if not item.get("rbl_reputation_monitored", False):
            risk += 20
            notes.append("Static egress IPs not monitored against RBL/AbuseIPDB blocklists")
        if not item.get("port_exhaustion_alerted", False):
            risk += 15
            notes.append("No alerting on NAT ephemeral port exhaustion or spike anomalies")
        if not item.get("smtp25_mining_blocked", False):
            risk += 25
            notes.append("Outbound SMTP/25 and cryptomining pools permitted through NAT")
        if not item.get("flow_attributed_to_host", False):
            risk += 20
            notes.append("NAT Flow Logs lack private instance/host attribution for IR")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "nat_pool": str(item.get("nat_pool", "unknown")),
            "cloud_region": str(item.get("cloud_region", "unknown")),
            "prod_dev_nat_separated": bool(item.get("prod_dev_nat_separated", False)),
            "rbl_reputation_monitored": bool(item.get("rbl_reputation_monitored", False)),
            "port_exhaustion_alerted": bool(item.get("port_exhaustion_alerted", False)),
            "smtp25_mining_blocked": bool(item.get("smtp25_mining_blocked", False)),
            "flow_attributed_to_host": bool(item.get("flow_attributed_to_host", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_cloud_nat_egress_static_ip_reputation_auditor",
        "standards": ["NIST SP 800-53 SI-4", "CIS Cloud Benchmarks"],
        "total_pools": len(results),
        "critical_pools": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Cloud NAT Gateway Egress & Static IP Reputation Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **NAT Pools Audited:** {report['total_pools']} ({report['critical_pools']} critical)",
        "",
        "| NAT Pool | Region | Prod/Dev Split | RBL Check | Block 25/Mine | Host Log | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['nat_pool']} | {r['cloud_region']} | "
            f"{'Yes' if r['prod_dev_nat_separated'] else 'No'} | "
            f"{'Yes' if r['rbl_reputation_monitored'] else 'No'} | "
            f"{'Yes' if r['smtp25_mining_blocked'] else 'No'} | "
            f"{'Yes' if r['flow_attributed_to_host'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/cloud-nat-egress-ip-reputation/audit")
async def api_audit_nat_rep(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_cloud_nat_ip_reputation(body.get("items"))


@router.post("/network/cloud-nat-egress-ip-reputation.md", response_class=PlainTextResponse)
async def md_audit_nat_rep(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_cloud_nat_ip_reputation(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
