"""Enterprise SD-WAN Branch DIA Local Breakout & SASE Tunnel-Failover Auditor.

Evaluates branch SD-WAN edges (Cisco Catalyst SD-WAN, Prisma SD-WAN, Fortinet
Secure SD-WAN, VeloCloud) for encrypted IPsec/GRE steering of DIA traffic to
SASE/SWG (only verified SaaS exempted with App-ID pinning), dual-PoP sub-10s
SASE failover, zero inbound WAN port-forwards, mTLS controller auth, and SIEM.
Aligned with CISA TIC 3.0 Branch Office, NIST SP 800-53 SC-7 & SASE Standards.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_SDWAN_DIA = [
    ("sdwan_branch_region", "Enterprise SD-WAN branch site or regional DIA breakout profile", "text"),
    ("sdwan_sase_stack", "SD-WAN + SASE Stack (Prisma SD-WAN + Access, Cisco SD-WAN + Zscaler, FortiSASE)", "text"),
    ("dia_steered_to_sase_swg", "100% of general branch DIA traffic steered over IPsec/GRE to SASE/SWG (verified SaaS only exempt)", "bool"),
    ("dual_pop_sub10s_sase_failover", "Primary & secondary SASE PoP tunnels configured with automated <10s failover", "bool"),
    ("zero_inbound_wan_portforwards", "Zero inbound NAT port-forwards or exposed admin portals on branch DIA WAN interfaces", "bool"),
    ("controller_mtls_pki_enrolled", "SD-WAN edges authenticate to orchestrator/controllers via hardware-backed mTLS PKI certs", "bool"),
    ("dia_bypass_tunnel_down_siem", "SASE tunnel-down events, DIA policy bypasses and WAN port-scans alert NOC/SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified SD-WAN branch DIA breakout & SASE tunnel-failover findings", "text"),
]

_DEMO_SDWAN_DIA = [
    {
        "sdwan_branch_region": "na-branches-prisma-sdwan-sase-dualpop",
        "sdwan_sase_stack": "Prisma SD-WAN + Prisma Access Dual-PoP (Zero Raw DIA + Zero Inbound NAT + mTLS)",
        "dia_steered_to_sase_swg": True,
        "dual_pop_sub10s_sase_failover": True,
        "zero_inbound_wan_portforwards": True,
        "controller_mtls_pki_enrolled": True,
        "dia_bypass_tunnel_down_siem": True,
    },
    {
        "sdwan_branch_region": "legacy-branches-raw-dia-failopen",
        "sdwan_sase_stack": "Raw Local DIA Breakout (Single SASE PoP / Fail-Open / Inbound WAN Port-Forwards)",
        "dia_steered_to_sase_swg": False,
        "dual_pop_sub10s_sase_failover": False,
        "zero_inbound_wan_portforwards": False,
        "controller_mtls_pki_enrolled": False,
        "dia_bypass_tunnel_down_siem": False,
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


def audit_sdwan_branch_dia_sase_breakout(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_SDWAN_DIA
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("dia_steered_to_sase_swg", False):
            risk += 30
            notes.append("Uninspected raw branch DIA breakout bypasses central SASE/SWG threat & DLP controls")
        if not item.get("zero_inbound_wan_portforwards", False):
            risk += 25
            notes.append("Inbound port-forwards on branch DIA WAN IPs expose internal servers to internet exploitation")
        if not item.get("dual_pop_sub10s_sase_failover", False):
            risk += 20
            notes.append("Single-PoP SASE steering causes branch outages or dangerous fail-open uninspected breakout")
        if not item.get("controller_mtls_pki_enrolled", False):
            risk += 15
            notes.append("Weak PSK or non-mTLS controller auth risks rogue SD-WAN edge enrollment")
        if not item.get("dia_bypass_tunnel_down_siem", False):
            risk += 10
            notes.append("SASE tunnel-down events and DIA bypasses not alerted in NOC/SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "sdwan_branch_region": str(item.get("sdwan_branch_region", "unknown")),
            "sdwan_sase_stack": str(item.get("sdwan_sase_stack", "unknown")),
            "dia_steered_to_sase_swg": bool(item.get("dia_steered_to_sase_swg", False)),
            "dual_pop_sub10s_sase_failover": bool(item.get("dual_pop_sub10s_sase_failover", False)),
            "zero_inbound_wan_portforwards": bool(item.get("zero_inbound_wan_portforwards", False)),
            "controller_mtls_pki_enrolled": bool(item.get("controller_mtls_pki_enrolled", False)),
            "dia_bypass_tunnel_down_siem": bool(item.get("dia_bypass_tunnel_down_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_sdwan_branch_local_breakout_dia_zscaler_prisma_auditor",
        "standards": ["CISA TIC 3.0 Branch Office", "NIST SP 800-53 SC-7", "Enterprise SASE Standard"],
        "total_regions": len(results),
        "critical_regions": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise SD-WAN Branch DIA Local Breakout & SASE Tunnel-Failover Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Branch Regions Audited:** {report['total_regions']} ({report['critical_regions']} critical)",
        "",
        "| Branch Region | Stack | SASE Steered | Dual-PoP | No Inbound NAT | mTLS Ctrl | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['sdwan_branch_region']} | {r['sdwan_sase_stack']} | "
            f"{'Yes' if r['dia_steered_to_sase_swg'] else 'No'} | "
            f"{'Yes' if r['dual_pop_sub10s_sase_failover'] else 'No'} | "
            f"{'Yes' if r['zero_inbound_wan_portforwards'] else 'No'} | "
            f"{'Yes' if r['controller_mtls_pki_enrolled'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/sdwan-branch-dia-sase-breakout-sec/audit")
async def api_audit_sdwan_dia(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_sdwan_branch_dia_sase_breakout(body.get("items"))


@router.post("/network/sdwan-branch-dia-sase-breakout-sec.md", response_class=PlainTextResponse)
async def md_audit_sdwan_dia(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_sdwan_branch_dia_sase_breakout(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
