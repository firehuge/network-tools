"""SD-WAN Direct Internet Breakout (DIA) & SSE/SWG Cloud Inspection Auditor.

Evaluates branch SD-WAN Direct Internet Access policies for mandatory SSE/SWG
tunnel steering on untrusted web traffic, verified SaaS-only local bypasses,
fail-closed tunnel security, dual-ISP BFD failover health, and SIEM logging.
Aligned with NIST SP 800-207, CISA ZTMM 2.0, and Gartner SASE/SSE Controls.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_SDWAN_DIA = [
    ("branch_site", "SD-WAN branch site or DIA policy group name", "text"),
    ("sdwan_sse_pair", "Pair (Cisco SD-WAN + Umbrella, Prisma SD-WAN + Access, FortiSASE)", "text"),
    ("dia_steered_to_sse", "Non-trusted branch web traffic steered via IPsec/GRE to SSE/SWG", "bool"),
    ("local_bypass_verified_saas", "Local DIA bypass limited strictly to verified SaaS/UCaaS feeds", "bool"),
    ("fail_closed_tunnel_policy", "SSE tunnel failure falls back to hub inspection or fail-closed", "bool"),
    ("dual_isp_bfd_active", "Dual-ISP active/active BFD health probes protect SSE tunnels", "bool"),
    ("dia_flows_logged_siem", "Branch DIA and SSE bypass flows streamed to central SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified SD-WAN DIA & SSE inspection findings", "text"),
]

_DEMO_SDWAN_DIA = [
    {
        "branch_site": "branch-regional-hq-prisma-sase",
        "sdwan_sse_pair": "Prisma SD-WAN + Prisma Access",
        "dia_steered_to_sse": True,
        "local_bypass_verified_saas": True,
        "fail_closed_tunnel_policy": True,
        "dual_isp_bfd_active": True,
        "dia_flows_logged_siem": True,
    },
    {
        "branch_site": "branch-retail-uninspected-dia",
        "sdwan_sse_pair": "Legacy Local NAT Breakout",
        "dia_steered_to_sse": False,
        "local_bypass_verified_saas": False,
        "fail_closed_tunnel_policy": False,
        "dual_isp_bfd_active": False,
        "dia_flows_logged_siem": False,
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


def audit_sdwan_dia_sse(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_SDWAN_DIA
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("dia_steered_to_sse", False):
            risk += 30
            notes.append("Branch DIA breaks out directly to internet without SSE/SWG inspection")
        if not item.get("local_bypass_verified_saas", False):
            risk += 20
            notes.append("Local DIA bypass includes unverified or overly broad wildcard domains")
        if not item.get("fail_closed_tunnel_policy", False):
            risk += 20
            notes.append("SSE tunnel outage fails open to uninspected local NAT breakout")
        if not item.get("dual_isp_bfd_active", False):
            risk += 15
            notes.append("Single-ISP or unmonitored SSE tunnel lacks BFD failover")
        if not item.get("dia_flows_logged_siem", False):
            risk += 15
            notes.append("Branch DIA flow and bypass logs not forwarded to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "branch_site": str(item.get("branch_site", "unknown")),
            "sdwan_sse_pair": str(item.get("sdwan_sse_pair", "unknown")),
            "dia_steered_to_sse": bool(item.get("dia_steered_to_sse", False)),
            "local_bypass_verified_saas": bool(item.get("local_bypass_verified_saas", False)),
            "fail_closed_tunnel_policy": bool(item.get("fail_closed_tunnel_policy", False)),
            "dual_isp_bfd_active": bool(item.get("dual_isp_bfd_active", False)),
            "dia_flows_logged_siem": bool(item.get("dia_flows_logged_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_branch_sdwan_direct_internet_breakout_sse_auditor",
        "standards": ["NIST SP 800-207", "CISA ZTMM 2.0", "SASE/SSE Best Practices"],
        "total_sites": len(results),
        "critical_sites": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# SD-WAN Direct Internet Breakout (DIA) & SSE/SWG Inspection Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Branch Sites Audited:** {report['total_sites']} ({report['critical_sites']} critical)",
        "",
        "| Site | SD-WAN + SSE | Steered SSE | Verified Bypass | Fail-Closed | BFD | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['branch_site']} | {r['sdwan_sse_pair']} | "
            f"{'Yes' if r['dia_steered_to_sse'] else 'No'} | "
            f"{'Yes' if r['local_bypass_verified_saas'] else 'No'} | "
            f"{'Yes' if r['fail_closed_tunnel_policy'] else 'No'} | "
            f"{'Yes' if r['dual_isp_bfd_active'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/sdwan-dia-sse-cloud-inspection/audit")
async def api_audit_sdwan_dia(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_sdwan_dia_sse(body.get("items"))


@router.post("/network/sdwan-dia-sse-cloud-inspection.md", response_class=PlainTextResponse)
async def md_audit_sdwan_dia(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_sdwan_dia_sse(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
