"""Enterprise DNS RPZ Threat Blocking, Split-Horizon & AXFR/TSIG Auditor.

Evaluates authoritative and recursive DNS planes for RPZ threat sinkholing,
strict split-horizon separation (no internal RFC 1918/AD leaks), TSIG-locked
AXFR/IXFR zone transfers, disabled recursion on public authoritative servers,
and full SIEM query logging.
Aligned with NIST SP 800-81-2, CISA Protective DNS, and CIS DNS Benchmarks.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_DNS_RPZ = [
    ("dns_plane", "Enterprise DNS cluster or zone plane name", "text"),
    ("dns_vendor", "Platform (Infoblox, BIND9, Windows DNS, Route53 Resolver)", "text"),
    ("rpz_threat_sinkhole_active", "DNS RPZ actively sinkholes malware, phishing and C2 feeds", "bool"),
    ("split_horizon_no_internal_leak", "Split-horizon blocks internal RFC 1918/AD hostnames on public DNS", "bool"),
    ("axfr_tsig_locked", "AXFR/IXFR zone transfers locked to TSIG-authenticated secondaries", "bool"),
    ("public_auth_no_recursion", "Recursion strictly disabled on public authoritative DNS servers", "bool"),
    ("dns_query_logs_to_siem", "Full recursive and RPZ hit query logs streamed to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified DNS RPZ and zone-transfer findings", "text"),
]

_DEMO_DNS_RPZ = [
    {
        "dns_plane": "prod-infoblox-protective-dns",
        "dns_vendor": "Infoblox NIOS + Protective DNS",
        "rpz_threat_sinkhole_active": True,
        "split_horizon_no_internal_leak": True,
        "axfr_tsig_locked": True,
        "public_auth_no_recursion": True,
        "dns_query_logs_to_siem": True,
    },
    {
        "dns_plane": "legacy-bind-open-axfr",
        "dns_vendor": "Legacy BIND9 Public/Internal",
        "rpz_threat_sinkhole_active": False,
        "split_horizon_no_internal_leak": False,
        "axfr_tsig_locked": False,
        "public_auth_no_recursion": False,
        "dns_query_logs_to_siem": False,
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


def audit_dns_rpz_split_horizon(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_DNS_RPZ
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("rpz_threat_sinkhole_active", False):
            risk += 25
            notes.append("No Protective DNS / RPZ malware and C2 sinkholing active")
        if not item.get("split_horizon_no_internal_leak", False):
            risk += 20
            notes.append("Internal RFC 1918 or AD hostnames leak in public DNS zones")
        if not item.get("axfr_tsig_locked", False):
            risk += 25
            notes.append("AXFR/IXFR zone transfers permitted without TSIG authentication")
        if not item.get("public_auth_no_recursion", False):
            risk += 15
            notes.append("Open recursion enabled on public authoritative DNS (amplification risk)")
        if not item.get("dns_query_logs_to_siem", False):
            risk += 15
            notes.append("DNS query and RPZ block logs not forwarded to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "dns_plane": str(item.get("dns_plane", "unknown")),
            "dns_vendor": str(item.get("dns_vendor", "unknown")),
            "rpz_threat_sinkhole_active": bool(item.get("rpz_threat_sinkhole_active", False)),
            "split_horizon_no_internal_leak": bool(item.get("split_horizon_no_internal_leak", False)),
            "axfr_tsig_locked": bool(item.get("axfr_tsig_locked", False)),
            "public_auth_no_recursion": bool(item.get("public_auth_no_recursion", False)),
            "dns_query_logs_to_siem": bool(item.get("dns_query_logs_to_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_dns_rpz_split_horizon_zone_transfer_auditor",
        "standards": ["NIST SP 800-81-2", "CISA Protective DNS", "CIS DNS"],
        "total_planes": len(results),
        "critical_planes": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise DNS RPZ, Split-Horizon & AXFR/TSIG Hardening Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **DNS Planes Audited:** {report['total_planes']} ({report['critical_planes']} critical)",
        "",
        "| DNS Plane | Vendor | RPZ Active | Split-Horizon | AXFR TSIG | No Pub Rec | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['dns_plane']} | {r['dns_vendor']} | "
            f"{'Yes' if r['rpz_threat_sinkhole_active'] else 'No'} | "
            f"{'Yes' if r['split_horizon_no_internal_leak'] else 'No'} | "
            f"{'Yes' if r['axfr_tsig_locked'] else 'No'} | "
            f"{'Yes' if r['public_auth_no_recursion'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/dns-rpz-split-horizon-axfr/audit")
async def api_audit_dns_rpz(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_dns_rpz_split_horizon(body.get("items"))


@router.post("/network/dns-rpz-split-horizon-axfr.md", response_class=PlainTextResponse)
async def md_audit_dns_rpz(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_dns_rpz_split_horizon(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
