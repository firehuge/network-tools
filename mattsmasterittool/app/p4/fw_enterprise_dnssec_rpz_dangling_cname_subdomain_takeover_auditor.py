"""Enterprise DNSSEC, RPZ Sinkholing & Dangling CNAME Subdomain-Takeover Auditor.

Evaluates authoritative and recursive DNS planes (Infoblox, BIND, Route 53,
Cloudflare DNS) for DNSSEC ECDSA P-256 signing + valid registrar DS records,
active RPZ malware/C2 sinkholing on internal resolvers, zero dangling CNAME/NS
subdomain-takeover records, split-horizon internal zone isolation, and SIEM
DGA/NXDOMAIN-spike alerting.
Aligned with NIST SP 800-81-2 (Secure DNS) and CISA BOD 18-01 / SC-20.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_DNSSEC_RPZ = [
    ("dns_zone_plane", "Enterprise DNS authoritative zone or recursive resolver cluster", "text"),
    ("dns_platform", "DNS Stack (Infoblox NIOS, AWS Route 53, Cloudflare DNS, BIND 9.18)", "text"),
    ("dnssec_signed_valid_ds", "External authoritative zones enforce DNSSEC ECDSA P-256 signing with valid DS chain", "bool"),
    ("rpz_malware_c2_sinkhole", "Internal recursive resolvers enforce real-time RPZ malware/C2 threat-feed sinkholing", "bool"),
    ("zero_dangling_cname_takeover", "Zero dangling CNAME/ALIAS/NS records point to unclaimed cloud/SaaS endpoints", "bool"),
    ("split_horizon_no_internal_leak", "Split-horizon DNS blocks internal AD/RFC1918 hostnames from leaking externally", "bool"),
    ("dga_nxdomain_spikes_siem", "DNS tunneling, DGA NXDOMAIN bursts and RPZ sinkhole hits alert SOC via SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified DNSSEC, RPZ & dangling CNAME subdomain-takeover findings", "text"),
]

_DEMO_DNSSEC = [
    {
        "dns_zone_plane": "prod-infoblox-route53-dnssec-rpz",
        "dns_platform": "Infoblox NIOS + Route 53 (DNSSEC P-256 + RPZ Sinkhole + CNAME Hygiene)",
        "dnssec_signed_valid_ds": True,
        "rpz_malware_c2_sinkhole": True,
        "zero_dangling_cname_takeover": True,
        "split_horizon_no_internal_leak": True,
        "dga_nxdomain_spikes_siem": True,
    },
    {
        "dns_zone_plane": "unsigned-legacy-dns-dangling-cnames",
        "dns_platform": "Unsigned Legacy BIND (4 Dangling SaaS CNAMEs / No RPZ / Open AXFR)",
        "dnssec_signed_valid_ds": False,
        "rpz_malware_c2_sinkhole": False,
        "zero_dangling_cname_takeover": False,
        "split_horizon_no_internal_leak": False,
        "dga_nxdomain_spikes_siem": False,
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


def audit_dnssec_rpz_dangling_cname(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_DNSSEC
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("zero_dangling_cname_takeover", False):
            risk += 30
            notes.append("Dangling CNAME/NS records enable external subdomain takeover & cookie/phishing abuse")
        if not item.get("rpz_malware_c2_sinkhole", False):
            risk += 25
            notes.append("Internal resolvers lack RPZ C2/malware sinkholing to block compromised hosts early")
        if not item.get("dnssec_signed_valid_ds", False):
            risk += 20
            notes.append("Unsigned external DNS zones remain vulnerable to cache-poisoning/BGP-DNS spoofing")
        if not item.get("split_horizon_no_internal_leak", False):
            risk += 15
            notes.append("Internal AD/server hostnames leak via public DNS responses or unrestricted AXFR")
        if not item.get("dga_nxdomain_spikes_siem", False):
            risk += 10
            notes.append("DNS tunneling and RPZ sinkhole hits not forwarded to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "dns_zone_plane": str(item.get("dns_zone_plane", "unknown")),
            "dns_platform": str(item.get("dns_platform", "unknown")),
            "dnssec_signed_valid_ds": bool(item.get("dnssec_signed_valid_ds", False)),
            "rpz_malware_c2_sinkhole": bool(item.get("rpz_malware_c2_sinkhole", False)),
            "zero_dangling_cname_takeover": bool(item.get("zero_dangling_cname_takeover", False)),
            "split_horizon_no_internal_leak": bool(item.get("split_horizon_no_internal_leak", False)),
            "dga_nxdomain_spikes_siem": bool(item.get("dga_nxdomain_spikes_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_dnssec_rpz_dangling_cname_subdomain_takeover_auditor",
        "standards": ["NIST SP 800-81-2 (Secure DNS)", "CISA SC-20 / DNSSEC"],
        "total_planes": len(results),
        "critical_planes": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise DNSSEC, RPZ Sinkholing & Dangling CNAME Subdomain-Takeover Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **DNS Planes Audited:** {report['total_planes']} ({report['critical_planes']} critical)",
        "",
        "| DNS Plane | Platform | DNSSEC | RPZ Sinkhole | No Dangling | Split-Horiz | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['dns_zone_plane']} | {r['dns_platform']} | "
            f"{'Yes' if r['dnssec_signed_valid_ds'] else 'No'} | "
            f"{'Yes' if r['rpz_malware_c2_sinkhole'] else 'No'} | "
            f"{'Yes' if r['zero_dangling_cname_takeover'] else 'No'} | "
            f"{'Yes' if r['split_horizon_no_internal_leak'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/dnssec-rpz-dangling-cname-audit/audit")
async def api_audit_dnssec_rpz(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_dnssec_rpz_dangling_cname(body.get("items"))


@router.post("/network/dnssec-rpz-dangling-cname-audit.md", response_class=PlainTextResponse)
async def md_audit_dnssec_rpz(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_dnssec_rpz_dangling_cname(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
