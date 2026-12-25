"""Enterprise Authoritative DNS, DNSSEC, CAA & Dangling-CNAME Takeover Auditor.

Evaluates authoritative DNS zones (Route 53, Cloudflare DNS, Infoblox, NS1)
for active DNSSEC signing with automated key rollover, strict CAA records
restricting authorized public CAs, continuous dangling-CNAME/NS hygiene
blocking cloud subdomain takeovers, locked registrar/AXFR TSIG ACLs, and SIEM.
Aligned with NIST SP 800-81-2 DNS Security, RFC 8659 CAA & CISA BOD 18-01.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_DNS_AUTH = [
    ("dns_zone_name", "Enterprise authoritative public DNS zone (example.com / example.org)", "text"),
    ("dns_provider_stack", "Authoritative DNS Stack (AWS Route 53, Cloudflare DNS, Infoblox, NS1)", "text"),
    ("dnssec_signed_auto_rollover", "DNSSEC zone signing enabled with valid DS chain and automated KSK/ZSK rollover", "bool"),
    ("caa_records_restrict_cas", "Strict CAA records restrict TLS certificate issuance to approved enterprise CAs only", "bool"),
    ("zero_dangling_cname_takeovers", "Continuous DNS hygiene confirms zero dangling CNAME/NS records to unclaimed cloud apps", "bool"),
    ("registrar_lock_axfr_tsig_locked", "Registrar transfer-lock + MFA enabled and AXFR zone transfers restricted via TSIG ACLs", "bool"),
    ("dns_zone_mutation_siem", "Unauthorized DNS record edits, NS changes and DNSSEC failures alert SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified authoritative DNS, DNSSEC, CAA & subdomain-takeover findings", "text"),
]

_DEMO_DNS_AUTH = [
    {
        "dns_zone_name": "prod-example.com-route53-dnssec-caa",
        "dns_provider_stack": "AWS Route 53 + Cloudflare Secondary (DNSSEC + Strict CAA + Zero Dangling CNAME + Lock)",
        "dnssec_signed_auto_rollover": True,
        "caa_records_restrict_cas": True,
        "zero_dangling_cname_takeovers": True,
        "registrar_lock_axfr_tsig_locked": True,
        "dns_zone_mutation_siem": True,
    },
    {
        "dns_zone_name": "legacy-marketing-example.org-dangling-cname",
        "dns_provider_stack": "Unmanaged DNS Zone (No DNSSEC / No CAA / Stale Cloud CNAMEs / Open AXFR)",
        "dnssec_signed_auto_rollover": False,
        "caa_records_restrict_cas": False,
        "zero_dangling_cname_takeovers": False,
        "registrar_lock_axfr_tsig_locked": False,
        "dns_zone_mutation_siem": False,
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


def audit_dns_auth_dnssec_caa_takeover(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_DNS_AUTH
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("zero_dangling_cname_takeovers", False):
            risk += 30
            notes.append("Dangling CNAME/NS records to decommissioned cloud services enable instant subdomain takeover & phishing")
        if not item.get("registrar_lock_axfr_tsig_locked", False):
            risk += 25
            notes.append("Unlocked registrar or open AXFR exposes full DNS inventory and risks domain hijacking")
        if not item.get("dnssec_signed_auto_rollover", False):
            risk += 20
            notes.append("Unsigned DNS zone without DNSSEC leaves external resolvers vulnerable to cache-poisoning")
        if not item.get("caa_records_restrict_cas", False):
            risk += 15
            notes.append("Missing CAA records let any public CA issue rogue TLS certificates for enterprise domains")
        if not item.get("dns_zone_mutation_siem", False):
            risk += 10
            notes.append("Authoritative DNS record mutations and NS hijack events not alerted in SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "dns_zone_name": str(item.get("dns_zone_name", "unknown")),
            "dns_provider_stack": str(item.get("dns_provider_stack", "unknown")),
            "dnssec_signed_auto_rollover": bool(item.get("dnssec_signed_auto_rollover", False)),
            "caa_records_restrict_cas": bool(item.get("caa_records_restrict_cas", False)),
            "zero_dangling_cname_takeovers": bool(item.get("zero_dangling_cname_takeovers", False)),
            "registrar_lock_axfr_tsig_locked": bool(item.get("registrar_lock_axfr_tsig_locked", False)),
            "dns_zone_mutation_siem": bool(item.get("dns_zone_mutation_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_dns_authoritative_dnssec_caa_dangling_cname_takeover_auditor",
        "standards": ["NIST SP 800-81-2 DNS Security", "RFC 8659 CAA", "CISA BOD 18-01"],
        "total_zones": len(results),
        "critical_zones": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Authoritative DNS, DNSSEC, CAA & Dangling-CNAME Takeover Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **DNS Zones Audited:** {report['total_zones']} ({report['critical_zones']} critical)",
        "",
        "| DNS Zone | Stack | DNSSEC | CAA | Zero Dangling | Lock/AXFR | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['dns_zone_name']} | {r['dns_provider_stack']} | "
            f"{'Yes' if r['dnssec_signed_auto_rollover'] else 'No'} | "
            f"{'Yes' if r['caa_records_restrict_cas'] else 'No'} | "
            f"{'Yes' if r['zero_dangling_cname_takeovers'] else 'No'} | "
            f"{'Yes' if r['registrar_lock_axfr_tsig_locked'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/dns-auth-dnssec-caa-takeover-sec/audit")
async def api_audit_dns_auth(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_dns_auth_dnssec_caa_takeover(body.get("items"))


@router.post("/network/dns-auth-dnssec-caa-takeover-sec.md", response_class=PlainTextResponse)
async def md_audit_dns_auth(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_dns_auth_dnssec_caa_takeover(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
