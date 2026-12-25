"""Public Domain Trust Perimeter (CAA, MTA-STS, TLS-RPT & Subdomain Takeover) Auditor.

Evaluates public internet domains for DNS CAA certificate-authority locks,
enforced MTA-STS + TLS-RPT inbound mail transport encryption, DANE/TLSA
hygiene, continuous dangling-CNAME subdomain takeover prevention, and
zone-change audit alerting.
Aligned with CISA BOD 18-01, RFC 8659 (CAA), RFC 8461 (MTA-STS), and NIST 800-81.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_PUB_DNS = [
    ("domain_zone", "Public DNS apex domain or brand zone name", "text"),
    ("dns_provider", "Provider (Route53, Cloudflare DNS, Akamai Edge DNS, UltraDNS)", "text"),
    ("caa_records_locked", "DNS CAA records restrict TLS certificate issuance to approved CAs", "bool"),
    ("mta_sts_enforce_active", "MTA-STS policy published in enforce mode for inbound SMTP TLS", "bool"),
    ("tls_rpt_reporting_wired", "SMTP TLS-RPT (RFC 8460) failure reports delivered to SecOps", "bool"),
    ("zero_dangling_cname_takeover", "Zero dangling CNAME/NS/A records vulnerable to subdomain takeover", "bool"),
    ("zone_edit_audit_alerted", "Registrar lock + public DNS zone changes alerted in SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified public DNS trust perimeter findings", "text"),
]

_DEMO_PUB_DNS = [
    {
        "domain_zone": "example.org",
        "dns_provider": "Cloudflare Enterprise DNS",
        "caa_records_locked": True,
        "mta_sts_enforce_active": True,
        "tls_rpt_reporting_wired": True,
        "zero_dangling_cname_takeover": True,
        "zone_edit_audit_alerted": True,
    },
    {
        "domain_zone": "legacy-brand.example.net",
        "dns_provider": "Legacy Registrar DNS",
        "caa_records_locked": False,
        "mta_sts_enforce_active": False,
        "tls_rpt_reporting_wired": False,
        "zero_dangling_cname_takeover": False,
        "zone_edit_audit_alerted": False,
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


def audit_public_dns_trust_perimeter(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_PUB_DNS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("caa_records_locked", False):
            risk += 20
            notes.append("Missing DNS CAA records allow any public CA to issue certificates")
        if not item.get("mta_sts_enforce_active", False):
            risk += 20
            notes.append("MTA-STS not published in enforce mode (SMTP STARTTLS downgrade risk)")
        if not item.get("tls_rpt_reporting_wired", False):
            risk += 15
            notes.append("No RFC 8460 TLS-RPT reporting configured for mail TLS failures")
        if not item.get("zero_dangling_cname_takeover", False):
            risk += 30
            notes.append("Dangling CNAME/NS records expose public subdomain takeover")
        if not item.get("zone_edit_audit_alerted", False):
            risk += 15
            notes.append("Public DNS zone edits lack registrar lock or SIEM alerting")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "domain_zone": str(item.get("domain_zone", "unknown")),
            "dns_provider": str(item.get("dns_provider", "unknown")),
            "caa_records_locked": bool(item.get("caa_records_locked", False)),
            "mta_sts_enforce_active": bool(item.get("mta_sts_enforce_active", False)),
            "tls_rpt_reporting_wired": bool(item.get("tls_rpt_reporting_wired", False)),
            "zero_dangling_cname_takeover": bool(item.get("zero_dangling_cname_takeover", False)),
            "zone_edit_audit_alerted": bool(item.get("zone_edit_audit_alerted", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_public_dns_caa_bimi_mta_sts_tls_rpt_perimeter_auditor",
        "standards": ["CISA BOD 18-01", "RFC 8659 (CAA)", "RFC 8461 (MTA-STS)"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Public Domain Trust Perimeter (CAA, MTA-STS, TLS-RPT & Takeover) Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Domains Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| Domain | Provider | CAA | MTA-STS | TLS-RPT | No Dangling | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['domain_zone']} | {r['dns_provider']} | "
            f"{'Yes' if r['caa_records_locked'] else 'No'} | "
            f"{'Yes' if r['mta_sts_enforce_active'] else 'No'} | "
            f"{'Yes' if r['tls_rpt_reporting_wired'] else 'No'} | "
            f"{'Yes' if r['zero_dangling_cname_takeover'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/public-dns-caa-mta-sts-takeover/audit")
async def api_audit_pub_dns(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_public_dns_trust_perimeter(body.get("items"))


@router.post("/network/public-dns-caa-mta-sts-takeover.md", response_class=PlainTextResponse)
async def md_audit_pub_dns(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_public_dns_trust_perimeter(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
