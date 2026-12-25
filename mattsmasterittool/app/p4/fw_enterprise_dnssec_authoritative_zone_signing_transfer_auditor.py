"""Enterprise Authoritative DNSSEC Signing, AXFR/TSIG & Dangling-CNAME Auditor.

Evaluates external authoritative DNS zones (AWS Route 53, Cloudflare DNS,
Infoblox, BIND) for ECDSA P-256 DNSSEC signing + parent DS validation, AXFR
transfer lockdown with TSIG, automated dangling-CNAME takeover scanning,
registrar lock + CAA records, and SIEM DNS-change alerting.
Aligned with NIST SP 800-81-2, CISA BOD 18-01, and RFC 8624.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_DNSSEC_ZONE = [
    ("dns_zone", "Authoritative external DNS zone name", "text"),
    ("dns_provider", "Provider (AWS Route 53, Cloudflare DNS, Infoblox DDI, BIND 9)", "text"),
    ("dnssec_ecdsa_signed_ds_valid", "DNSSEC active with ECDSA P-256 (Alg 13) and validated parent DS record", "bool"),
    ("axfr_disabled_or_tsig_locked", "AXFR/IXFR disabled publicly or restricted to explicit secondary IPs + TSIG", "bool"),
    ("dangling_cname_takeover_scanned", "Automated daily scan detects dangling CNAME/A records to decommissioned cloud hosts", "bool"),
    ("registrar_lock_and_caa_set", "Registrar transfer-lock enabled with MFA and strict CAA issuance records", "bool"),
    ("dns_zone_changes_siem", "Authoritative record mutations and DNSSEC key rollovers streamed to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified authoritative DNSSEC, AXFR & dangling-CNAME findings", "text"),
]

_DEMO_DNSSEC = [
    {
        "dns_zone": "example.com",
        "dns_provider": "AWS Route 53 + Cloudflare Secondary (DNSSEC Alg 13)",
        "dnssec_ecdsa_signed_ds_valid": True,
        "axfr_disabled_or_tsig_locked": True,
        "dangling_cname_takeover_scanned": True,
        "registrar_lock_and_caa_set": True,
        "dns_zone_changes_siem": True,
    },
    {
        "dns_zone": "legacy.example.org",
        "dns_provider": "Self-Hosted BIND (Unsigned + Open AXFR)",
        "dnssec_ecdsa_signed_ds_valid": False,
        "axfr_disabled_or_tsig_locked": False,
        "dangling_cname_takeover_scanned": False,
        "registrar_lock_and_caa_set": False,
        "dns_zone_changes_siem": False,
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


def audit_dnssec_axfr_dangling_cname(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_DNSSEC
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("dnssec_ecdsa_signed_ds_valid", False):
            risk += 25
            notes.append("Zone lacks validated ECDSA DNSSEC signing (cache-poisoning & spoofing risk)")
        if not item.get("axfr_disabled_or_tsig_locked", False):
            risk += 25
            notes.append("Unrestricted AXFR zone transfer exposes entire internal/external DNS inventory")
        if not item.get("dangling_cname_takeover_scanned", False):
            risk += 20
            notes.append("No automated dangling-CNAME scan (subdomain takeover vulnerability)")
        if not item.get("registrar_lock_and_caa_set", False):
            risk += 15
            notes.append("Missing registrar transfer-lock or CAA records restricting TLS certificate CAs")
        if not item.get("dns_zone_changes_siem", False):
            risk += 15
            notes.append("Authoritative DNS record mutations not streamed to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "dns_zone": str(item.get("dns_zone", "unknown")),
            "dns_provider": str(item.get("dns_provider", "unknown")),
            "dnssec_ecdsa_signed_ds_valid": bool(item.get("dnssec_ecdsa_signed_ds_valid", False)),
            "axfr_disabled_or_tsig_locked": bool(item.get("axfr_disabled_or_tsig_locked", False)),
            "dangling_cname_takeover_scanned": bool(item.get("dangling_cname_takeover_scanned", False)),
            "registrar_lock_and_caa_set": bool(item.get("registrar_lock_and_caa_set", False)),
            "dns_zone_changes_siem": bool(item.get("dns_zone_changes_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_dnssec_authoritative_zone_signing_transfer_auditor",
        "standards": ["NIST SP 800-81-2", "CISA BOD 18-01", "RFC 8624"],
        "total_zones": len(results),
        "critical_zones": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Authoritative DNSSEC Signing, AXFR/TSIG & Dangling-CNAME Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **DNS Zones Audited:** {report['total_zones']} ({report['critical_zones']} critical)",
        "",
        "| Zone | Provider | DNSSEC | AXFR/TSIG | CNAME Scan | Reg Lock/CAA | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['dns_zone']} | {r['dns_provider']} | "
            f"{'Yes' if r['dnssec_ecdsa_signed_ds_valid'] else 'No'} | "
            f"{'Yes' if r['axfr_disabled_or_tsig_locked'] else 'No'} | "
            f"{'Yes' if r['dangling_cname_takeover_scanned'] else 'No'} | "
            f"{'Yes' if r['registrar_lock_and_caa_set'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/dnssec-axfr-tsig-dangling-cname/audit")
async def api_audit_dnssec_zone(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_dnssec_axfr_dangling_cname(body.get("items"))


@router.post("/network/dnssec-axfr-tsig-dangling-cname.md", response_class=PlainTextResponse)
async def md_audit_dnssec_zone(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_dnssec_axfr_dangling_cname(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
