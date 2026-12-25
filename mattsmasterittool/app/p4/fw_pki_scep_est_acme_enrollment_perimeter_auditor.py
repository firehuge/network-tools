"""PKI Auto-Enrollment (AD CS / SCEP / EST / ACME) Network Perimeter Auditor.

Evaluates enterprise PKI and certificate auto-enrollment planes for Tier-0 CA
zoning, TLS 1.3 authenticated SCEP/EST/ACME endpoints, zero cleartext /certsrv
exposure, DMZ-proxied CRL/OCSP responders, and air-gapped HSM/root-CA subnets.
Aligned with NIST SP 800-53 SC-12, CISA AD CS Hardening, and RFC 8555.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_PKI_ENROLL = [
    ("pki_domain", "PKI or certificate-authority network zone name", "text"),
    ("pki_platform", "Platform (AD CS + NDES, Smallstep ACME, EJBCA, Venafi)", "text"),
    ("tier0_ca_zone_isolated", "Issuing CAs isolated in dedicated Tier-0 PKI firewall zone", "bool"),
    ("scep_est_acme_tls13_auth", "SCEP/EST/ACME endpoints enforce TLS 1.3 and challenge auth", "bool"),
    ("zero_unauth_http_certsrv", "Legacy HTTP /certsrv web enrollment disabled or EPA/TLS-locked", "bool"),
    ("crl_ocsp_via_dmz_proxy", "CRL/OCSP served via hardened reverse proxy, never direct to CA", "bool"),
    ("hsm_subnet_airgapped", "HSM and offline Root CA subnets blocked from user VLANs", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified PKI auto-enrollment perimeter findings", "text"),
]

_DEMO_PKIS = [
    {
        "pki_domain": "prod-adcs-acme-tier0",
        "pki_platform": "AD CS + ACME/EST Proxy",
        "tier0_ca_zone_isolated": True,
        "scep_est_acme_tls13_auth": True,
        "zero_unauth_http_certsrv": True,
        "crl_ocsp_via_dmz_proxy": True,
        "hsm_subnet_airgapped": True,
    },
    {
        "pki_domain": "legacy-ndes-http-certsrv",
        "pki_platform": "Legacy AD CS NDES",
        "tier0_ca_zone_isolated": False,
        "scep_est_acme_tls13_auth": False,
        "zero_unauth_http_certsrv": False,
        "crl_ocsp_via_dmz_proxy": False,
        "hsm_subnet_airgapped": False,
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


def audit_pki_enrollment_perimeter(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_PKIS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("tier0_ca_zone_isolated", False):
            risk += 25
            notes.append("Issuing CAs not isolated in dedicated Tier-0 PKI firewall zone")
        if not item.get("scep_est_acme_tls13_auth", False):
            risk += 20
            notes.append("SCEP/EST/ACME enrollment missing TLS 1.3 or challenge authentication")
        if not item.get("zero_unauth_http_certsrv", False):
            risk += 25
            notes.append("Legacy HTTP /certsrv web enrollment exposed (ESC8 NTLM relay risk)")
        if not item.get("crl_ocsp_via_dmz_proxy", False):
            risk += 15
            notes.append("Clients reach CA directly for CRL/OCSP instead of hardened proxy")
        if not item.get("hsm_subnet_airgapped", False):
            risk += 15
            notes.append("HSM or Root CA management subnet reachable from corporate user VLANs")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "pki_domain": str(item.get("pki_domain", "unknown")),
            "pki_platform": str(item.get("pki_platform", "unknown")),
            "tier0_ca_zone_isolated": bool(item.get("tier0_ca_zone_isolated", False)),
            "scep_est_acme_tls13_auth": bool(item.get("scep_est_acme_tls13_auth", False)),
            "zero_unauth_http_certsrv": bool(item.get("zero_unauth_http_certsrv", False)),
            "crl_ocsp_via_dmz_proxy": bool(item.get("crl_ocsp_via_dmz_proxy", False)),
            "hsm_subnet_airgapped": bool(item.get("hsm_subnet_airgapped", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_pki_scep_est_acme_enrollment_perimeter_auditor",
        "standards": ["NIST SP 800-53 SC-12", "CISA AD CS Hardening", "RFC 8555"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# PKI Auto-Enrollment (AD CS / SCEP / EST / ACME) Perimeter Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **PKI Domains Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| PKI Domain | Platform | Tier-0 Zone | TLS1.3 Auth | No ESC8 HTTP | Proxy CRL | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['pki_domain']} | {r['pki_platform']} | "
            f"{'Yes' if r['tier0_ca_zone_isolated'] else 'No'} | "
            f"{'Yes' if r['scep_est_acme_tls13_auth'] else 'No'} | "
            f"{'Yes' if r['zero_unauth_http_certsrv'] else 'No'} | "
            f"{'Yes' if r['crl_ocsp_via_dmz_proxy'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/pki-scep-est-acme-perimeter/audit")
async def api_audit_pki_enroll(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_pki_enrollment_perimeter(body.get("items"))


@router.post("/network/pki-scep-est-acme-perimeter.md", response_class=PlainTextResponse)
async def md_audit_pki_enroll(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_pki_enrollment_perimeter(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
