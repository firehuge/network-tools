"""Enterprise Edge TLS / PKI OCSP Stapling, CRL Reachability & Fail-Closed Auditor.

Evaluates edge firewalls, ADCs, VPN gateways and TLS-inspection proxies for
OCSP Stapling (RFC 6066), redundant reachable HTTP CRL Distribution Points
(CDPs) with fresh nextUpdate timestamps, fail-closed revocation checks for
admin/VPN mTLS client certs, zero weak SHA-1/RSA-1024 CAs, and SIEM alerts.
Aligned with RFC 6066, RFC 6960 (OCSP), NIST SP 800-52 Rev 2 & SC-17.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_PKI_OCSP = [
    ("tls_pki_endpoint", "Enterprise edge ADC, VPN gateway, firewall or internal PKI responder name", "text"),
    ("pki_stack", "PKI / Edge Stack (F5 BIG-IP OCSP Stapling, AD CS CDP, PAN-OS SSL-Decrypt)", "text"),
    ("ocsp_stapling_enabled_fresh", "Edge TLS listeners serve fresh OCSP stapled responses (RFC 6066)", "bool"),
    ("cdp_http_reachable_not_expired", "All CRL Distribution Points are reachable over HA HTTP with fresh nextUpdate", "bool"),
    ("mtls_vpn_revocation_fail_closed", "Admin/VPN/mTLS client-certificate revocation enforces fail-closed verification", "bool"),
    ("zero_sha1_rsa1024_intermediates", "Trust stores contain zero SHA-1 or RSA-1024 root/intermediate CA certificates", "bool"),
    ("ocsp_crl_outage_alerts_siem", "OCSP responder errors and approaching CRL expiry alert NOC/PKI ops via SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified PKI OCSP stapling, CRL reachability & revocation findings", "text"),
]

_DEMO_PKI_OCSP = [
    {
        "tls_pki_endpoint": "prod-f5-edge-adcs-ocsp-stapling",
        "pki_stack": "F5 BIG-IP + Enterprise AD CS HA CDP (OCSP Stapling + Fail-Closed mTLS)",
        "ocsp_stapling_enabled_fresh": True,
        "cdp_http_reachable_not_expired": True,
        "mtls_vpn_revocation_fail_closed": True,
        "zero_sha1_rsa1024_intermediates": True,
        "ocsp_crl_outage_alerts_siem": True,
    },
    {
        "tls_pki_endpoint": "legacy-vpn-softfail-expired-crl",
        "pki_stack": "Legacy VPN Gateway (Soft-Fail Revocation / Unreachable Internal LDAP CDP)",
        "ocsp_stapling_enabled_fresh": False,
        "cdp_http_reachable_not_expired": False,
        "mtls_vpn_revocation_fail_closed": False,
        "zero_sha1_rsa1024_intermediates": False,
        "ocsp_crl_outage_alerts_siem": False,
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


def audit_pki_ocsp_stapling_crl(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_PKI_OCSP
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("mtls_vpn_revocation_fail_closed", False):
            risk += 30
            notes.append("Soft-fail revocation allows revoked employee/device client certificates to authenticate")
        if not item.get("cdp_http_reachable_not_expired", False):
            risk += 25
            notes.append("Unreachable or expired CRL Distribution Point causes revocation bypass or TLS outages")
        if not item.get("zero_sha1_rsa1024_intermediates", False):
            risk += 20
            notes.append("Deprecated SHA-1 or RSA-1024 CA certificate remains in edge trust store")
        if not item.get("ocsp_stapling_enabled_fresh", False):
            risk += 15
            notes.append("Missing OCSP Stapling increases TLS handshake latency and leaks client browsing to CAs")
        if not item.get("ocsp_crl_outage_alerts_siem", False):
            risk += 10
            notes.append("OCSP responder and CRL expiry warnings not monitored in SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "tls_pki_endpoint": str(item.get("tls_pki_endpoint", "unknown")),
            "pki_stack": str(item.get("pki_stack", "unknown")),
            "ocsp_stapling_enabled_fresh": bool(item.get("ocsp_stapling_enabled_fresh", False)),
            "cdp_http_reachable_not_expired": bool(item.get("cdp_http_reachable_not_expired", False)),
            "mtls_vpn_revocation_fail_closed": bool(item.get("mtls_vpn_revocation_fail_closed", False)),
            "zero_sha1_rsa1024_intermediates": bool(item.get("zero_sha1_rsa1024_intermediates", False)),
            "ocsp_crl_outage_alerts_siem": bool(item.get("ocsp_crl_outage_alerts_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_enterprise_pki_ocsp_stapling_crl_reachability_failclosed_auditor",
        "standards": ["RFC 6066 / RFC 6960 (OCSP)", "NIST SP 800-52 Rev 2 & SC-17"],
        "total_endpoints": len(results),
        "critical_endpoints": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Edge TLS / PKI OCSP Stapling, CRL Reachability & Fail-Closed Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Endpoints Audited:** {report['total_endpoints']} ({report['critical_endpoints']} critical)",
        "",
        "| Endpoint | PKI Stack | OCSP Staple | Fresh CDP | Fail-Closed | No SHA1/1024 | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['tls_pki_endpoint']} | {r['pki_stack']} | "
            f"{'Yes' if r['ocsp_stapling_enabled_fresh'] else 'No'} | "
            f"{'Yes' if r['cdp_http_reachable_not_expired'] else 'No'} | "
            f"{'Yes' if r['mtls_vpn_revocation_fail_closed'] else 'No'} | "
            f"{'Yes' if r['zero_sha1_rsa1024_intermediates'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/pki-ocsp-stapling-crl-failclosed/audit")
async def api_audit_pki_ocsp(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_pki_ocsp_stapling_crl(body.get("items"))


@router.post("/network/pki-ocsp-stapling-crl-failclosed.md", response_class=PlainTextResponse)
async def md_audit_pki_ocsp(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_pki_ocsp_stapling_crl(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
