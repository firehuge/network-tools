"""Enterprise Hybrid PKI Revocation (OCSP Stapling, CRL & Fail-Closed TLS) Auditor.

Evaluates edge ADCs, reverse proxies, and VPN gateways for OCSP stapling on
public VIPs, redundant HA CRL/OCSP responder reachability for internal VLANs,
automated short-lived certificate renewal (<90d), fail-closed client-cert mTLS
revocation checks, and SIEM revocation-failure alerting.
Aligned with NIST SP 800-52 Rev 2, RFC 6960/6961, and CISA BOD 18-01.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_PKI_REVOC = [
    ("tls_gateway", "Edge ADC, reverse proxy or VPN gateway identifier", "text"),
    ("pki_stack", "PKI / ADC stack (F5 BIG-IP + AD CS, NGINX + DigiCert, Palo Alto GlobalProtect)", "text"),
    ("ocsp_stapling_enabled", "Public VIPs serve fresh OCSP stapled responses with auto-refresh", "bool"),
    ("ha_crl_ocsp_reachable", "Redundant HA CRL/OCSP distribution points reachable from isolated VLANs", "bool"),
    ("short_lived_auto_renew", "Leaf certificates <=90d lifetime with automated ACME/SCEP/ACR rotation", "bool"),
    ("mtls_fail_closed_revocation", "Client-certificate mTLS gateways fail closed on revoked/unverifiable certs", "bool"),
    ("revocation_errors_siem", "Stale CRL, OCSP responder outage and revoked-cert attempts alerted in SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified hybrid PKI revocation & OCSP/CRL network findings", "text"),
]

_DEMO_PKI_REVOC = [
    {
        "tls_gateway": "prod-f5-vip-ocsp-stapled-ha",
        "pki_stack": "F5 BIG-IP 17.5 + Redundant AD CS OCSP/CDP",
        "ocsp_stapling_enabled": True,
        "ha_crl_ocsp_reachable": True,
        "short_lived_auto_renew": True,
        "mtls_fail_closed_revocation": True,
        "revocation_errors_siem": True,
    },
    {
        "tls_gateway": "legacy-vpn-softfail-no-crl",
        "pki_stack": "Single-Node Unreachable CRL + Fail-Open mTLS",
        "ocsp_stapling_enabled": False,
        "ha_crl_ocsp_reachable": False,
        "short_lived_auto_renew": False,
        "mtls_fail_closed_revocation": False,
        "revocation_errors_siem": False,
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


def audit_hybrid_pki_revocation_net(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_PKI_REVOC
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("ocsp_stapling_enabled", False):
            risk += 20
            notes.append("Public TLS VIPs lack OCSP stapling (client privacy & revocation latency risk)")
        if not item.get("ha_crl_ocsp_reachable", False):
            risk += 25
            notes.append("CRL/OCSP responders lack HA redundancy or are unreachable from isolated VLANs")
        if not item.get("short_lived_auto_renew", False):
            risk += 20
            notes.append("Long-lived manually renewed certificates increase expiry outage exposure")
        if not item.get("mtls_fail_closed_revocation", False):
            risk += 20
            notes.append("mTLS gateway fails open when CRL/OCSP is unreachable, accepting revoked certs")
        if not item.get("revocation_errors_siem", False):
            risk += 15
            notes.append("Stale CRLs and revoked-certificate login attempts not alerted in SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "tls_gateway": str(item.get("tls_gateway", "unknown")),
            "pki_stack": str(item.get("pki_stack", "unknown")),
            "ocsp_stapling_enabled": bool(item.get("ocsp_stapling_enabled", False)),
            "ha_crl_ocsp_reachable": bool(item.get("ha_crl_ocsp_reachable", False)),
            "short_lived_auto_renew": bool(item.get("short_lived_auto_renew", False)),
            "mtls_fail_closed_revocation": bool(item.get("mtls_fail_closed_revocation", False)),
            "revocation_errors_siem": bool(item.get("revocation_errors_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_hybrid_pki_ocsp_stapling_crl_reachability_auditor",
        "standards": ["NIST SP 800-52 Rev 2", "RFC 6960/6961", "CISA BOD 18-01"],
        "total_gateways": len(results),
        "critical_gateways": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Hybrid PKI Revocation (OCSP Stapling, CRL & Fail-Closed TLS) Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **TLS Gateways Audited:** {report['total_gateways']} ({report['critical_gateways']} critical)",
        "",
        "| Gateway | Stack | OCSP Staple | HA CDP | Auto <=90d | Fail-Closed | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['tls_gateway']} | {r['pki_stack']} | "
            f"{'Yes' if r['ocsp_stapling_enabled'] else 'No'} | "
            f"{'Yes' if r['ha_crl_ocsp_reachable'] else 'No'} | "
            f"{'Yes' if r['short_lived_auto_renew'] else 'No'} | "
            f"{'Yes' if r['mtls_fail_closed_revocation'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/pki-ocsp-stapling-crl-revocation-net/audit")
async def api_audit_pki_revoc(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_hybrid_pki_revocation_net(body.get("items"))


@router.post("/network/pki-ocsp-stapling-crl-revocation-net.md", response_class=PlainTextResponse)
async def md_audit_pki_revoc(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_hybrid_pki_revocation_net(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
