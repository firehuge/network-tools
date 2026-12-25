"""Identity Provider (SSO/Federation/RADIUS) Proxy & Network Perimeter Auditor.

Evaluates Okta/Entra/ADFS/RADIUS proxy gateways for isolated DMZ WAF rate-limits,
legacy Basic/NTLM/WS-Trust edge blocking, RadSec TLS over UDP/1812, signing-cert
expiry tracking (<=30d), and GeoIP/password-spray edge protection.
Aligned with CISA Identity Guidance, NIST SP 800-53 IA-8, and OMB M-22-09.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_IDP_PROXY = [
    ("idp_gateway", "IdP federation or RADIUS proxy gateway name", "text"),
    ("idp_platform", "Identity platform (Okta, Entra, ADFS WAP, FreeRADIUS)", "text"),
    ("dmz_waf_rate_limited", "Auth endpoints behind DMZ WAF with password-spray rate limits", "bool"),
    ("legacy_auth_blocked_edge", "Legacy Basic/NTLM/WS-Trust endpoints blocked at perimeter", "bool"),
    ("radsec_tls_enforced", "RADIUS proxy uses RadSec/TLS (no cleartext UDP/1812 across WAN)", "bool"),
    ("signing_cert_days_left", "Days remaining on IdP SAML/OIDC signing certificate (>30d)", "int"),
    ("geoip_anomaly_blocked", "High-risk GeoIP and anonymous proxy auth blocked at edge", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified IdP perimeter findings", "text"),
]

_DEMO_IDPS = [
    {
        "idp_gateway": "prod-sso-federation-edge",
        "idp_platform": "Entra / Okta Enterprise",
        "dmz_waf_rate_limited": True,
        "legacy_auth_blocked_edge": True,
        "radsec_tls_enforced": True,
        "signing_cert_days_left": 185,
        "geoip_anomaly_blocked": True,
    },
    {
        "idp_gateway": "legacy-adfs-nps-radius",
        "idp_platform": "ADFS + Legacy NPS",
        "dmz_waf_rate_limited": False,
        "legacy_auth_blocked_edge": False,
        "radsec_tls_enforced": False,
        "signing_cert_days_left": 9,
        "geoip_anomaly_blocked": False,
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


def audit_idp_sso_proxy(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_IDPS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("dmz_waf_rate_limited", False):
            risk += 25
            notes.append("Auth gateway lacks WAF password-spray rate limiting")
        if not item.get("legacy_auth_blocked_edge", False):
            risk += 25
            notes.append("Legacy Basic/NTLM/WS-Trust endpoints exposed at edge")
        if not item.get("radsec_tls_enforced", False):
            risk += 20
            notes.append("Cleartext UDP/1812 RADIUS traverses WAN (upgrade to RadSec TLS)")
        days = int(item.get("signing_cert_days_left", 0))
        if days <= 30:
            risk += 15
            notes.append(f"IdP SAML/OIDC signing cert expires in {days}d (<=30d)")
        if not item.get("geoip_anomaly_blocked", False):
            risk += 15
            notes.append("Missing GeoIP and anonymous proxy blocking on auth edge")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "idp_gateway": str(item.get("idp_gateway", "unknown")),
            "idp_platform": str(item.get("idp_platform", "unknown")),
            "dmz_waf_rate_limited": bool(item.get("dmz_waf_rate_limited", False)),
            "legacy_auth_blocked_edge": bool(item.get("legacy_auth_blocked_edge", False)),
            "radsec_tls_enforced": bool(item.get("radsec_tls_enforced", False)),
            "signing_cert_days_left": days,
            "geoip_anomaly_blocked": bool(item.get("geoip_anomaly_blocked", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_idp_sso_federation_radius_proxy_auditor",
        "standards": ["CISA Identity Guidance", "NIST SP 800-53 IA-8", "OMB M-22-09"],
        "total_gateways": len(results),
        "critical_gateways": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# IdP SSO Federation & RADIUS Proxy Perimeter Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Gateways Audited:** {report['total_gateways']} ({report['critical_gateways']} critical)",
        "",
        "| Gateway | Platform | WAF Rate-Limit | No Legacy Auth | RadSec TLS | Cert (d) | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | ---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['idp_gateway']} | {r['idp_platform']} | "
            f"{'Yes' if r['dmz_waf_rate_limited'] else 'No'} | "
            f"{'Yes' if r['legacy_auth_blocked_edge'] else 'No'} | "
            f"{'Yes' if r['radsec_tls_enforced'] else 'No'} | {r['signing_cert_days_left']} | "
            f"{r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/idp-sso-radius-proxy-perimeter/audit")
async def api_audit_idp_proxy(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_idp_sso_proxy(body.get("items"))


@router.post("/network/idp-sso-radius-proxy-perimeter.md", response_class=PlainTextResponse)
async def md_audit_idp_proxy(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_idp_sso_proxy(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
