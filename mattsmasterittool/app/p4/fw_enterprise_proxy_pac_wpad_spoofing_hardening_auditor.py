"""Enterprise Proxy PAC / WPAD Spoofing & SSL Bypass Perimeter Auditor.

Evaluates corporate web proxy discovery and egress controls for disabled
DHCP-252/DNS WPAD auto-discovery spoofing, HTTPS-served signed PAC files,
mandatory SAML/Kerberos proxy auth, governed SSL-decrypt bypass lists, and
firewall blocks on direct-to-web proxy evasion.
Aligned with NIST SP 800-53 SC-7, CISA WPAD Hardening, and CIS Controls v8.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_PROXY_WPAD = [
    ("proxy_zone", "Enterprise proxy PAC or egress zone name", "text"),
    ("proxy_platform", "Platform (Zscaler, Netskope, Squid, Cisco WSA, Symantec)", "text"),
    ("wpad_autodiscovery_disabled", "WPAD DNS/DHCP-252 auto-discovery disabled & blocked at DNS/GPO", "bool"),
    ("pac_https_signed_only", "PAC files delivered strictly over HTTPS from hardened internal host", "bool"),
    ("proxy_auth_saml_kerberos", "Explicit proxy authentication enforced via SAML/OIDC or Kerberos", "bool"),
    ("ssl_bypass_list_governed", "SSL-decrypt bypass list minimal, ticketed and reviewed quarterly", "bool"),
    ("direct_web_evasion_blocked", "Perimeter firewall blocks direct TCP 80/443/QUIC proxy bypass", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified Proxy PAC / WPAD spoofing findings", "text"),
]

_DEMO_WPAD = [
    {
        "proxy_zone": "corp-zscaler-signed-pac-enforced",
        "proxy_platform": "Zscaler ZIA + GPO HTTPS PAC",
        "wpad_autodiscovery_disabled": True,
        "pac_https_signed_only": True,
        "proxy_auth_saml_kerberos": True,
        "ssl_bypass_list_governed": True,
        "direct_web_evasion_blocked": True,
    },
    {
        "proxy_zone": "legacy-lan-wpad-http-pac",
        "proxy_platform": "Legacy Squid + WPAD Broadcast",
        "wpad_autodiscovery_disabled": False,
        "pac_https_signed_only": False,
        "proxy_auth_saml_kerberos": False,
        "ssl_bypass_list_governed": False,
        "direct_web_evasion_blocked": False,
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


def audit_proxy_pac_wpad(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_WPAD
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("wpad_autodiscovery_disabled", False):
            risk += 25
            notes.append("WPAD DNS/DHCP-252 auto-discovery enabled (MitM spoofing risk)")
        if not item.get("pac_https_signed_only", False):
            risk += 20
            notes.append("PAC file served over cleartext HTTP without integrity controls")
        if not item.get("proxy_auth_saml_kerberos", False):
            risk += 20
            notes.append("Proxy allows unauthenticated or legacy NTLMv1 egress sessions")
        if not item.get("ssl_bypass_list_governed", False):
            risk += 15
            notes.append("SSL-decrypt bypass list contains ungoverned wildcard exemptions")
        if not item.get("direct_web_evasion_blocked", False):
            risk += 20
            notes.append("Firewall allows direct TCP 80/443/QUIC bypassing web proxy")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "proxy_zone": str(item.get("proxy_zone", "unknown")),
            "proxy_platform": str(item.get("proxy_platform", "unknown")),
            "wpad_autodiscovery_disabled": bool(item.get("wpad_autodiscovery_disabled", False)),
            "pac_https_signed_only": bool(item.get("pac_https_signed_only", False)),
            "proxy_auth_saml_kerberos": bool(item.get("proxy_auth_saml_kerberos", False)),
            "ssl_bypass_list_governed": bool(item.get("ssl_bypass_list_governed", False)),
            "direct_web_evasion_blocked": bool(item.get("direct_web_evasion_blocked", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_proxy_pac_wpad_spoofing_hardening_auditor",
        "standards": ["NIST SP 800-53 SC-7", "CISA WPAD Hardening", "CIS Controls v8"],
        "total_zones": len(results),
        "critical_zones": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Proxy PAC / WPAD Spoofing & SSL Bypass Hardening Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Proxy Zones Audited:** {report['total_zones']} ({report['critical_zones']} critical)",
        "",
        "| Zone | Platform | No WPAD | HTTPS PAC | Auth | Block Evasion | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['proxy_zone']} | {r['proxy_platform']} | "
            f"{'Yes' if r['wpad_autodiscovery_disabled'] else 'No'} | "
            f"{'Yes' if r['pac_https_signed_only'] else 'No'} | "
            f"{'Yes' if r['proxy_auth_saml_kerberos'] else 'No'} | "
            f"{'Yes' if r['direct_web_evasion_blocked'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/proxy-pac-wpad-spoofing-hardening/audit")
async def api_audit_proxy_wpad(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_proxy_pac_wpad(body.get("items"))


@router.post("/network/proxy-pac-wpad-spoofing-hardening.md", response_class=PlainTextResponse)
async def md_audit_proxy_wpad(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_proxy_pac_wpad(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
