"""Enterprise SSL-VPN / Remote Access Gateway Zero-Day & FIDO2 Hardening Auditor.

Evaluates internet-facing remote access VPN gateways (Palo Alto GlobalProtect,
FortiGate SSL-VPN, Cisco Secure Client, Ivanti) for phishing-resistant FIDO2/
WebAuthn + device-cert auth, disabled legacy web-bookmark portals, governed
split-tunneling, CISA KEV 24h emergency patching, and SIEM geo/brute alerts.
Aligned with CISA Edge Device Hardening, NIST SP 800-46, and OMB M-22-09.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_SSLVPN_HARD = [
    ("vpn_gateway", "Internet-facing SSL-VPN or remote-access gateway name", "text"),
    ("vpn_vendor", "Vendor (Palo Alto GlobalProtect, FortiGate IPsec/SSL, Cisco AnyConnect)", "text"),
    ("fido2_device_cert_required", "Enforces phishing-resistant FIDO2/WebAuthn + managed device certificate", "bool"),
    ("legacy_web_portal_disabled", "Legacy clientless web-bookmark portal & management UI disabled on WAN", "bool"),
    ("split_tunnel_dns_governed", "Split-tunnel routes/DNS strictly governed; zero arbitrary internet backhaul", "bool"),
    ("cisa_kev_24h_patch_sla", "Edge VPN firmware meets CISA KEV <=24h emergency patch SLA with WAF shield", "bool"),
    ("vpn_anomaly_logs_siem", "Impossible-travel, password-spray and exploit-probe logs streamed to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified SSL-VPN zero-day & FIDO2 hardening findings", "text"),
]

_DEMO_SSLVPN = [
    {
        "vpn_gateway": "gp-prod-us-east-fido2-hip",
        "vpn_vendor": "Palo Alto GlobalProtect + Okta FastPass + HIP",
        "fido2_device_cert_required": True,
        "legacy_web_portal_disabled": True,
        "split_tunnel_dns_governed": True,
        "cisa_kev_24h_patch_sla": True,
        "vpn_anomaly_logs_siem": True,
    },
    {
        "vpn_gateway": "legacy-sslvpn-webmode-pw-only",
        "vpn_vendor": "Exposed Clientless SSL-VPN (Password + SMS)",
        "fido2_device_cert_required": False,
        "legacy_web_portal_disabled": False,
        "split_tunnel_dns_governed": False,
        "cisa_kev_24h_patch_sla": False,
        "vpn_anomaly_logs_siem": False,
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


def audit_sslvpn_fido2_hardening(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_SSLVPN
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("fido2_device_cert_required", False):
            risk += 30
            notes.append("VPN accepts phishable passwords/SMS without FIDO2 + managed device cert")
        if not item.get("legacy_web_portal_disabled", False):
            risk += 25
            notes.append("Clientless web-bookmark portal exposed on WAN (high zero-day RCE surface)")
        if not item.get("split_tunnel_dns_governed", False):
            risk += 15
            notes.append("Uncontrolled split-tunneling or DNS leak bypasses corporate egress inspection")
        if not item.get("cisa_kev_24h_patch_sla", False):
            risk += 15
            notes.append("Edge VPN appliance lacks <=24h CISA KEV emergency patching SLA")
        if not item.get("vpn_anomaly_logs_siem", False):
            risk += 15
            notes.append("VPN password-spray and exploit-probe telemetry not streamed to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "vpn_gateway": str(item.get("vpn_gateway", "unknown")),
            "vpn_vendor": str(item.get("vpn_vendor", "unknown")),
            "fido2_device_cert_required": bool(item.get("fido2_device_cert_required", False)),
            "legacy_web_portal_disabled": bool(item.get("legacy_web_portal_disabled", False)),
            "split_tunnel_dns_governed": bool(item.get("split_tunnel_dns_governed", False)),
            "cisa_kev_24h_patch_sla": bool(item.get("cisa_kev_24h_patch_sla", False)),
            "vpn_anomaly_logs_siem": bool(item.get("vpn_anomaly_logs_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_ssl_vpn_portal_fido2_webauthn_zero_day_hardening_auditor",
        "standards": ["CISA Edge Device Hardening", "NIST SP 800-46", "OMB M-22-09"],
        "total_gateways": len(results),
        "critical_gateways": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise SSL-VPN / Remote Access Gateway Zero-Day & FIDO2 Hardening Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **VPN Gateways Audited:** {report['total_gateways']} ({report['critical_gateways']} critical)",
        "",
        "| Gateway | Vendor | FIDO2+Cert | No WebMode | Split Gov | KEV 24h | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['vpn_gateway']} | {r['vpn_vendor']} | "
            f"{'Yes' if r['fido2_device_cert_required'] else 'No'} | "
            f"{'Yes' if r['legacy_web_portal_disabled'] else 'No'} | "
            f"{'Yes' if r['split_tunnel_dns_governed'] else 'No'} | "
            f"{'Yes' if r['cisa_kev_24h_patch_sla'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/sslvpn-gateway-fido2-zeroday-hardening/audit")
async def api_audit_sslvpn_hard(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_sslvpn_fido2_hardening(body.get("items"))


@router.post("/network/sslvpn-gateway-fido2-zeroday-hardening.md", response_class=PlainTextResponse)
async def md_audit_sslvpn_hard(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_sslvpn_fido2_hardening(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
