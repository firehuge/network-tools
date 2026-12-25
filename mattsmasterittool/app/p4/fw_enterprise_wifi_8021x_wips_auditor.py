"""Enterprise Wireless (WPA3-Enterprise / 802.1X / WIPS / Guest Isolation) Auditor.

Audits corporate and guest wireless SSID profiles against NIST SP 800-153 and
PCI-DSS 4.0 Wireless Security requirements for:
- Corporate SSIDs using PSK or Open auth instead of 802.1X EAP-TLS / WPA3-Enterprise
- Missing Protected Management Frames (802.11w PMF)
- Missing Guest/IoT client-to-client isolation or VLAN segmentation
- Disabled WIPS (Wireless Intrusion Prevention / Rogue AP containment).
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_WIFI_8021X = [
    ("ssids_evaluated", "Total wireless SSID profiles audited", "int"),
    ("wireless_score", "Enterprise wireless security score (0-100)", "int"),
    ("weak_corp_auth_ssids", "Corporate SSIDs lacking 802.1X EAP-TLS / WPA3-Enterprise", "int"),
    ("missing_pmf_ssids", "SSIDs without 802.11w Protected Management Frames (PMF)", "int"),
    ("unisolated_guest_ssids", "Guest/IoT SSIDs lacking client isolation or VLAN segmentation", "int"),
    ("wireless_compliant", "True when score >= 85 and zero weak corporate auth criticals", "bool"),
]


def audit_enterprise_wifi(ssids: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = list(ssids or [])
    findings: list[dict[str, Any]] = []
    weak_corp = 0
    no_pmf = 0
    uniso_guest = 0
    penalties = 0

    for s in items:
        ssid = str(s.get("ssid", "unnamed-ssid"))
        role = str(s.get("role", "corp")).strip().lower()
        eap_tls = bool(s.get("wpa3_or_8021x_eap_tls", False))
        pmf = bool(s.get("pmf_required", False))
        iso = bool(s.get("client_isolation", False))
        vlan = bool(s.get("vlan_segmented", False))
        wips = bool(s.get("rogue_ap_wips_enabled", False))
        psk_corp = bool(s.get("open_or_psk_on_corp", False))

        issues: list[str] = []
        sev = "low"

        if role == "corp" and (not eap_tls or psk_corp):
            weak_corp += 1
            penalties += 35
            sev = "critical"
            issues.append("Corporate SSID uses PSK/Open auth instead of WPA3-Enterprise / 802.1X EAP-TLS")
        if role in ("guest", "iot") and (not iso or not vlan):
            uniso_guest += 1
            penalties += 25
            if sev != "critical":
                sev = "high"
            issues.append(f"{role.upper()} SSID lacks client-to-client isolation or dedicated VLAN segmentation")
        if not pmf:
            no_pmf += 1
            penalties += 15
            if sev == "low":
                sev = "medium"
            issues.append("802.11w Protected Management Frames (PMF) not enforced (deauth risk)")
        if not wips:
            penalties += 15
            if sev == "low":
                sev = "medium"
            issues.append("WIPS rogue AP detection & containment disabled")

        if issues:
            findings.append({"ssid": ssid, "role": role, "severity": sev, "issues": issues})

    score = max(0, 100 - min(100, penalties)) if items else 100
    return {
        "ssids_evaluated": len(items),
        "wireless_score": score,
        "weak_corp_auth_ssids": weak_corp,
        "missing_pmf_ssids": no_pmf,
        "unisolated_guest_ssids": uniso_guest,
        "wireless_compliant": score >= 85 and weak_corp == 0,
        "findings": findings,
    }


def render_enterprise_wifi_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Wireless (WPA3-Enterprise / 802.1X / WIPS) Security Audit",
        f"- **SSIDs Audited:** `{res['ssids_evaluated']}` | **Wireless Score:** `{res['wireless_score']}/100` (Compliant: `{res['wireless_compliant']}`)",
        f"- **Weak Corp Auth:** `{res['weak_corp_auth_ssids']}` | **Unisolated Guest/IoT:** `{res['unisolated_guest_ssids']}` | **Missing PMF:** `{res['missing_pmf_ssids']}`",
        "",
    ]
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] `{f['ssid']}`** (`{f['role']}`): {'; '.join(f['issues'])}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/enterprise-wifi-8021x-wips/audit")
async def api_audit_wifi(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_enterprise_wifi(body.get("ssids"))
    return JSONResponse(res)


@router.post("/network/enterprise-wifi-8021x-wips/audit.md")
async def ui_audit_wifi_md(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_enterprise_wifi(body.get("ssids"))
    return PlainTextResponse(render_enterprise_wifi_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
