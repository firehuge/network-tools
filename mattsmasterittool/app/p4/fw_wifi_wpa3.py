"""Enterprise Wi-Fi & Wireless LAN Security Auditor (NIST SP 800-153 / PCI-DSS 4.0 / WPA3-Enterprise).

Audits enterprise wireless controller and AP configurations across Cisco Catalyst 9800/WLC,
Aruba Mobility Conductor/Instant, Juniper Mist/Meraki, UniFi, and FortiAP/FortiGate:
- Zero legacy WEP, TKIP, WPA1, or open/unencrypted corporate SSIDs.
- WPA3-Enterprise (192-bit / GCMP-256) or 802.1X EAP-TLS RADIUS authentication.
- Protected Management Frames (802.11w / PMF required/mandatory).
- Rogue AP detection & WIDS/WIPS containment enabled.
- Guest network client isolation & dedicated VLAN segmentation.
- RADIUS accounting / RadSec (TLS) / wireless auth telemetry logging.
"""
from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response

from ..db import now
from ..main import audit, user
from . import apiq
from .apiq import ApiError

router = APIRouter()

COLS_WIFI_WPA3 = (
    ("vendor", "Detected or specified wireless controller/AP vendor"),
    ("wifi_score", "NIST SP 800-153 & PCI-DSS 4.0 wireless security score (0-100)", "int"),
    ("wifi_grade", "Enterprise Wi-Fi security letter grade (A-F)"),
    ("nist_wifi_ready", "Whether the WLAN meets NIST SP 800-153 & WPA3/802.1X baseline", "bool"),
    ("checks", "Per-control enterprise wireless security check outcomes", "list"),
    ("recommendations", "Prioritized wireless hardening actions", "list"),
    ("generated_at", "UTC ISO timestamp of evaluation"),
)


def _grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def _detect_vendor(text: str, hint: str = "") -> str:
    h = (hint or "").strip().lower()
    if h:
        return h
    low = text.lower()
    if any(k in low for k in ("wlan ssid-profile", "opmode wpa3", "opmode opensystem", "aruba", "arm-profile")):
        return "aruba"
    if any(k in low for k in ("wlan ", "security pmf", "ap dot11", "cisco")):
        return "cisco_wlc"
    if any(k in low for k in ("config wireless-controller", "vap", "fortiap", "wids-profile")):
        return "fortiap"
    if any(k in low for k in ("airmarshal", "meraki", "mist", "wlan_id")):
        return "meraki_mist"
    if any(k in low for k in ("unifi", "pmf_mode", "wpa3_support", "l2_isolation")):
        return "unifi"
    return "generic"


def audit_wifi_wpa3(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit enterprise WLAN configuration against NIST SP 800-153, PCI-DSS 4.0, and WPA3-Enterprise."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty wireless controller or AP configuration text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    legacy_bad = bool(
        re.search(
            r"\b(?:wep(?:40|104|128)?|tkip|wpa1|security\s+none|opmode\s+opensystem|encryption\s+none|auth[-_]?mode\s+open)\b",
            low,
        )
    ) and not bool(re.search(r"\bno\s+(?:security\s+wpa\s+wpa1|tkip|wep)\b", low))
    no_legacy = not legacy_bad

    wpa3_dot1x = bool(
        re.search(
            r"\b(?:wpa3|wpa3[-_]?enterprise|wpa3[-_]?sae|suite[-_]?b|gcmp[-_]?256|802\.1x|dot1x|eap[-_]?tls|radius[-_]?server)\b",
            low,
        )
    )

    pmf_req = bool(
        re.search(
            r"\b(?:pmf\s+mandatory|pmf\s+required|pmf[-_]?mode[" + "'" + r'"]?\s*[:=]\s*["' + "'" + r']?(?:required|mandatory)|mfp[-_]?required|802\.11w\s+(?:required|mandatory)|set\s+pmf\s+enable)\b',
            low,
        )
    )

    rogue_wids = bool(
        re.search(
            r"\b(?:wids|wips|rogue[-_]?ap|rogue[-_]?detection|airmarshal|ap[-_]?classification|ids[-_]?profile|rogue\s+containment)\b",
            low,
        )
    )

    guest_iso = bool(
        re.search(
            r"\b(?:peer[-_]?to[-_]?peer\s+blocking|client[-_]?isolation|l2[-_]?isolation|intra[-_]?bss[-_]?block|deny[-_]?inter[-_]?user[-_]?traffic|guest[-_]?vlan|vlan[-_]?guest)\b",
            low,
        )
    )

    radsec_acct = bool(
        re.search(
            r"\b(?:radsec|radius\s+accounting|accounting[-_]?list|acct[-_]?port|dynamic[-_]?author|coa|syslog)\b",
            low,
        )
    )

    checks: list[dict[str, Any]] = [
        {
            "check": "no_legacy_wep_tkip_open_corp",
            "status": "pass" if no_legacy else "fail",
            "detail": (
                "No legacy WEP, TKIP, WPA1, or unencrypted corporate SSID modes detected"
                if no_legacy
                else "Legacy WEP, TKIP, WPA1, or open/unencrypted SSID mode detected (PCI-DSS 4.0 / NIST 800-153 fail)"
            ),
        },
        {
            "check": "wpa3_or_8021x_eap_tls",
            "status": "pass" if wpa3_dot1x else "fail",
            "detail": (
                "WPA3-Enterprise / WPA3-SAE or 802.1X EAP-TLS RADIUS authentication configured"
                if wpa3_dot1x
                else "WPA3-Enterprise or 802.1X EAP-TLS authentication not detected"
            ),
        },
        {
            "check": "pmf_80211w_required",
            "status": "pass" if pmf_req else "fail",
            "detail": (
                "802.11w Protected Management Frames (PMF) set to mandatory/required"
                if pmf_req
                else "802.11w Protected Management Frames (PMF) not enforced as mandatory/required"
            ),
        },
        {
            "check": "rogue_ap_wids_wips_enabled",
            "status": "pass" if rogue_wids else "warn",
            "detail": (
                "Rogue AP detection and WIDS/WIPS monitoring enabled"
                if rogue_wids
                else "Rogue AP detection / WIDS / WIPS policy not detected"
            ),
        },
        {
            "check": "guest_client_isolation_vlan",
            "status": "pass" if guest_iso else "warn",
            "detail": (
                "Client L2/peer-to-peer isolation or dedicated guest VLAN segmentation configured"
                if guest_iso
                else "Client isolation / guest VLAN segmentation not explicitly detected"
            ),
        },
        {
            "check": "radius_radsec_tls_or_accounting",
            "status": "pass" if radsec_acct else "warn",
            "detail": (
                "RADIUS accounting, RadSec (TLS), or wireless auth syslog telemetry configured"
                if radsec_acct
                else "RADIUS accounting / RadSec TLS / auth syslog telemetry not detected"
            ),
        },
    ]

    weights = {
        "no_legacy_wep_tkip_open_corp": (25, "Disable WEP, TKIP, WPA1, and open corporate SSIDs immediately; require AES-CCMP or GCMP-256."),
        "wpa3_or_8021x_eap_tls": (25, "Enforce WPA3-Enterprise (192-bit) with 802.1X EAP-TLS client certificates on all corporate SSIDs."),
        "pmf_80211w_required": (15, "Require 802.11w Protected Management Frames (PMF mandatory) to mitigate deauth and spoofing attacks."),
        "rogue_ap_wids_wips_enabled": (15, "Enable continuous WIDS/WIPS rogue AP detection and alerting across all controller sites."),
        "guest_client_isolation_vlan": (10, "Enable L2 client/peer-to-peer isolation and bind guest SSIDs to an isolated guest VLAN."),
        "radius_radsec_tls_or_accounting": (10, "Enable RadSec (TLS) and RADIUS accounting/syslog forwarding for wireless authentication audit trails."),
    }

    penalty = 0
    recs: list[str] = []
    for chk in checks:
        if chk["status"] != "pass":
            pen, rec = weights[chk["check"]]
            penalty += pen
            recs.append(rec)

    score = max(0, 100 - min(100, penalty))
    return {
        "vendor": v_used,
        "wifi_score": score,
        "wifi_grade": _grade(score),
        "nist_wifi_ready": no_legacy and wpa3_dot1x and pmf_req and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_wifi_wpa3_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Wi-Fi & WPA3-Enterprise Security Audit (NIST SP 800-153 / PCI-DSS 4.0)",
        "",
        f"- **Vendor:** `{res['vendor']}` | **Wi-Fi Security Score:** **{res['wifi_score']} / 100 ({res['wifi_grade']})**",
        f"- **NIST SP 800-153 / WPA3 Ready:** `{'YES' if res['nist_wifi_ready'] else 'NO'}`",
        "",
        "| Check | Status | Detail |",
        "| --- | --- | --- |",
    ]
    for c in res.get("checks") or []:
        lines.append(f"| `{c['check']}` | {str(c['status']).upper()} | {c['detail']} |")
    if res.get("recommendations"):
        lines.extend(["", "## Hardening Recommendations", ""])
        for r in res["recommendations"]:
            lines.append(f"- {r}")
    lines.append("")
    return "\n".join(lines)


@router.post("/api/v1/network/wifi-wpa3/audit")
async def api_network_wifi_wpa3_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_wifi_wpa3(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/wifi-wpa3/audit.md")
async def ui_network_wifi_wpa3_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_wifi_wpa3(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported Enterprise Wi-Fi WPA3 audit ({res['vendor']}, {res['wifi_score']}/100)")
    return Response(
        render_wifi_wpa3_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-wifi-wpa3-audit.md"'},
    )
