"""Multi-Vendor L2 Switch, 802.1X NAC & VLAN Security Auditor (DISA STIG L2S / NIST SP 800-207).

Audits Layer-2 switch and firewall L2/VLAN configurations across Cisco IOS-XE, Junos,
FortiSwitch/FortiGate, MikroTik, VyOS, and PAN-OS against DISA STIG L2S & Zero-Trust NAC:
- 802.1X / NAC port-based access control (dot1x / RADIUS).
- DHCP Snooping (rogue DHCP prevention).
- Dynamic ARP Inspection / DAI (ARP spoofing prevention).
- STP BPDU Guard & Root Guard (spanning-tree hijack prevention).
- Native VLAN 1 isolation (VLAN hopping prevention).
- Port-security / MAC-limit & storm-control protection.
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

COLS_L2_NAC = (
    ("vendor", "Detected or specified switch/firewall vendor"),
    ("l2_nac_score", "DISA STIG L2S & Zero-Trust NAC security score (0-100)", "int"),
    ("l2_nac_grade", "L2 & NAC security letter grade (A-F)"),
    ("disa_stig_l2_ready", "Whether the L2/NAC configuration meets DISA STIG L2S baseline", "bool"),
    ("checks", "Per-control L2 & 802.1X NAC check outcomes", "list"),
    ("recommendations", "Prioritized L2 & NAC hardening actions", "list"),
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
    if "switchport " in low or "spanning-tree " in low or "ip dhcp snooping" in low:
        return "iosxe"
    if "ethernet-switching-options" in low or "protocols dot1x" in low:
        return "junos"
    if "config switch-controller" in low or "set dhcp-snooping" in low:
        return "fortigate"
    if "/interface bridge" in low:
        return "mikrotik"
    if "set interfaces bridge" in low:
        return "vyos"
    return "generic"


def audit_l2_nac_security(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit L2 switch / 802.1X NAC configuration against DISA STIG L2S & Zero-Trust."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty switch/firewall L2 configuration text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    dot1x = bool(re.search(r"\b(?:dot1x\s+system-auth-control|authentication\s+port-control\s+auto|protocols\s+dot1x|802\.1x|security-mode\s+802\.1x)\b", low))
    dhcp_snoop = bool(re.search(r"\b(?:ip\s+dhcp\s+snooping|dhcp-snooping|dhcp-security|set\s+dhcp-snooping\s+enable)\b", low))
    dai = bool(re.search(r"\b(?:ip\s+arp\s+inspection|arp-inspection|dynamic-arp-inspection)\b", low))
    bpdu_guard = bool(re.search(r"\b(?:bpduguard|bpdu-guard|bpdu-block-on-edge|rootguard|guard\s+root|stp-bpdu-guard)\b", low))
    native_vlan1 = bool(re.search(r"\b(?:trunk\s+native\s+vlan\s+1\b|native-vlan-id\s+1\b|pvid=1\b)\b", low))
    port_sec = bool(re.search(r"\b(?:switchport\s+port-security|mac-limit|storm-control|port-security)\b", low))

    checks: list[dict[str, Any]] = [
        {"check": "dot1x_nac_enabled", "status": "pass" if dot1x else "fail", "detail": "802.1X / NAC port-based authentication configured" if dot1x else "No 802.1X / NAC port authentication detected"},
        {"check": "dhcp_snooping_enabled", "status": "pass" if dhcp_snoop else "fail", "detail": "DHCP Snooping enabled to block rogue DHCP servers" if dhcp_snoop else "DHCP Snooping not detected (rogue DHCP MitM risk)"},
        {"check": "dynamic_arp_inspection", "status": "pass" if dai else "warn", "detail": "Dynamic ARP Inspection (DAI) enabled against ARP spoofing" if dai else "Dynamic ARP Inspection (DAI) not explicitly enabled"},
        {"check": "stp_bpdu_root_guard", "status": "pass" if bpdu_guard else "fail", "detail": "STP BPDU Guard / Root Guard configured" if bpdu_guard else "No STP BPDU Guard or Root Guard detected (topology hijack risk)"},
        {"check": "no_native_vlan_1_trunks", "status": "fail" if native_vlan1 else "pass", "detail": "Native VLAN 1 detected on trunk/bridge (VLAN hopping risk)" if native_vlan1 else "No Native VLAN 1 trunk exposure detected"},
        {"check": "port_security_storm_control", "status": "pass" if port_sec else "warn", "detail": "Port-security MAC limit or storm-control configured" if port_sec else "No port-security MAC limit or storm-control detected"},
    ]

    penalty = 0
    recs: list[str] = []
    weights = {
        "dot1x_nac_enabled": (25, "Enable IEEE 802.1X / RADIUS NAC on all access ports (DISA STIG L2S / NIST SP 800-207)."),
        "dhcp_snooping_enabled": (20, "Enable DHCP Snooping on access VLANs and trust only uplink ports."),
        "dynamic_arp_inspection": (15, "Enable Dynamic ARP Inspection (DAI) tied to the DHCP Snooping binding table."),
        "stp_bpdu_root_guard": (20, "Enable Spanning-Tree BPDU Guard on edge ports and Root Guard on distribution links."),
        "no_native_vlan_1_trunks": (15, "Move trunk native VLAN off default VLAN 1 to a dedicated unused blackhole VLAN."),
        "port_security_storm_control": (10, "Configure switchport port-security MAC limits and broadcast/multicast storm-control."),
    }
    for chk in checks:
        if chk["status"] != "pass":
            pen, rec = weights[chk["check"]]
            penalty += pen
            recs.append(rec)

    score = max(0, 100 - min(100, penalty))
    return {
        "vendor": v_used,
        "l2_nac_score": score,
        "l2_nac_grade": _grade(score),
        "disa_stig_l2_ready": dot1x and dhcp_snoop and bpdu_guard and (not native_vlan1) and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_l2_nac_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# DISA STIG L2S & Zero-Trust 802.1X NAC Security Audit",
        "",
        f"- **Vendor:** `{res['vendor']}` | **L2/NAC Score:** **{res['l2_nac_score']} / 100 ({res['l2_nac_grade']})**",
        f"- **DISA STIG L2S Ready:** `{'YES' if res['disa_stig_l2_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/l2-nac/audit")
async def api_network_l2_nac_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_l2_nac_security(str(body.get("config_text") or ""), vendor=str(body.get("vendor") or ""))
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/l2-nac/audit.md")
async def ui_network_l2_nac_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_l2_nac_security(str(form.get("config_text") or ""), vendor=str(form.get("vendor") or ""))
    audit(u, f"Exported DISA STIG L2/NAC audit ({res['vendor']}, {res['l2_nac_score']}/100)")
    return Response(
        render_l2_nac_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-l2-nac-audit.md"'},
    )
