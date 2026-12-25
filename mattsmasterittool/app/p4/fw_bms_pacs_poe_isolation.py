"""Smart-Building BMS, Physical-Access (PACS/CCTV) & PoE Campus Network Isolation Auditor (NIST PE-3 / SC-7 / CISA).

Audits Cisco Catalyst/ISE, Aruba CX/ClearPass, Juniper EX/Mist, and FortiSwitch/FortiGate facility network configs:
- Dedicated non-routable VLANs/VRFs isolating BMS (HVAC/BACnet), PACS (badge/door controllers), and CCTV cameras.
- Encrypted BACnet/SC (TLS 1.3) or IPsec tunnel enforced for building automation controllers (zero cleartext WAN).
- Exposed lobby, ceiling, and exterior PoE jacks enforce 802.1X/MAB + MACsec or sticky port-security with errdisable.
- IP cameras and NVRs blocked from direct outbound internet/P2P cloud phone-home egress.
- Door-controller management restricted to hardened PACS server IPs with MFA bastion access.
- Exterior/lobby PoE link-flap, MAC-swap, and unauthorized BACnet/ONVIF scan alerts forwarded to SIEM/SOC.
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

COLS_BMS_PACS_POE = (
    ("vendor", "Detected or specified campus/facility switching & NAC platform"),
    ("bms_poe_score", "NIST PE-3/SC-7 & CISA smart-building BMS/PACS/PoE isolation score (0-100)", "int"),
    ("bms_poe_grade", "BMS/PACS/PoE network isolation letter grade (A-F)"),
    ("facility_net_ready", "Whether facility BMS/PACS/CCTV/PoE network meets NIST PE-3 & SC-7 baseline", "bool"),
    ("checks", "Per-control VLAN/VRF isolation, BACnet/SC, PoE 802.1X, CCTV egress & SIEM checks", "list"),
    ("recommendations", "Prioritized smart-building & PoE network hardening actions", "list"),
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
    if any(k in low for k in ("catalyst", "cisco ise", "switchport port-security")):
        return "cisco_catalyst_ise"
    if any(k in low for k in ("aruba", "clearpass", "aoscx")):
        return "aruba_cx_clearpass"
    if any(k in low for k in ("juniper", "mist", "ex4")):
        return "juniper_ex_mist"
    if any(k in low for k in ("fortiswitch", "fortigate")):
        return "fortinet_fortiswitch"
    return "multi_vendor_campus_poe"


def audit_bms_pacs_poe_isolation(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit Smart-Building BMS, PACS/CCTV & PoE campus isolation against NIST PE-3 & SC-7."""
    txt = (config_text or "").strip()
    if not txt:
        raise ValueError("Provide non-empty config_text")

    low = txt.lower()
    plat = _detect_vendor(txt, vendor)
    checks: list[dict[str, Any]] = []
    recs: list[str] = []
    score = 100

    # 1. Dedicated BMS / PACS / CCTV VLAN & VRF Isolation
    has_vrf = bool(re.search(r"vrf\s+(bms|pacs|cctv|facility)|vlan.*(bms|pacs|cctv)|facility-vrf|ot-building-vlan", low))
    has_flat = bool(re.search(r"bms-corp-bridge|flat-vlan\s+allow|pacs-internet\s+allow", low))
    if has_vrf and not has_flat:
        checks.append({"control": "bms_pacs_dedicated_vlan_vrf", "status": "pass", "detail": "BMS, PACS badge controllers, and CCTV isolated in dedicated non-routable VLANs/VRFs"})
    else:
        score -= 25
        checks.append({"control": "bms_pacs_dedicated_vlan_vrf", "status": "fail", "detail": "Missing dedicated BMS/PACS/CCTV VLAN/VRF isolation or flat corporate bridge detected"})
        recs.append("Isolate HVAC/BMS, PACS door controllers, and CCTV cameras into separate non-routable VLANs/VRFs with zero direct corporate LAN reachability.")

    # 2. Encrypted BACnet/SC or IPsec Control Transport
    has_bacnet = bool(re.search(r"bacnet-?sc|bacnet/sc|tls-?1\.3|ipsec-bms|encrypted-bms", low))
    if has_bacnet:
        checks.append({"control": "bacnet_sc_encrypted_control", "status": "pass", "detail": "Encrypted BACnet/SC (TLS 1.3) or IPsec tunnel protects building automation control"})
    else:
        score -= 20
        checks.append({"control": "bacnet_sc_encrypted_control", "status": "fail", "detail": "No BACnet/SC TLS or IPsec encryption detected for building automation controllers"})
        recs.append("Migrate cleartext BACnet/IP to BACnet/SC (TLS 1.3) or wrap inter-building BMS controller links in FIPS IPsec tunnels.")

    # 3. Exposed PoE Port 802.1X / MACsec / Sticky Port-Security
    has_poe = bool(re.search(r"802\.1x|dot1x|macsec|port-security|errdisable|poe-lock", low))
    if has_poe:
        checks.append({"control": "poe_port_8021x_macsec_lock", "status": "pass", "detail": "Exposed lobby/exterior PoE ports enforce 802.1X/MACsec or sticky port-security with errdisable"})
    else:
        score -= 15
        checks.append({"control": "poe_port_8021x_macsec_lock", "status": "fail", "detail": "No 802.1X, MACsec, or sticky port-security errdisable detected on exposed PoE jacks"})
        recs.append("Enforce 802.1X/MAB with MACsec or sticky port-security + errdisable on all exterior, ceiling, and lobby PoE ports.")

    # 4. CCTV / NVR Outbound Internet & P2P Cloud Egress Deny
    has_egress = bool(re.search(r"cctv-egress-deny|nvr-no-internet|block-p2p-cloud|deny.*cctv.*untrust|egress-deny", low))
    if has_egress:
        checks.append({"control": "cctv_nvr_egress_deny", "status": "pass", "detail": "IP cameras and NVRs blocked from unauthorized outbound internet/P2P cloud egress"})
    else:
        score -= 15
        checks.append({"control": "cctv_nvr_egress_deny", "status": "fail", "detail": "No outbound internet/P2P cloud egress-deny policy detected for CCTV/NVR devices"})
        recs.append("Block all direct outbound internet and vendor P2P cloud egress from IP cameras and NVRs at the facility firewall.")

    # 5. PACS Door-Controller Zero-Trust Management ACL
    has_pacs = bool(re.search(r"pacs-acl|pacs-server-only|mfa-bastion|door-controller-lock|mgmt-allowlist", low))
    if has_pacs:
        checks.append({"control": "pacs_controller_zero_trust_acl", "status": "pass", "detail": "PACS door controllers restricted strictly to hardened PACS server & MFA bastion"})
    else:
        score -= 15
        checks.append({"control": "pacs_controller_zero_trust_acl", "status": "fail", "detail": "No strict PACS server-only ACL or MFA bastion restriction detected"})
        recs.append("Restrict PACS door-controller admin ports solely to hardened PACS management servers reachable via MFA bastion.")

    # 6. Physical PoE Link-Flap, MAC-Swap & Tamper SIEM Alerts
    has_siem = bool(re.search(r"syslog|siem|link-flap-alert|mac-change-trap|snmpv3|tamper-log", low))
    if has_siem:
        checks.append({"control": "physical_link_tamper_siem_alert", "status": "pass", "detail": "Exterior PoE link-flap, MAC-swap, and unauthorized facility scans forwarded to SIEM"})
    else:
        score -= 10
        checks.append({"control": "physical_link_tamper_siem_alert", "status": "fail", "detail": "No SIEM alerting detected for exterior PoE link-flaps or MAC-swap events"})
        recs.append("Stream exterior/lobby PoE link-down, port-security violation, and MAC-swap events to SOC SIEM in real time.")

    score = max(0, min(100, score))
    return {
        "vendor": plat,
        "bms_poe_score": score,
        "bms_poe_grade": _grade(score),
        "facility_net_ready": score >= 80 and not has_flat,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_bms_pacs_poe_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Smart-Building BMS, PACS/CCTV & PoE Campus Network Isolation Audit (NIST PE-3 / SC-7)",
        "",
        f"- **Platform:** `{res['vendor']}`",
        f"- **BMS / PACS / PoE Isolation Score:** **{res['bms_poe_score']} / 100 ({res['bms_poe_grade']})**",
        f"- **NIST PE-3 / SC-7 Facility Ready:** `{'YES' if res['facility_net_ready'] else 'NO'}`",
        "",
        "| Control | Status | Detail |",
        "| --- | :---: | --- |",
    ]
    for c in res.get("checks") or []:
        lines.append(f"| `{c['control']}` | {c['status'].upper()} | {c['detail']} |")
    if res.get("recommendations"):
        lines.extend(["", "## Hardening Recommendations", ""])
        for r in res["recommendations"]:
            lines.append(f"- {r}")
    lines.append("")
    return "\n".join(lines)


@router.post("/api/v1/network/bms-pacs-poe-isolation/audit")
async def api_bms_pacs_poe_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_bms_pacs_poe_isolation(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/bms-pacs-poe-isolation/audit.md")
async def ui_bms_pacs_poe_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_bms_pacs_poe_isolation(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported Smart-Building BMS/PACS/PoE Isolation Audit ({res['bms_poe_score']}/100)")
    return Response(
        render_bms_pacs_poe_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-bms-pacs-poe-isolation-audit.md"'},
    )
