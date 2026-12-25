"""Data Center Spine-Leaf, EVPN-VXLAN & Overlay Fabric Security Auditor (NIST SC-7/SC-8 / RFC 7432).

Audits enterprise data-center spine-leaf overlay fabrics across Cisco NX-OS, Arista EOS,
Juniper Junos (QFX/EX), NVIDIA Cumulus/SONiC, and VMware NSX Geneve:
- Authenticated BGP EVPN underlay/overlay peering (TCP-AO / MD5 / GTSM TTL security).
- Strict VRF / L3VNI tenant isolation (per-tenant RD/RT, flagging unintended cross-VRF leak).
- Fabric transport encryption (MACsec 802.1AE / IPsec / CloudSec on spine-leaf / DCI links).
- VTEP ARP/ND suppression, MAC-move anti-spoofing, and BUM storm-control protection.
- Loopback-pinned VTEP source with BFD fast-failover for deterministic convergence.
- Control-Plane Policing (CoPP) and streaming telemetry / syslog enabled on fabric switches.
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

COLS_EVPN_VXLAN_FABRIC = (
    ("vendor", "Detected or specified data-center fabric vendor"),
    ("fabric_score", "NIST SC-7/SC-8 & RFC 7432 EVPN-VXLAN fabric security score (0-100)", "int"),
    ("fabric_grade", "EVPN-VXLAN fabric security letter grade (A-F)"),
    ("dc_fabric_ready", "Whether the spine-leaf EVPN-VXLAN fabric meets enterprise security baseline", "bool"),
    ("checks", "Per-control EVPN-VXLAN fabric check outcomes", "list"),
    ("recommendations", "Prioritized data-center fabric hardening actions", "list"),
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
    if any(k in low for k in ("feature nv overlay", "interface nve1", "nx-os", "fabric forwarding")):
        return "cisco_nxos"
    if any(k in low for k in ("interface vxlan1", "arista", "eos")):
        return "arista_eos"
    if any(k in low for k in ("switch-options", "vtep-source-interface", "junos", "qfx")):
        return "junos"
    if any(k in low for k in ("frr", "cumulus", "sonic", "l2vpn evpn")):
        return "cumulus_sonic"
    if any(k in low for k in ("geneve", "nsx-t", "tep-pool")):
        return "vmware_nsx"
    return "generic"


def audit_evpn_vxlan_fabric(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit EVPN-VXLAN / spine-leaf overlay fabric against NIST SC-7/SC-8 & RFC 7432."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty EVPN-VXLAN / data-center fabric configuration text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    evpn_auth = bool(
        re.search(
            r"\b(?:password\s+[367]\s+\S+|tcp-ao|keychain|ttl-security|gtsm|authentication-key|md5-password)\b",
            low,
        )
    ) and bool(re.search(r"\b(?:evpn|vxlan|nve1|vni|geneve|bgp)\b", low))

    unsafe_leak = bool(re.search(r"\b(?:import\s+vrf\s+all|route-target\s+import\s+any|leak\s+all\s+vrf)\b", low))
    vrf_isolated = (
        bool(re.search(r"\b(?:vrf\s+(?:context|definition|instance)|route-target|rd\s+\S+|l3vni|associate-vrf)\b", low))
        and not unsafe_leak
    )

    fabric_crypto = bool(
        re.search(r"\b(?:macsec|802\.1ae|mka\s+policy|cloudsec|ipsec|vxlan-ipsec|cipher-suite\s+gcm-aes-256)\b", low)
    )

    vtep_spoof_guard = bool(
        re.search(
            r"\b(?:suppress-arp|arp-suppression|mac-move|duplicate-mac|storm-control|bum-rate-limit|dhcp\s+snooping)\b",
            low,
        )
    )

    loopback_bfd = bool(
        re.search(
            r"\b(?:source-interface\s+loopback|vtep-source-interface\s+lo|bfd\b|fall-over\s+bfd|anycast-gateway)\b",
            low,
        )
    )

    copp_telemetry = bool(
        re.search(r"\b(?:copp\s+profile|control-plane|service-policy\s+input\s+copp|gnmi|telemetry|sflow|syslog)\b", low)
    )

    checks: list[dict[str, Any]] = [
        {
            "check": "authenticated_bgp_evpn_peering",
            "status": "pass" if evpn_auth else "fail",
            "detail": (
                "BGP EVPN underlay/overlay peering authenticated (TCP-AO/MD5/GTSM)"
                if evpn_auth
                else "Unauthenticated BGP EVPN peering (missing TCP-AO/MD5/GTSM TTL security)"
            ),
        },
        {
            "check": "strict_vrf_l3vni_tenant_isolation",
            "status": "pass" if vrf_isolated else "fail",
            "detail": (
                "Strict VRF/L3VNI tenant isolation with explicit RD/RT boundaries and no blanket route leaks"
                if vrf_isolated
                else "Missing VRF/L3VNI tenant isolation or blanket cross-VRF route leak detected"
            ),
        },
        {
            "check": "macsec_or_ipsec_fabric_encryption",
            "status": "pass" if fabric_crypto else "warn",
            "detail": (
                "MACsec (802.1AE), CloudSec, or IPsec encryption enabled on fabric/DCI links"
                if fabric_crypto
                else "No MACsec (802.1AE), CloudSec, or IPsec encryption detected on spine-leaf/DCI links"
            ),
        },
        {
            "check": "vtep_arp_suppression_and_storm_control",
            "status": "pass" if vtep_spoof_guard else "warn",
            "detail": (
                "VTEP ARP/ND suppression, MAC-move detection, or BUM storm-control configured"
                if vtep_spoof_guard
                else "VTEP ARP suppression, MAC-move anti-spoofing, and BUM storm-control not detected"
            ),
        },
        {
            "check": "loopback_vtep_and_bfd_failover",
            "status": "pass" if loopback_bfd else "warn",
            "detail": (
                "Loopback-pinned VTEP source and BFD fast-failover / anycast gateway configured"
                if loopback_bfd
                else "Loopback-pinned VTEP source or BFD fast-failover not detected"
            ),
        },
        {
            "check": "copp_and_fabric_telemetry_enabled",
            "status": "pass" if copp_telemetry else "warn",
            "detail": (
                "Control-Plane Policing (CoPP) and streaming telemetry/syslog enabled"
                if copp_telemetry
                else "Control-Plane Policing (CoPP) or fabric telemetry/syslog not detected"
            ),
        },
    ]

    weights = {
        "authenticated_bgp_evpn_peering": (25, "Authenticate all spine-leaf BGP EVPN sessions with TCP-AO or encrypted MD5 keys plus GTSM TTL security."),
        "strict_vrf_l3vni_tenant_isolation": (20, "Enforce per-tenant VRF/L3VNI route-targets and remove any blanket cross-VRF import/leak rules."),
        "macsec_or_ipsec_fabric_encryption": (20, "Enable MACsec (802.1AE GCM-AES-256) or IPsec/CloudSec on spine-leaf and DCI overlay links (NIST SC-8)."),
        "vtep_arp_suppression_and_storm_control": (15, "Enable EVPN ARP/ND suppression, duplicate-MAC move detection, and BUM storm-control on all leaf VTEPs."),
        "loopback_vtep_and_bfd_failover": (10, "Pin VTEP source-interface to a dedicated Loopback and enable BFD fast-failover on underlay links."),
        "copp_and_fabric_telemetry_enabled": (10, "Apply strict Control-Plane Policing (CoPP) and stream gNMI/sFlow/syslog telemetry to SIEM."),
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
        "fabric_score": score,
        "fabric_grade": _grade(score),
        "dc_fabric_ready": evpn_auth and vrf_isolated and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_evpn_vxlan_fabric_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Data Center EVPN-VXLAN & Spine-Leaf Fabric Security Audit (NIST SC-7/SC-8 / RFC 7432)",
        "",
        f"- **Vendor:** `{res['vendor']}` | **Fabric Score:** **{res['fabric_score']} / 100 ({res['fabric_grade']})**",
        f"- **Enterprise DC Fabric Ready:** `{'YES' if res['dc_fabric_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/evpn-vxlan-fabric/audit")
async def api_network_evpn_vxlan_fabric_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_evpn_vxlan_fabric(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/evpn-vxlan-fabric/audit.md")
async def ui_network_evpn_vxlan_fabric_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_evpn_vxlan_fabric(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported EVPN-VXLAN fabric audit ({res['vendor']}, {res['fabric_score']}/100)")
    return Response(
        render_evpn_vxlan_fabric_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-evpn-vxlan-fabric-audit.md"'},
    )
