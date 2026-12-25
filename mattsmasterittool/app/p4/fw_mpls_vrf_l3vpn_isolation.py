"""MPLS L3VPN, VRF-Lite Route-Leaking & PE-CE Isolation Security Auditor (NIST SC-7 / RFC 4364 / DISA STIG).

Audits Cisco IOS-XE/XR, Juniper Junos, Arista EOS, Palo Alto PAN-OS, and FortiGate VRF/MPLS configs:
- Strict Route-Target (RT) import/export VRF isolation (flags accidental cross-VRF route-leaking or wildcard RT).
- LDP / RSVP-TE / MP-BGP peer cryptographic authentication (SHA-256 / TCP-AO / key-chain).
- MPLS TTL propagation disabled (`no mpls ip propagate-ttl`) at edge PE routers to conceal core hops.
- Per-VRF `maximum-routes` / PE-CE prefix-limit enforcement to stop tenant route-table exhaustion.
- Dedicated out-of-band Mgmt-VRF separation from tenant/data VRFs.
- VRF, LDP, and route-limit violation telemetry streamed to SIEM.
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

COLS_MPLS_VRF_L3VPN = (
    ("vendor", "Detected or specified PE router / firewall platform"),
    ("mpls_vrf_score", "MPLS L3VPN & VRF isolation security score (0-100)", "int"),
    ("mpls_vrf_grade", "MPLS/VRF security letter grade (A-F)"),
    ("stig_mpls_ready", "Whether MPLS/VRF config meets RFC 4364 & DISA Router STIG baseline", "bool"),
    ("checks", "Per-control RT isolation, LDP auth, TTL-hide & prefix-limit check outcomes", "list"),
    ("recommendations", "Prioritized MPLS/VRF hardening actions", "list"),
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
    if any(k in low for k in ("vrf definition", "mpls ldp", "ip vrf")):
        return "cisco_iosxe_xr"
    if any(k in low for k in ("routing-instances", "instance-type vrf", "vrf-target")):
        return "juniper_junos"
    if any(k in low for k in ("virtual-router", "pan-os")):
        return "paloalto_panos"
    if any(k in low for k in ("set vrf", "fortios", "fortigate")):
        return "fortios"
    return "multi_vendor_mpls"


def audit_mpls_vrf_l3vpn_isolation(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit MPLS L3VPN & VRF-Lite configuration against RFC 4364 & DISA MPLS STIG."""
    txt = (config_text or "").strip()
    if not txt:
        raise ValueError("Provide non-empty config_text")

    low = txt.lower()
    plat = _detect_vendor(txt, vendor)
    checks: list[dict[str, Any]] = []
    recs: list[str] = []
    score = 100

    # 1. Strict Route-Target Isolation (no wildcard import / unapproved cross-VRF leak)
    has_rt = bool(re.search(r"route-target\s+(import|export|both)|vrf-target\s+target:", low))
    has_unsafe_leak = bool(re.search(r"import\s+ipv4\s+unicast\s+map\s+permit-all|route-leak\s+any|route-target\s+import\s+\*", low))
    if has_rt and not has_unsafe_leak:
        checks.append({"control": "strict_vrf_route_targets", "status": "pass", "detail": "Explicit VRF Route-Target boundaries with zero wildcard route leaks"})
    else:
        score -= 25
        checks.append({"control": "strict_vrf_route_targets", "status": "fail", "detail": "Missing explicit VRF Route-Targets or unsafe cross-VRF route leak detected"})
        recs.append("Enforce explicit per-tenant `route-target import/export` policies and prohibit wildcard cross-VRF route leaking.")

    # 2. LDP / MP-BGP Cryptographic Session Authentication
    has_ldp_auth = bool(re.search(r"mpls\s+ldp\s+neighbor.*password|tcp-ao|key-chain|ldp.*authentication|neighbor.*password", low))
    if has_ldp_auth:
        checks.append({"control": "ldp_mpbgp_session_auth", "status": "pass", "detail": "LDP / MP-BGP control-plane session authentication enabled"})
    else:
        score -= 20
        checks.append({"control": "ldp_mpbgp_session_auth", "status": "fail", "detail": "No LDP or MP-BGP cryptographic session authentication detected"})
        recs.append("Enable TCP-AO / key-chain authentication on all LDP and MP-BGP PE-PE sessions to prevent label injection.")

    # 3. Edge MPLS TTL Propagation Disabled
    has_no_ttl = bool(re.search(r"no\s+mpls\s+ip\s+propagate-ttl|no-propagate-ttl|mpls\s+ttl-propagate\s+disable", low))
    if has_no_ttl:
        checks.append({"control": "mpls_core_ttl_hiding", "status": "pass", "detail": "MPLS TTL propagation disabled at edge to hide core topology"})
    else:
        score -= 15
        checks.append({"control": "mpls_core_ttl_hiding", "status": "fail", "detail": "MPLS IP TTL propagation not disabled on edge PE"})
        recs.append("Configure `no mpls ip propagate-ttl` on edge PE routers to conceal core P-router topology from tenant traceroutes.")

    # 4. Per-VRF Maximum-Routes / Prefix-Limit
    has_max_routes = bool(re.search(r"maximum\s+routes|maximum-prefixes|prefix-limit|vrf-table-label", low))
    if has_max_routes:
        checks.append({"control": "vrf_maximum_routes", "status": "pass", "detail": "Per-VRF maximum-routes / PE-CE prefix limit configured"})
    else:
        score -= 15
        checks.append({"control": "vrf_maximum_routes", "status": "fail", "detail": "No per-VRF maximum-routes or PE-CE prefix limit detected"})
        recs.append("Enforce per-VRF `maximum routes` and PE-CE `maximum-prefix` caps to prevent tenant FIB exhaustion.")

    # 5. Dedicated Mgmt-VRF Separation
    has_mgmt_vrf = bool(re.search(r"vrf\s+definition\s+(mgmt|oob|management)|mgmt-intf|routing-instance\s+mgmt", low))
    if has_mgmt_vrf:
        checks.append({"control": "dedicated_mgmt_vrf", "status": "pass", "detail": "Dedicated out-of-band Mgmt-VRF isolated from tenant VRFs"})
    else:
        score -= 15
        checks.append({"control": "dedicated_mgmt_vrf", "status": "fail", "detail": "No dedicated Mgmt-VRF isolation detected"})
        recs.append("Isolate PE management services into a dedicated `Mgmt-intf` VRF with zero route-target overlap with tenant VRFs.")

    # 6. MPLS / VRF State-Change SIEM Telemetry
    has_logging = bool(re.search(r"mpls\s+ldp\s+logging|logging\s+(host|siem|buffered|trap)|syslog|snmp-server\s+enable\s+traps\s+mpls", low))
    if has_logging:
        checks.append({"control": "mpls_vrf_siem_logging", "status": "pass", "detail": "MPLS LDP and VRF threshold logging forwarded to SIEM"})
    else:
        score -= 10
        checks.append({"control": "mpls_vrf_siem_logging", "status": "fail", "detail": "No MPLS LDP / VRF logging detected"})
        recs.append("Enable `mpls ldp logging neighbor-changes` and forward VRF prefix-limit alerts to SIEM.")

    score = max(0, min(100, score))
    return {
        "vendor": plat,
        "mpls_vrf_score": score,
        "mpls_vrf_grade": _grade(score),
        "stig_mpls_ready": score >= 80 and not has_unsafe_leak,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_mpls_vrf_l3vpn_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# MPLS L3VPN & VRF-Lite Isolation Security Audit (NIST SC-7 / RFC 4364 / DISA STIG)",
        "",
        f"- **Platform:** `{res['vendor']}`",
        f"- **MPLS/VRF Security Score:** **{res['mpls_vrf_score']} / 100 ({res['mpls_vrf_grade']})**",
        f"- **DISA STIG / RFC 4364 Ready:** `{'YES' if res['stig_mpls_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/mpls-vrf-l3vpn/audit")
async def api_mpls_vrf_l3vpn_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_mpls_vrf_l3vpn_isolation(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/mpls-vrf-l3vpn/audit.md")
async def ui_mpls_vrf_l3vpn_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_mpls_vrf_l3vpn_isolation(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported MPLS L3VPN & VRF Isolation Audit ({res['mpls_vrf_score']}/100)")
    return Response(
        render_mpls_vrf_l3vpn_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-mpls-vrf-l3vpn-audit.md"'},
    )
