"""LEO Satellite / Starlink, Cellular Failover & Hybrid Remote WAN Security Auditor (CISA / NIST SC-8 / SC-7 / CP-8).

Audits LEO satellite (Starlink, OneWeb, Kuiper), 4G/5G cellular failover, and hybrid remote-site WAN edges:
- Mandatory end-to-end IPsec / WireGuard / SD-WAN overlay encryption across satellite and cellular WAN links.
- Zero exposed management services (SSH, HTTPS GUI, SNMP, terminal API) on WAN or CGNAT interfaces.
- Automated BGP / SD-WAN SLA-based path failover between primary, satellite, and cellular links.
- Remote kit physical tamper detection and rogue-AP / unauthorized Wi-Fi isolation at remote sites.
- Backup-path egress DNS filtering and secure web gateway (SWG) inspection so failover paths are not inspection bypasses.
- WAN failover and link-state events streamed to central SIEM.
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

COLS_SATELLITE_WAN = (
    ("vendor", "Detected or specified LEO satellite / cellular / hybrid WAN platform"),
    ("satellite_wan_score", "CISA / NIST SC-8 satellite & hybrid remote WAN security score (0-100)", "int"),
    ("satellite_wan_grade", "Satellite & hybrid remote WAN security letter grade (A-F)"),
    ("cisa_satwan_ready", "Whether satellite / cellular hybrid WAN meets CISA & NIST SC-8 remote WAN baseline", "bool"),
    ("checks", "Per-control overlay-encryption, WAN-management, failover, tamper & inspection check outcomes", "list"),
    ("recommendations", "Prioritized satellite & hybrid remote WAN hardening actions", "list"),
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
    if any(k in low for k in ("starlink", "dishy", "user terminal")):
        return "starlink_leo"
    if any(k in low for k in ("oneweb", "kuiper")):
        return "leo_satellite_other"
    if any(k in low for k in ("cradlepoint", "peplink", "lte failover", "5g failover")):
        return "cellular_failover_gateway"
    if any(k in low for k in ("sd-wan", "sdwan", "velocloud", "viptela")):
        return "sdwan_hybrid_wan"
    return "multi_vendor_satellite_wan"


def audit_satellite_starlink_wan(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit LEO satellite / Starlink, cellular failover & hybrid remote WAN security against CISA / NIST SC-8."""
    txt = (config_text or "").strip()
    if not txt:
        raise ValueError("Provide non-empty config_text")

    low = txt.lower()
    plat = _detect_vendor(txt, vendor)
    checks: list[dict[str, Any]] = []
    recs: list[str] = []
    score = 100

    # 1. Mandatory End-to-End Overlay Encryption
    has_overlay = bool(re.search(r"ipsec|wireguard|sd-?wan[-_ ]?(?:overlay|tunnel|encrypt)|overlay[-_ ]?(?:encrypt|tunnel|vpn)|vpn[-_ ]?tunnel|gre[-_ ]?over[-_ ]?ipsec", low))
    cleartext = bool(re.search(r"no[-_ ]?(?:overlay|vpn|encryption)|cleartext[-_ ]?wan|direct[-_ ]?internet[-_ ]?breakout[-_ ]?unencrypted", low))
    if has_overlay and not cleartext:
        checks.append({"control": "overlay_encryption_e2e", "status": "pass", "detail": "End-to-end IPsec/WireGuard/SD-WAN overlay encryption enforced over satellite/cellular WAN"})
    else:
        score -= 25
        checks.append({"control": "overlay_encryption_e2e", "status": "fail", "detail": "No mandatory end-to-end overlay encryption over satellite/cellular WAN detected"})
        recs.append("Require IPsec, WireGuard, or SD-WAN overlay encryption end-to-end across every satellite and cellular WAN path.")

    # 2. Zero Exposed Management on WAN / CGNAT
    has_mgmt_lock = bool(re.search(r"management[-_ ]?(?:disabled|blocked|denied)[-_ ]?(?:on[-_ ]?)?(?:wan|cgnat)|no[-_ ]?exposed[-_ ]?management|wan[-_ ]?(?:mgmt|management)[-_ ]?(?:deny|disabled|blocked)|disable[-_ ]?(?:wan|remote)[-_ ]?(?:mgmt|management)|cgnat[-_ ]?(?:mgmt|management)[-_ ]?(?:deny|blocked)", low))
    if has_mgmt_lock:
        checks.append({"control": "no_wan_management_exposure", "status": "pass", "detail": "Management services disabled on WAN/CGNAT interfaces"})
    else:
        score -= 20
        checks.append({"control": "no_wan_management_exposure", "status": "fail", "detail": "Management plane may be reachable on WAN/CGNAT interfaces"})
        recs.append("Disable SSH, HTTPS GUI, SNMP, and terminal APIs on satellite/cellular WAN and CGNAT interfaces; manage only via overlay or OOB.")

    # 3. Automated BGP / SD-WAN SLA Path Failover
    has_failover = bool(re.search(r"sla[-_ ]?(?:failover|probe|monitor|based)|path[-_ ]?failover|auto(?:mated)?[-_ ]?failover|bgp[-_ ]?failover|link[-_ ]?(?:monitor|sla)|health[-_ ]?check[-_ ]?failover", low))
    if has_failover:
        checks.append({"control": "automated_sla_path_failover", "status": "pass", "detail": "Automated BGP/SD-WAN SLA-based path failover configured"})
    else:
        score -= 15
        checks.append({"control": "automated_sla_path_failover", "status": "fail", "detail": "No automated SLA-based WAN path failover detected"})
        recs.append("Configure BGP or SD-WAN SLA probes (latency, jitter, loss) with automated failover between primary, satellite, and cellular links.")

    # 4. Remote Kit Physical Tamper & Rogue-AP Isolation
    has_tamper = bool(re.search(r"tamper|physical[-_ ]?(?:lock|security|tamper)|rogue[-_ ]?ap|rogue[-_ ]?(?:wifi|wireless)|unauthorized[-_ ]?ap|port[-_ ]?security", low))
    if has_tamper:
        checks.append({"control": "tamper_rogue_ap_isolation", "status": "pass", "detail": "Remote kit tamper detection and rogue-AP isolation enabled"})
    else:
        score -= 15
        checks.append({"control": "tamper_rogue_ap_isolation", "status": "fail", "detail": "No physical tamper detection or rogue-AP isolation detected for remote kits"})
        recs.append("Enable tamper detection and physical locking on remote satellite/cellular kits, and isolate rogue or unauthorized APs at remote sites.")

    # 5. Backup-Path Egress DNS / SWG Inspection
    has_inspect = bool(re.search(r"dns[-_ ]?(?:filter|inspection|security)|swg|secure[-_ ]?web[-_ ]?gateway|backup[-_ ]?path[-_ ]?(?:inspection|dns)|egress[-_ ]?(?:inspection|filtering)|protective[-_ ]?dns", low))
    if has_inspect:
        checks.append({"control": "backup_path_egress_inspection", "status": "pass", "detail": "Backup-path egress traffic inspected by DNS filtering / SWG"})
    else:
        score -= 15
        checks.append({"control": "backup_path_egress_inspection", "status": "fail", "detail": "Backup satellite/cellular egress path lacks DNS/SWG inspection"})
        recs.append("Steer backup satellite/cellular egress through protective DNS filtering and the secure web gateway so failover is not an inspection bypass.")

    # 6. WAN Failover SIEM Logging
    has_siem = bool(re.search(r"syslog|siem|failover[-_ ]?log|remote[-_ ]?logging|audit[-_ ]?log|log[-_ ]?forward", low))
    if has_siem:
        checks.append({"control": "wan_failover_siem_logging", "status": "pass", "detail": "WAN failover and link-state events streamed to SIEM"})
    else:
        score -= 10
        checks.append({"control": "wan_failover_siem_logging", "status": "fail", "detail": "No WAN failover SIEM logging detected"})
        recs.append("Stream WAN link-state changes, SLA failover events, and tamper alerts to the central SIEM.")

    score = max(0, min(100, score))
    return {
        "vendor": plat,
        "satellite_wan_score": score,
        "satellite_wan_grade": _grade(score),
        "cisa_satwan_ready": score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_satellite_wan_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# LEO Satellite / Starlink, Cellular Failover & Hybrid Remote WAN Security Audit (CISA / NIST SC-8)",
        "",
        f"- **Platform:** `{res['vendor']}`",
        f"- **Satellite WAN Security Score:** **{res['satellite_wan_score']} / 100 ({res['satellite_wan_grade']})**",
        f"- **CISA Satellite WAN Ready:** `{'YES' if res['cisa_satwan_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/satellite-wan-security/audit")
async def api_satellite_wan_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_satellite_starlink_wan(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/satellite-wan-security/audit.md")
async def ui_satellite_wan_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_satellite_starlink_wan(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported Satellite & Hybrid Remote WAN Security Audit ({res['satellite_wan_score']}/100)")
    return Response(
        render_satellite_wan_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-satellite-wan-audit.md"'},
    )
