"""Multi-Vendor Firewall DDoS, Zone-Protection & Flood Rate-Limiting Auditor (NIST SC-5 / CISA).

Audits perimeter DDoS & flood-mitigation profiles across PAN-OS, FortiGate, Junos,
pfSense, Cisco IOS-XE, and F5 BIG-IP against NIST SP 800-53 SC-5 & CISA DDoS guidance:
- SYN flood protection / SYN cookies.
- UDP & ICMP flood rate thresholds.
- Reconnaissance / port-scan & IP-sweep blocking.
- IP spoofing / BCP 38 strict uRPF protection.
- Control-plane / management-plane rate-limiting (CoPP).
- Malformed / fragmented packet drop (Teardrop / LAND).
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

COLS_DDOS_PROTECTION = (
    ("vendor", "Detected or specified firewall/router vendor"),
    ("ddos_score", "NIST SP 800-53 SC-5 & CISA DDoS protection score (0-100)", "int"),
    ("ddos_grade", "DDoS protection letter grade (A-F)"),
    ("sc5_ddos_ready", "Whether the device meets NIST SC-5 perimeter DDoS readiness", "bool"),
    ("checks", "Per-control DDoS & flood-mitigation check outcomes", "list"),
    ("recommendations", "Prioritized DDoS & rate-limiting hardening actions", "list"),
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
    if "zone-protection-profile" in low or "dos-protection" in low:
        return "panos"
    if "config firewall dos-policy" in low or "tcp_syn_flood" in low:
        return "fortigate"
    if "security screen ids-option" in low:
        return "junos"
    if "max-src-conn-rate" in low or "synproxy" in low:
        return "pfsense"
    if "control-plane" in low or "ip tcp intercept" in low:
        return "iosxe"
    if "security dos" in low or "eviction-policy" in low:
        return "f5"
    return "generic"


def audit_ddos_protection(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit firewall/router DDoS & flood-mitigation posture against NIST SP 800-53 SC-5."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty firewall/router configuration text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    syn_prot = bool(re.search(r"\b(?:syn-cookie|syn-flood|tcp_syn_flood|synproxy|ip\s+tcp\s+intercept|syn-cookies)\b", low))
    udp_icmp = bool(re.search(r"\b(?:udp-flood|udp_flood|icmp-flood|icmp_flood|icmp-rate-limit)\b", low))
    recon_blk = bool(re.search(r"\b(?:reconnaissance|port_scan|port-scan|ip_sweep|ip-sweep|tcp-port-scan|host-sweep)\b", low))
    spoof_rpf = bool(re.search(r"\b(?:spoofed-ip|ip-spoofing|ip\s+verify\s+unicast|strict-rpf|urpf|discard-spoofed)\b", low))
    copp_rl = bool(re.search(r"\b(?:control-plane|service-policy\s+input|rate-limit|max-src-conn-rate|dos-policy|police\s+cir)\b", low))
    frag_drop = bool(re.search(r"\b(?:tear-drop|teardrop|land-attack|discard-overlapping-tcp|ip-fragment|malformed-packet)\b", low))

    checks: list[dict[str, Any]] = [
        {"check": "syn_flood_protection", "status": "pass" if syn_prot else "fail", "detail": "SYN flood / SYN-cookie protection configured" if syn_prot else "No SYN flood or SYN-cookie protection detected"},
        {"check": "udp_icmp_flood_thresholds", "status": "pass" if udp_icmp else "fail", "detail": "UDP/ICMP volumetric flood thresholds configured" if udp_icmp else "No UDP/ICMP flood rate thresholds detected"},
        {"check": "reconnaissance_scan_blocking", "status": "pass" if recon_blk else "warn", "detail": "Port-scan & host-sweep reconnaissance blocking enabled" if recon_blk else "Port-scan / host-sweep reconnaissance blocking not detected"},
        {"check": "ip_spoofing_urpf_bcp38", "status": "pass" if spoof_rpf else "fail", "detail": "IP spoofing / strict uRPF (BCP 38) protection configured" if spoof_rpf else "No IP spoofing or uRPF anti-spoofing check detected"},
        {"check": "control_plane_rate_limiting", "status": "pass" if copp_rl else "warn", "detail": "Control-plane / connection rate-limiting configured" if copp_rl else "No explicit control-plane or connection rate-limiting detected"},
        {"check": "malformed_fragment_drop", "status": "pass" if frag_drop else "warn", "detail": "Malformed/fragmented packet drop (Teardrop/LAND) configured" if frag_drop else "Malformed/overlapping fragment drop not explicitly detected"},
    ]

    penalty = 0
    recs: list[str] = []
    weights = {
        "syn_flood_protection": (25, "Enable SYN-cookie / SYN flood thresholds on all untrusted/WAN zones (NIST SC-5)."),
        "udp_icmp_flood_thresholds": (20, "Configure UDP and ICMP flood activation/maximum packet-rate thresholds."),
        "reconnaissance_scan_blocking": (12, "Enable TCP/UDP port-scan and host-sweep reconnaissance blocking in zone protection."),
        "ip_spoofing_urpf_bcp38": (20, "Enable spoofed-IP drop / strict uRPF (BCP 38) on perimeter interfaces."),
        "control_plane_rate_limiting": (13, "Apply Control-Plane Policing (CoPP) / max-src-conn-rate limits to protect device CPU."),
        "malformed_fragment_drop": (10, "Drop overlapping IP fragments, Teardrop, and LAND packets in zone protection profiles."),
    }
    for chk in checks:
        if chk["status"] != "pass":
            pen, rec = weights[chk["check"]]
            penalty += pen
            recs.append(rec)

    score = max(0, 100 - min(100, penalty))
    return {
        "vendor": v_used,
        "ddos_score": score,
        "ddos_grade": _grade(score),
        "sc5_ddos_ready": syn_prot and udp_icmp and spoof_rpf and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_ddos_protection_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# NIST SP 800-53 SC-5 & CISA Perimeter DDoS Protection Audit",
        "",
        f"- **Vendor:** `{res['vendor']}` | **DDoS Protection Score:** **{res['ddos_score']} / 100 ({res['ddos_grade']})**",
        f"- **NIST SC-5 Ready:** `{'YES' if res['sc5_ddos_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/ddos-protection/audit")
async def api_network_ddos_protection_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_ddos_protection(str(body.get("config_text") or ""), vendor=str(body.get("vendor") or ""))
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/ddos-protection/audit.md")
async def ui_network_ddos_protection_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_ddos_protection(str(form.get("config_text") or ""), vendor=str(form.get("vendor") or ""))
    audit(u, f"Exported NIST SC-5 DDoS protection audit ({res['vendor']}, {res['ddos_score']}/100)")
    return Response(
        render_ddos_protection_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-ddos-protection-audit.md"'},
    )
