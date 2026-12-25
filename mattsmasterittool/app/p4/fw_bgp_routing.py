"""Multi-Vendor BGP & Routing Security Auditor (RFC 7454 / NIST SP 800-189 / MANRS).

Audits BGP and routing configurations across Cisco IOS-XE, PAN-OS, FortiGate, Junos,
VyOS, MikroTik, and FRR/pfSense against RFC 7454, NIST SP 800-189, and MANRS:
- Peer session authentication (TCP-AO / MD5 password).
- RPKI Route Origin Validation (ROV).
- Inbound/outbound prefix-list / route-map / route-filter guards (anti-route-leak).
- Maximum-prefix limits per peer (BGP table exhaustion protection).
- GTSM / TTL Security (RFC 5082) & BFD fast-failover detection.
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

COLS_BGP_ROUTING = (
    ("vendor", "Detected or specified router/firewall vendor"),
    ("bgp_detected", "Whether BGP routing configuration was detected", "bool"),
    ("routing_score", "RFC 7454 / NIST SP 800-189 BGP security score (0-100)", "int"),
    ("routing_grade", "BGP security letter grade (A-F)"),
    ("manrs_ready", "Whether the BGP config meets MANRS & NIST SP 800-189 baseline", "bool"),
    ("checks", "Per-control BGP & routing security check outcomes", "list"),
    ("recommendations", "Prioritized BGP hardening actions", "list"),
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
    if "router bgp " in low:
        return "iosxe"
    if "config router bgp" in low:
        return "fortigate"
    if "protocols bgp" in low and "set protocols bgp" in low:
        return "vyos" if "neighbor " in low else "junos"
    if "routing-options" in low or "protocols bgp" in low:
        return "junos"
    if "virtual-router" in low and "protocol bgp" in low:
        return "panos"
    if "/routing bgp" in low:
        return "mikrotik"
    return "generic"


def audit_bgp_routing(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit BGP & routing security posture against RFC 7454, NIST SP 800-189, and MANRS."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty router/firewall configuration text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    bgp_detected = bool(re.search(r"\b(?:router\s+bgp|protocols?\s+bgp|/routing\s+bgp|config\s+router\s+bgp)\b", low))
    peer_auth = bool(re.search(r"\b(?:password\b|authentication-key|tcp-ao|key-chain|auth-profile|set\s+password)\b", low))
    rpki_rov = bool(re.search(r"\b(?:rpki|origin-validation|validation-state|roa-check)\b", low))
    prefix_filter = bool(re.search(r"\b(?:prefix-list|route-map|route-filter|import-policy|export-policy|in-filter|out-filter|distribute-list)\b", low))
    max_prefix = bool(re.search(r"\b(?:maximum-prefix|prefix-limit|max-prefixes|maximum-prefixes)\b", low))
    gtsm_ttl = bool(re.search(r"\b(?:ttl-security|gtsm|ebgp-ttl-security)\b", low))
    bfd_fast = bool(re.search(r"\b(?:bfd|fall-over\s+bfd|bfd-liveness-detection)\b", low))

    checks: list[dict[str, Any]] = [
        {"check": "bgp_session_present", "status": "pass" if bgp_detected else "warn", "detail": "BGP routing process detected" if bgp_detected else "No BGP process detected in pasted snippet"},
        {"check": "bgp_peer_authentication", "status": "pass" if peer_auth else "fail", "detail": "BGP TCP-AO / MD5 peer authentication configured" if peer_auth else "No BGP peer authentication (TCP-AO/MD5) detected"},
        {"check": "rpki_origin_validation", "status": "pass" if rpki_rov else "fail", "detail": "RPKI Route Origin Validation (NIST SP 800-189) configured" if rpki_rov else "No RPKI Route Origin Validation detected"},
        {"check": "prefix_route_filtering", "status": "pass" if prefix_filter else "fail", "detail": "Inbound/outbound prefix-list or route-map filtering configured" if prefix_filter else "No prefix-list / route-map guard detected (MANRS route-leak risk)"},
        {"check": "max_prefix_protection", "status": "pass" if max_prefix else "warn", "detail": "Per-peer maximum-prefix limit configured" if max_prefix else "No maximum-prefix limit detected (routing table exhaustion risk)"},
        {"check": "gtsm_ttl_security", "status": "pass" if gtsm_ttl else "warn", "detail": "GTSM / RFC 5082 TTL security configured" if gtsm_ttl else "GTSM / TTL security not explicitly configured"},
        {"check": "bfd_fast_convergence", "status": "pass" if bfd_fast else "warn", "detail": "BFD fast-failover detection configured" if bfd_fast else "BFD not detected (relies on slower BGP hold timers)"},
    ]

    penalty = 0
    recs: list[str] = []
    weights = {
        "bgp_session_present": (10, "Include the full router BGP stanza to evaluate all peering controls."),
        "bgp_peer_authentication": (25, "Enable TCP-AO or MD5 authentication on all eBGP/iBGP peerings (RFC 7454)."),
        "rpki_origin_validation": (22, "Enable RPKI Route Origin Validation (ROV) and drop RPKI-Invalid prefixes (NIST SP 800-189)."),
        "prefix_route_filtering": (23, "Apply explicit inbound and outbound prefix-lists / route-maps on every eBGP peer (MANRS)."),
        "max_prefix_protection": (10, "Set per-peer maximum-prefix limits with warning/teardown thresholds."),
        "gtsm_ttl_security": (5, "Enable GTSM (RFC 5082 ttl-security hops 1) on single-hop eBGP peers."),
        "bfd_fast_convergence": (5, "Enable BFD on critical BGP peers for sub-second link-failure convergence."),
    }
    for chk in checks:
        if chk["status"] != "pass":
            pen, rec = weights[chk["check"]]
            penalty += pen
            recs.append(rec)

    score = max(0, 100 - min(100, penalty))
    return {
        "vendor": v_used,
        "bgp_detected": bgp_detected,
        "routing_score": score,
        "routing_grade": _grade(score),
        "manrs_ready": bgp_detected and peer_auth and rpki_rov and prefix_filter and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_bgp_routing_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# RFC 7454 / NIST SP 800-189 / MANRS BGP & Routing Security Audit",
        "",
        f"- **Vendor:** `{res['vendor']}` | **BGP Detected:** `{'YES' if res['bgp_detected'] else 'NO'}`",
        f"- **Routing Security Score:** **{res['routing_score']} / 100 ({res['routing_grade']})** | **MANRS Ready:** `{'YES' if res['manrs_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/bgp-routing/audit")
async def api_network_bgp_routing_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_bgp_routing(str(body.get("config_text") or ""), vendor=str(body.get("vendor") or ""))
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/bgp-routing/audit.md")
async def ui_network_bgp_routing_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_bgp_routing(str(form.get("config_text") or ""), vendor=str(form.get("vendor") or ""))
    audit(u, f"Exported BGP/MANRS routing security audit ({res['vendor']}, {res['routing_score']}/100)")
    return Response(
        render_bgp_routing_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-bgp-routing-audit.md"'},
    )
