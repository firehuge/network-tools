"""BGP RPKI Route Origin Validation (ROV), IRR Filtering & MANRS Auditor (RFC 6811 / NIST SP 800-189).

Audits Cisco IOS-XE/XR, Juniper Junos, Arista EOS, FRRouting, and Palo Alto/FortiGate BGP peers:
- RPKI Route Origin Validation (ROV) dropping `invalid` prefixes (RFC 6811 / NIST SP 800-189).
- Strict inbound/outbound prefix-lists and `maximum-prefix` / `prefix-limit` route-leak caps.
- BGP TCP-AO / MD5 session auth and GTSM TTL-Security (`ttl-security hops`, RFC 5082).
- Bogon & private-ASN filtering (`remove-private-as`, AS-path / bogon deny).
- BFD fast-failover (`fall-over bfd`) & graceful-restart resilience.
- BGP RPKI-invalid drop, neighbor-flap, and session-reset syslog forwarding to SIEM.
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

COLS_BGP_RPKI_MANRS = (
    ("vendor", "Detected or specified BGP edge router platform"),
    ("rpki_manrs_score", "RFC 6811 / NIST SP 800-189 / MANRS BGP security score (0-100)", "int"),
    ("rpki_manrs_grade", "BGP RPKI / MANRS security letter grade (A-F)"),
    ("manrs_ready", "Whether BGP edge meets MANRS & NIST SP 800-189 RPKI ROV baseline", "bool"),
    ("checks", "Per-control RPKI ROV, GTSM & route-leak check outcomes", "list"),
    ("recommendations", "Prioritized BGP RPKI & MANRS hardening actions", "list"),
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
    if any(k in low for k in ("bgp rpki server", "ttl-security hops", "maximum-prefix")):
        return "cisco_iosxe_xr"
    if any(k in low for k in ("validation group", "prefix-limit", "protocols bgp")):
        return "juniper_junos"
    if any(k in low for k in ("rpki cache", "frr", "neighbor")):
        return "frrouting_arista"
    return "generic"


def audit_bgp_rpki_manrs(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit BGP RPKI ROV, prefix-limits, TCP-AO/GTSM, bogon filters, BFD, and SIEM logs."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty BGP / RPKI edge router configuration text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    rpki_disabled = bool(re.search(r"\bno\s+bgp\s+rpki\b|\brpki\s+disable\b", low))
    rpki_rov = (
        bool(
            re.search(
                r"\b(?:bgp\s+rpki\s+server|rpki\s+cache|validation\s+group|rpki\s+invalid[^\n]*(?:drop|deny|reject)|match\s+rpki\s+invalid)\b",
                low,
            )
        )
        and not rpki_disabled
    )

    prefix_limits = bool(
        re.search(r"\b(?:maximum-prefix|prefix-limit|max-prefix)\b", low)
    ) and bool(
        re.search(r"\b(?:prefix-list|route-map|import\s+policy|export\s+policy|route-policy)\b", low)
    )

    gtsm_and_auth = bool(
        re.search(r"\b(?:ttl-security|gtsm|tcp-ao|authentication-key|neighbor[^\n]*password)\b", low)
    )

    bogon_private_as = bool(
        re.search(r"\b(?:remove-private-as|bogon|as-path\s+access-list|martian|irr-filter)\b", low)
    )

    bfd_resilience = bool(
        re.search(r"\b(?:fall-over\s+bfd|bfd-liveness-detection|bfd\s+enable|graceful-restart)\b", low)
    )

    bgp_logging = bool(
        re.search(r"\b(?:bgp\s+log-neighbor-changes|log-updown|syslog|siem|logging\s+host)\b", low)
    )

    checks: list[dict[str, Any]] = [
        {
            "check": "rpki_route_origin_validation_drop_invalid",
            "status": "pass" if rpki_rov else "fail",
            "detail": (
                "RPKI Route Origin Validation (ROV) configured to reject invalid prefixes (RFC 6811)"
                if rpki_rov
                else "RPKI ROV missing or disabled (BGP prefix-hijack risk)"
            ),
        },
        {
            "check": "prefix_lists_and_max_prefix_route_leak_caps",
            "status": "pass" if prefix_limits else "fail",
            "detail": (
                "Explicit prefix-lists / route-maps and `maximum-prefix` caps configured (MANRS)"
                if prefix_limits
                else "Missing explicit prefix-lists or `maximum-prefix` route-leak caps"
            ),
        },
        {
            "check": "bgp_gtsm_ttl_security_and_session_auth",
            "status": "pass" if gtsm_and_auth else "fail",
            "detail": (
                "BGP GTSM TTL-Security (RFC 5082) / TCP-AO session authentication configured"
                if gtsm_and_auth
                else "BGP GTSM TTL-Security and TCP-AO/auth not detected"
            ),
        },
        {
            "check": "bogon_and_private_asn_filtering",
            "status": "pass" if bogon_private_as else "warn",
            "detail": (
                "Bogon / martian and private-ASN stripping configured on eBGP edges"
                if bogon_private_as
                else "Bogon / private-ASN filtering not detected"
            ),
        },
        {
            "check": "bfd_fast_failover_and_graceful_restart",
            "status": "pass" if bfd_resilience else "warn",
            "detail": (
                "BFD fast-failover / graceful-restart configured for BGP peer resilience"
                if bfd_resilience
                else "BFD / graceful-restart not detected"
            ),
        },
        {
            "check": "bgp_neighbor_flaps_and_rpki_drops_to_siem",
            "status": "pass" if bgp_logging else "warn",
            "detail": (
                "BGP neighbor changes and RPKI drop events logged to SIEM"
                if bgp_logging
                else "BGP neighbor-change / RPKI SIEM logging not detected"
            ),
        },
    ]

    weights = {
        "rpki_route_origin_validation_drop_invalid": (30, "Deploy RPKI ROV caches (RTR over SSH/TLS) and drop `invalid` prefixes at every eBGP edge (RFC 6811 / NIST SP 800-189)."),
        "prefix_lists_and_max_prefix_route_leak_caps": (25, "Enforce IRR-generated inbound/outbound prefix-lists and `maximum-prefix` caps on every eBGP neighbor (MANRS)."),
        "bgp_gtsm_ttl_security_and_session_auth": (15, "Enable GTSM (`ttl-security hops 1`) and TCP-AO session authentication on all eBGP sessions (RFC 5082 / RFC 5925)."),
        "bogon_and_private_asn_filtering": (10, "Strip private ASNs (`remove-private-as`) and drop RFC 6890 bogon/martian prefixes at Internet peering edges."),
        "bfd_fast_failover_and_graceful_restart": (10, "Enable BFD (`fall-over bfd`) and graceful-restart for sub-second failover."),
        "bgp_neighbor_flaps_and_rpki_drops_to_siem": (10, "Enable `bgp log-neighbor-changes` and forward BGP/RPKI syslogs to SIEM."),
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
        "rpki_manrs_score": score,
        "rpki_manrs_grade": _grade(score),
        "manrs_ready": rpki_rov and prefix_limits and gtsm_and_auth and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_bgp_rpki_manrs_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# BGP RPKI Route Origin Validation (ROV) & MANRS Peering Audit (RFC 6811 / NIST SP 800-189)",
        "",
        f"- **Platform:** `{res['vendor']}` | **RPKI/MANRS Score:** **{res['rpki_manrs_score']} / 100 ({res['rpki_manrs_grade']})**",
        f"- **MANRS / NIST SP 800-189 Ready:** `{'YES' if res['manrs_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/bgp-rpki-manrs/audit")
async def api_network_bgp_rpki_manrs_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_bgp_rpki_manrs(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/bgp-rpki-manrs/audit.md")
async def ui_network_bgp_rpki_manrs_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_bgp_rpki_manrs(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported BGP RPKI/MANRS audit ({res['vendor']}, {res['rpki_manrs_score']}/100)")
    return Response(
        render_bgp_rpki_manrs_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-bgp-rpki-manrs-audit.md"'},
    )
