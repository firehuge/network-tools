"""IPv6 & Dual-Stack Firewall Security Auditor (OMB M-21-07 / USGv6 / NIST SP 800-119 / RFC 4890).

Audits IPv6 and dual-stack firewall/router policies across Palo Alto PAN-OS, FortiGate,
Cisco IOS-XE/FTD/ASA, pfSense/OPNsense, and VyOS/Linux:
- Zero unrestricted `::/0` inbound/admin/any exposure from untrust/WAN zones.
- Selective RFC 4890 ICMPv6 filtering (essential NDP/PTB/Echo without blind allow-all).
- IPv6 First-Hop Security (RA-Guard, DHCPv6-Guard, ND Inspection).
- Legacy IPv6 transition tunnel blocking (6to4, Teredo, ISATAP, IP protocol 41).
- IPv6 Unicast Reverse Path Forwarding (uRPF) & anti-spoofing / bogon filtering.
- Dual-stack IPv4/IPv6 logging & policy parity visibility.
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

COLS_IPV6_DUALSTACK = (
    ("vendor", "Detected or specified firewall/router vendor"),
    ("ipv6_score", "OMB M-21-07 & NIST SP 800-119 IPv6 firewall security score (0-100)", "int"),
    ("ipv6_grade", "IPv6 security posture letter grade (A-F)"),
    ("omb_m2107_ready", "Whether the firewall meets OMB M-21-07 & RFC 4890 IPv6 security baseline", "bool"),
    ("checks", "Per-control IPv6 & dual-stack firewall check outcomes", "list"),
    ("recommendations", "Prioritized IPv6 hardening actions", "list"),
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
    if any(k in low for k in ("set rulebase security", "zone-protection-profile", "pan-os")):
        return "panos"
    if any(k in low for k in ("config firewall policy6", "config firewall policy", "set strict-src-check", "fortigate")):
        return "fortigate"
    if any(k in low for k in ("ipv6 access-list", "ipv6 nd raguard", "ipv6 verify unicast", "cisco")):
        return "cisco"
    if any(k in low for k in ("pass in quick inet6", "block in log quick inet6", "pfsense")):
        return "pfsense"
    if any(k in low for k in ("set firewall ipv6-name", "vyos", "ip6tables")):
        return "vyos"
    return "generic"


def audit_ipv6_dualstack(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit IPv6 & dual-stack firewall configuration against OMB M-21-07, NIST 800-119, and RFC 4890."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty IPv6 or dual-stack firewall configuration text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    wide_v6_ingress = bool(
        re.search(
            r"(?:permit\s+ipv6\s+any\s+any|from\s+(?:untrust|wan|external)[^\n]{0,80}::/0[^\n]{0,80}(?:allow|accept|permit|pass)|srcaddr6?\s+all[^\n]{0,80}action\s+accept)",
            low,
        )
    ) and not bool(re.search(r"\b(?:deny\s+ipv6\s+any\s+any|action\s+deny|block\s+in\s+log)\b", low))
    no_wide_v6 = not wide_v6_ingress

    icmpv6_blind = bool(re.search(r"\b(?:permit\s+icmp\s+any\s+any|allow\s+icmpv6\s+any)(?:\s+log)?\s*(?:$|\n)", low))
    icmpv6_rfc4890 = (
        bool(
            re.search(
                r"\b(?:rfc[-_]?4890|packet[-_]?too[-_]?big|nd[-_]?ns|nd[-_]?na|icmpv6[-_]?(?:type|filter|echo)|neighbor[-_]?(?:solicitation|advertisement)|discard[-_]?icmpv6[-_]?redirect)\b",
                low,
            )
        )
        and not icmpv6_blind
    )

    fhs_guards = bool(
        re.search(
            r"\b(?:raguard|ra[-_]?guard|dhcpv6[-_]?guard|nd[-_]?inspection|ipv6\s+nd\s+inspection|block[-_]?rogue[-_]?ra)\b",
            low,
        )
    )

    tunnels_blocked = bool(
        re.search(
            r"\b(?:deny\s+41\b|block[-_]?6to4|teredo\s+(?:deny|block|drop)|isatap\s+(?:deny|block|drop)|proto[-_]?41\s+(?:deny|drop)|discard[-_]?ipv6[-_]?in[-_]?ipv4|disable[-_]?transition[-_]?tunnels)\b",
            low,
        )
    )

    urpf_v6 = bool(
        re.search(
            r"\b(?:ipv6\s+verify\s+unicast\s+source|strict[-_]?src[-_]?check\s+enable|urpf|unicast[-_]?rpf|antispoof|bogon[-_]?v6)\b",
            low,
        )
    )

    v6_logging = bool(
        re.search(
            r"\b(?:log[-_]?setting|logtraffic\s+all|block\s+in\s+log|deny\s+ipv6[^\n]{0,60}\blog\b|syslog|ipv6[-_]?parity[-_]?log)\b",
            low,
        )
    )

    checks: list[dict[str, Any]] = [
        {
            "check": "no_unrestricted_ipv6_ingress",
            "status": "pass" if no_wide_v6 else "fail",
            "detail": (
                "No unrestricted ::/0 inbound allow-all rules detected on IPv6 perimeter"
                if no_wide_v6
                else "Unrestricted ::/0 IPv6 inbound allow-all rule detected (OMB M-21-07 / NIST 800-119 fail)"
            ),
        },
        {
            "check": "icmpv6_rfc4890_filtered",
            "status": "pass" if icmpv6_rfc4890 else "fail",
            "detail": (
                "Selective RFC 4890 ICMPv6 filtering (NDP/PTB/Echo) configured without blind allow-all"
                if icmpv6_rfc4890
                else "Selective RFC 4890 ICMPv6 filtering not detected or blind ICMPv6 allow-all present"
            ),
        },
        {
            "check": "ra_guard_and_dhcpv6_guard",
            "status": "pass" if fhs_guards else "fail",
            "detail": (
                "IPv6 First-Hop Security (RA-Guard / DHCPv6-Guard / ND Inspection) enabled"
                if fhs_guards
                else "No IPv6 RA-Guard, DHCPv6-Guard, or ND Inspection first-hop protection detected"
            ),
        },
        {
            "check": "transition_tunnels_blocked",
            "status": "pass" if tunnels_blocked else "warn",
            "detail": (
                "Legacy IPv6-in-IPv4 transition tunnels (6to4/Teredo/ISATAP/proto 41) explicitly blocked"
                if tunnels_blocked
                else "No explicit block detected for 6to4, Teredo, ISATAP, or IP protocol 41 transition tunnels"
            ),
        },
        {
            "check": "ipv6_urpf_antispoofing",
            "status": "pass" if urpf_v6 else "warn",
            "detail": (
                "IPv6 uRPF / anti-spoofing source validation configured"
                if urpf_v6
                else "IPv6 uRPF / anti-spoofing validation not detected on perimeter interfaces"
            ),
        },
        {
            "check": "ipv4_ipv6_policy_parity_logging",
            "status": "pass" if v6_logging else "warn",
            "detail": (
                "IPv6 firewall logging and dual-stack deny/telemetry visibility enabled"
                if v6_logging
                else "IPv6 firewall rule logging / syslog telemetry not explicitly detected"
            ),
        },
    ]

    weights = {
        "no_unrestricted_ipv6_ingress": (25, "Remove unrestricted ::/0 inbound allow-all IPv6 rules and enforce least-privilege dual-stack parity."),
        "icmpv6_rfc4890_filtered": (20, "Enforce RFC 4890 selective ICMPv6 filtering (allow NDP/PTB; block redirects and router renumbering)."),
        "ra_guard_and_dhcpv6_guard": (20, "Enable IPv6 RA-Guard, DHCPv6-Guard, and ND Inspection on all access-layer and L2 boundaries."),
        "transition_tunnels_blocked": (15, "Explicitly block legacy IPv6 transition tunnels (IP protocol 41, 6to4, Teredo UDP/3544, ISATAP)."),
        "ipv6_urpf_antispoofing": (10, "Enable IPv6 Unicast RPF (uRPF) and bogon filtering on external router/firewall interfaces."),
        "ipv4_ipv6_policy_parity_logging": (10, "Enable syslog/SIEM logging on all IPv6 permit and deny rules to match IPv4 audit parity (OMB M-21-07)."),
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
        "ipv6_score": score,
        "ipv6_grade": _grade(score),
        "omb_m2107_ready": no_wide_v6 and icmpv6_rfc4890 and fhs_guards and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_ipv6_dualstack_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# IPv6 & Dual-Stack Firewall Security Audit (OMB M-21-07 / NIST SP 800-119 / RFC 4890)",
        "",
        f"- **Vendor:** `{res['vendor']}` | **IPv6 Security Score:** **{res['ipv6_score']} / 100 ({res['ipv6_grade']})**",
        f"- **OMB M-21-07 / RFC 4890 Ready:** `{'YES' if res['omb_m2107_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/ipv6-dualstack/audit")
async def api_network_ipv6_dualstack_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_ipv6_dualstack(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/ipv6-dualstack/audit.md")
async def ui_network_ipv6_dualstack_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_ipv6_dualstack(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported OMB M-21-07 IPv6 dual-stack audit ({res['vendor']}, {res['ipv6_score']}/100)")
    return Response(
        render_ipv6_dualstack_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-ipv6-dualstack-audit.md"'},
    )
