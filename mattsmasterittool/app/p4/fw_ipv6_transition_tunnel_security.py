"""IPv6 Transition-Mechanism Tunneling (6to4, Teredo, ISATAP) & Extension-Header Auditor.

Audits multi-vendor firewalls and routers (PAN-OS, FortiGate, Cisco IOS-XE/FTD, Juniper Junos,
pfSense/OPNsense) against RFC 6169, RFC 7112, RFC 9098, OMB M-21-07, and NIST SP 800-53 SC-7
for rogue IPv6-in-IPv4 transition tunnels, RA-Guard/DHCPv6-Guard, and IPv6 extension-header drops.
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

COLS_IPV6_TRANSITION = (
    ("score", "0-100 IPv6 Transition-Tunnel & Extension-Header Security posture score", "int"),
    ("grade", "Executive letter grade (A-F)"),
    ("ipv6_transition_hardened", "Whether IPv6 transition controls meet RFC 6169/9098 & OMB M-21-07", "bool"),
    ("vendor_detected", "Detected firewall / router vendor"),
    ("findings_count", "Total security findings detected", "int"),
    ("critical_count", "Count of critical severity findings", "int"),
    ("high_count", "Count of high severity findings", "int"),
)

_PENALTY = {"critical": 22, "high": 14, "medium": 8, "low": 4}

_VENDOR_PATTERNS = (
    ("cisco_iosxe", re.compile(r"\b(ipv6\s+nd\s+raguard|ipv6\s+dhcp\s+guard|ipv6\s+access-list)\b", re.I)),
    ("paloalto_panos", re.compile(r"\b(ipv6-firewalling|zone-protection.*ipv6|drop-ipv6-ext)\b", re.I)),
    ("fortinet_fortios", re.compile(r"\b(config\s+firewall\s+policy6|ipv6-ext-header|set\s+ipv6)\b", re.I)),
    ("juniper_junos", re.compile(r"\b(family\s+inet6|router-advertisement-guard|routing-header)\b", re.I)),
)


def _detect_vendor(text: str) -> str:
    for name, pat in _VENDOR_PATTERNS:
        if pat.search(text):
            return name
    return "generic"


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


def audit_ipv6_transition_tunnel(config_text: str, *, vendor: str | None = None) -> dict[str, Any]:
    """Audit IPv6 transition tunneling (6to4/Teredo/ISATAP) and extension-header controls."""
    text = config_text or ""
    detected = (vendor or "").strip().lower() or _detect_vendor(text)
    findings: list[dict[str, str]] = []

    def _add(fid: str, sev: str, title: str, control: str, remediation: str) -> None:
        findings.append({
            "id": fid,
            "severity": sev,
            "title": title,
            "control": control,
            "remediation": remediation,
        })

    # 1. Explicit allowance of uninspected 6to4 / Teredo / ISATAP tunnels
    if re.search(r"\b(permit\s+41\b|allow\s+teredo|permit\s+udp.*3544|enable\s+6to4|enable\s+isatap|tunnel\s+mode\s+ipv6ip\s+6to4)\b", text, re.I):
        _add(
            "V6TR-001",
            "critical",
            "Uninspected IPv6-in-IPv4 transition tunnel (6to4 proto 41, Teredo UDP/3544, or ISATAP) explicitly permitted",
            "RFC 6169 / NIST SC-7",
            "Block IP protocol 41 (6to4/ISATAP) and UDP/3544 (Teredo) at all perimeter firewalls; use native dual-stack IPv6.",
        )

    # 2. Missing explicit deny of rogue transition tunnels
    has_tunnel_block = bool(re.search(r"\b(deny\s+41\b|block-teredo|drop-proto-41|block-6to4|deny\s+udp.*3544|drop-isatap)\b", text, re.I))
    if not has_tunnel_block:
        _add(
            "V6TR-002",
            "high",
            "No explicit perimeter drop rule for IPv6 transition protocols (proto 41 / Teredo UDP 3544)",
            "RFC 6169 / OMB M-21-07",
            "Add explicit perimeter deny rules with logging for IP protocol 41 and UDP/3544 to prevent firewall bypass.",
        )

    # 3. Missing IPv6 Extension Header filtering (RH0, atomic/overlapping fragments, Hop-by-Hop)
    has_ext_drop = bool(re.search(r"\b(drop-ipv6-ext|routing-header-0|rh0-drop|ipv6-ext-header|fragment-drop|drop-hop-by-hop|rfc7112)\b", text, re.I))
    if not has_ext_drop:
        _add(
            "V6TR-003",
            "high",
            "Missing IPv6 Extension Header filtering (RH0, tiny/overlapping fragments, unknown ext-headers)",
            "RFC 7112 / RFC 9098 / NIST SC-7",
            "Drop IPv6 Routing Header Type 0, undersized/overlapping fragments, and excessive extension-header chains.",
        )

    # 4. Missing L2 RA-Guard & DHCPv6-Guard first-hop security
    has_fhs = bool(re.search(r"\b(raguard|ra-guard|router-advertisement-guard)\b", text, re.I)) and bool(re.search(r"\b(dhcp\s+guard|dhcpv6-guard)\b", text, re.I))
    if not has_fhs:
        _add(
            "V6TR-004",
            "high",
            "Access layer lacks IPv6 First-Hop Security (RA-Guard and DHCPv6-Guard)",
            "RFC 6105 / NIST SC-7",
            "Enable IPv6 RA-Guard and DHCPv6-Guard on all access switchports to block rogue Router Advertisements.",
        )

    # 5. Missing ICMPv6 rate-limiting & redirect blocking (RFC 4890)
    has_icmpv6 = bool(re.search(r"\b(no\s+ipv6\s+redirects|drop-icmpv6-redirect|icmpv6-rate-limit|rfc4890)\b", text, re.I))
    if not has_icmpv6:
        _add(
            "V6TR-005",
            "medium",
            "ICMPv6 Redirects not disabled or ICMPv6 lacks RFC 4890 rate-limiting",
            "RFC 4890 / NIST SC-5",
            "Disable ICMPv6 Redirects and enforce RFC 4890 filtering and rate-limiting on perimeter interfaces.",
        )

    # 6. Missing IPv6 transition-drop & dual-stack parity logging
    has_log = bool(re.search(r"\b(syslog|siem|log-ipv6-drop|audit-log)\b", text, re.I))
    if not has_log:
        _add(
            "V6TR-006",
            "low",
            "IPv6 transition-tunnel drops and extension-header violations lack centralized SIEM logging",
            "NIST AU-2 / SI-4",
            "Forward IPv6 transition-protocol blocks and RA-Guard violations to centralized SIEM.",
        )

    penalty = sum(_PENALTY.get(f["severity"], 5) for f in findings)
    score = max(0, min(100, 100 - penalty))
    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")

    return {
        "score": score,
        "grade": _grade(score),
        "ipv6_transition_hardened": score >= 80 and crit == 0,
        "vendor_detected": detected,
        "findings_count": len(findings),
        "critical_count": crit,
        "high_count": high,
        "findings": findings,
        "evaluated_at": now(),
    }


def render_ipv6_transition_markdown(result: dict[str, Any]) -> str:
    """Render IPv6 Transition-Tunnel & Extension-Header audit as Markdown."""
    lines = [
        "# IPv6 Transition-Mechanism Tunnel & Extension-Header Security Audit",
        "",
        f"- **Score:** {result['score']}/100 (Grade **{result['grade']}**)",
        f"- **IPv6 Transition Hardened:** {'YES' if result['ipv6_transition_hardened'] else 'NO'}",
        f"- **Vendor Detected:** `{result['vendor_detected']}`",
        f"- **Findings:** {result['findings_count']} ({result['critical_count']} critical, {result['high_count']} high)",
        "",
        "## Findings",
        "",
    ]
    if not result["findings"]:
        lines.append("No IPv6 transition-tunnel findings detected. Meets RFC 6169/9098 & OMB M-21-07 baseline.")
    else:
        lines.append("| ID | Severity | Finding | Control | Remediation |")
        lines.append("| --- | --- | --- | --- | --- |")
        for f in result["findings"]:
            lines.append(
                f"| `{f['id']}` | {f['severity'].upper()} | {f['title']} | {f['control']} | {f['remediation']} |"
            )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ipv6-transition-tunnel/audit")
async def api_ipv6_transition_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    cfg = str(body.get("config_text") or "")
    if not cfg.strip():
        raise ApiError(400, "invalid_parameter", "config_text is required")
    res = audit_ipv6_transition_tunnel(cfg, vendor=body.get("vendor"))
    return JSONResponse(res)


@router.post("/network/ipv6-transition-tunnel/audit.md")
async def ui_ipv6_transition_audit_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_ipv6_transition_tunnel(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported IPv6 Transition-Tunnel Security Audit ({res['score']}/100)")
    return Response(
        render_ipv6_transition_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-ipv6-transition-tunnel-audit.md"'},
    )
