"""Multi-Vendor DNS Security, DoT/DoH & Egress Filtering Auditor (CISA Protective DNS / NIST SP 800-81-2).

Audits firewall and router DNS/egress configurations across PAN-OS, FortiGate, Junos,
pfSense, Cisco IOS-XE, VyOS, and MikroTik:
- Encrypted upstream DNS transport (DoT TCP/853 or DoH).
- DNSSEC validation enabled (NIST SP 800-81-2).
- Direct outbound UDP/TCP 53 bypass blocked (enforces internal/CISA Protective DNS).
- DNS sinkholing / anti-spyware DNS security profile enabled.
- No open recursive resolver exposed on WAN interfaces.
- Egress filtering discipline (flags unrestricted outbound any-to-any allows).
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

COLS_DNS_EGRESS = (
    ("vendor", "Detected or specified firewall/router vendor"),
    ("dns_egress_score", "CISA Protective DNS & NIST SP 800-81-2 egress score (0-100)", "int"),
    ("dns_egress_grade", "DNS & egress security letter grade (A-F)"),
    ("protective_dns_ready", "Whether the device meets CISA Protective DNS & egress baseline", "bool"),
    ("checks", "Per-control DNS & egress security check outcomes", "list"),
    ("recommendations", "Prioritized DNS & egress hardening actions", "list"),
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
    if "profiles spyware" in low or "botnet-domains" in low or "dns-security" in low:
        return "panos"
    if "config system dns" in low or "config dnsfilter" in low:
        return "fortigate"
    if "system services dns" in low or "security utm" in low:
        return "junos"
    if "<unbound>" in low or "<dnsmasq>" in low:
        return "pfsense"
    if "ip dns server" in low or "ip access-list" in low:
        return "iosxe"
    if "service dns forwarding" in low:
        return "vyos"
    if "/ip dns" in low:
        return "mikrotik"
    return "generic"


def audit_dns_egress(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit firewall/router DNS security and egress filtering posture."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty firewall/router configuration text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    dot_doh = bool(re.search(r"\b(?:dns-over-tls|dns-over-https|protocol\s+dot|protocol\s+doh|port\s+853|<dnssec>|use-doh|tls-upstream)\b", low))
    dnssec = bool(re.search(r"\b(?:dnssec\s+enable|dnssec-validation|enable-dnssec|<dnssec>|set\s+dnssec\s+enable)\b", low))
    block_rogue_53 = bool(re.search(r"\b(?:deny.*(?:dns|port\s+53|53)|block-rogue-dns|block-direct-dns|drop.*(?:udp/53|53))\b", low))
    sinkhole = bool(re.search(r"\b(?:sinkhole|dns-security|dnsfilter|rpz|response-policy-zone|botnet-domains)\b", low))
    open_wan_dns = bool(re.search(r"\b(?:allow-remote-requests=yes|listen-on\s+0\.0\.0\.0|wan.*allow.*53)\b", low))
    wide_egress = bool(re.search(r"\b(?:permit\s+ip\s+any\s+any|source\s+any.*destination\s+any.*application\s+any.*action\s+allow|set\s+srcaddr\s+\"?all\"?.*set\s+dstaddr\s+\"?all\"?.*set\s+service\s+\"?all\"?)\b", low, re.S))

    checks: list[dict[str, Any]] = [
        {"check": "encrypted_upstream_dns", "status": "pass" if dot_doh else "warn", "detail": "Encrypted upstream DNS (DoT/DoH) configured" if dot_doh else "No encrypted upstream DNS (DoT 853 / DoH) detected"},
        {"check": "dnssec_validation", "status": "pass" if dnssec else "warn", "detail": "DNSSEC cryptographic validation enabled (NIST SP 800-81-2)" if dnssec else "DNSSEC validation not explicitly enabled"},
        {"check": "block_direct_port53_bypass", "status": "pass" if block_rogue_53 else "fail", "detail": "Direct outbound port 53 bypass blocked (resolver pinning enforced)" if block_rogue_53 else "No explicit deny rule blocking direct outbound port 53 bypass"},
        {"check": "dns_sinkhole_threat_intel", "status": "pass" if sinkhole else "fail", "detail": "DNS sinkholing / RPZ / Protective DNS threat filtering configured" if sinkhole else "No DNS sinkhole / RPZ / threat-filtering profile detected"},
        {"check": "no_open_wan_resolver", "status": "fail" if open_wan_dns else "pass", "detail": "Open recursive DNS resolver exposed on WAN (amplification DDoS risk)" if open_wan_dns else "No open WAN recursive resolver exposure detected"},
        {"check": "egress_allowlist_discipline", "status": "fail" if wide_egress else "pass", "detail": "Unrestricted outbound any-to-any egress rule detected" if wide_egress else "No unrestricted outbound any-to-any egress rule detected"},
    ]

    penalty = 0
    recs: list[str] = []
    weights = {
        "encrypted_upstream_dns": (12, "Enable DNS-over-TLS (TCP/853) or DoH to upstream CISA Protective DNS / recursive resolvers."),
        "dnssec_validation": (10, "Enable DNSSEC validation on internal forwarders (NIST SP 800-81-2)."),
        "block_direct_port53_bypass": (25, "Add an explicit outbound deny rule for UDP/TCP 53 from non-resolver subnets to stop DNS tunneling."),
        "dns_sinkhole_threat_intel": (23, "Attach a DNS Security / RPZ sinkhole profile to outbound security policies."),
        "no_open_wan_resolver": (20, "Disable remote/WAN recursive DNS requests immediately to prevent DNS amplification abuse."),
        "egress_allowlist_discipline": (18, "Replace unrestricted outbound any-to-any rules with application/port-scoped egress policies."),
    }
    for chk in checks:
        if chk["status"] != "pass":
            pen, rec = weights[chk["check"]]
            penalty += pen
            recs.append(rec)

    score = max(0, 100 - min(100, penalty))
    return {
        "vendor": v_used,
        "dns_egress_score": score,
        "dns_egress_grade": _grade(score),
        "protective_dns_ready": block_rogue_53 and sinkhole and not open_wan_dns and not wide_egress and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_dns_egress_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# CISA Protective DNS & NIST SP 800-81-2 Egress Security Audit",
        "",
        f"- **Vendor:** `{res['vendor']}` | **DNS & Egress Score:** **{res['dns_egress_score']} / 100 ({res['dns_egress_grade']})**",
        f"- **Protective DNS Ready:** `{'YES' if res['protective_dns_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/dns-egress/audit")
async def api_network_dns_egress_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_dns_egress(str(body.get("config_text") or ""), vendor=str(body.get("vendor") or ""))
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/dns-egress/audit.md")
async def ui_network_dns_egress_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_dns_egress(str(form.get("config_text") or ""), vendor=str(form.get("vendor") or ""))
    audit(u, f"Exported CISA Protective DNS & egress audit ({res['vendor']}, {res['dns_egress_score']}/100)")
    return Response(
        render_dns_egress_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-dns-egress-audit.md"'},
    )
