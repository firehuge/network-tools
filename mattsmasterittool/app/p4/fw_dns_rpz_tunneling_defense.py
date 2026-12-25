"""DNS Firewall, RPZ Sinkholing & DNS-Tunneling/DGA Exfiltration Defense Auditor.

Audits Infoblox, BIND9 RPZ, Unbound, PAN-OS DNS Security, and FortiGuard DNS Filter
configs against CISA Protective DNS, NSA DNS Security Guidance, and NIST SP 800-81-2.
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

COLS_DNS_RPZ = (
    ("score", "0-100 DNS Firewall RPZ & Tunneling Defense posture score", "int"),
    ("grade", "Executive letter grade (A-F)"),
    ("dns_rpz_hardened", "Whether DNS firewall meets CISA Protective DNS & NIST SP 800-81-2", "bool"),
    ("vendor_detected", "Detected DNS firewall / resolver vendor"),
    ("findings_count", "Total security findings detected", "int"),
    ("critical_count", "Count of critical severity findings", "int"),
    ("high_count", "Count of high severity findings", "int"),
)

_PENALTY = {"critical": 22, "high": 14, "medium": 8, "low": 4}

_VENDOR_PATTERNS = (
    ("bind_infoblox_rpz", re.compile(r"\b(response-policy|rpz-passthru|infoblox|rate-limit\s*\{)\b", re.I)),
    ("paloalto_dns_sec", re.compile(r"\b(dns-security|sinkhole-ipv4|pan-dns-sec)\b", re.I)),
    ("fortinet_dnsfilter", re.compile(r"\b(config\s+dnsfilter|ftgd-dns|block-botnet)\b", re.I)),
    ("unbound_dns", re.compile(r"\b(unbound|rpz:|ratelimit:)\b", re.I)),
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


def audit_dns_rpz_tunneling_defense(config_text: str, *, vendor: str | None = None) -> dict[str, Any]:
    """Audit DNS Firewall RPZ sinkholing, DGA/tunneling defense, and resolver egress controls."""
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

    # 1. Open recursion or direct outbound port-53 bypass permitted
    if re.search(r"\b(allow-recursion\s*\{\s*any|permit\s+udp\s+any\s+any\s+eq\s+53|direct-dns-egress\s+allow|rpz\s+disable)\b", text, re.I):
        _add(
            "DRPZ-001",
            "critical",
            "Open DNS recursion or unrestricted direct outbound port-53 egress bypasses Protective DNS/RPZ",
            "CISA Protective DNS / NIST SC-7",
            "Restrict recursion to internal subnets and block direct outbound UDP/TCP 53 except from enterprise resolvers.",
        )

    # 2. Missing RPZ / Protective DNS malware & C2 sinkholing
    has_rpz = bool(re.search(r"\b(response-policy|rpz:|sinkhole|dns-security|ftgd-dns|block-botnet|cisa-pdns)\b", text, re.I))
    if not has_rpz:
        _add(
            "DRPZ-002",
            "critical",
            "No DNS Response Policy Zone (RPZ) or Protective DNS malware/C2 sinkholing configured",
            "CISA Protective DNS / NIST SI-4",
            "Enable RPZ sinkholing for known C2, malware, phishing, and newly-registered domains (NRDs).",
        )

    # 3. Missing DNS tunneling / DGA / high-entropy subdomain detection
    has_dga = bool(re.search(r"\b(dga-detect|dns-tunnel|entropy-filter|nxdomain-limit|block-nrd|newly-registered)\b", text, re.I))
    if not has_dga:
        _add(
            "DRPZ-003",
            "high",
            "DNS firewall lacks DGA, DNS-tunneling, and newly-registered-domain (NRD) exfiltration blocking",
            "NSA DNS Guidance / NIST SI-4",
            "Enable DGA/DNS-tunneling heuristics, TXT/NULL record caps, and 30-day NRD sinkholing.",
        )

    # 4. Missing DNS Response Rate Limiting (RRL) against amplification DoS
    has_rrl = bool(re.search(r"\b(rate-limit|ratelimit:|rrl|responses-per-second)\b", text, re.I))
    if not has_rrl:
        _add(
            "DRPZ-004",
            "medium",
            "DNS resolver lacks Response Rate Limiting (RRL) against DNS amplification DoS",
            "NIST SP 800-81-2 / SC-5",
            "Enable DNS Response Rate Limiting (RRL) on authoritative and recursive servers.",
        )

    # 5. Missing full DNS query & RPZ-sinkhole SIEM logging
    has_log = bool(re.search(r"\b(dnstap|query-log|rpz-log|syslog|siem)\b", text, re.I))
    if not has_log:
        _add(
            "DRPZ-005",
            "low",
            "DNS queries and RPZ sinkhole hits lack dnstap/syslog forwarding to SIEM",
            "OMB M-21-31 / NIST AU-2",
            "Stream dnstap/query logs and RPZ sinkhole hits to centralized SIEM for C2 hunting.",
        )

    penalty = sum(_PENALTY.get(f["severity"], 5) for f in findings)
    score = max(0, min(100, 100 - penalty))
    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")

    return {
        "score": score,
        "grade": _grade(score),
        "dns_rpz_hardened": score >= 80 and crit == 0,
        "vendor_detected": detected,
        "findings_count": len(findings),
        "critical_count": crit,
        "high_count": high,
        "findings": findings,
        "evaluated_at": now(),
    }


def render_dns_rpz_markdown(result: dict[str, Any]) -> str:
    """Render DNS Firewall RPZ & Tunneling Defense audit as Markdown."""
    lines = [
        "# DNS Firewall, RPZ Sinkholing & DNS-Tunneling Defense Audit",
        "",
        f"- **Score:** {result['score']}/100 (Grade **{result['grade']}**)",
        f"- **DNS RPZ Hardened:** {'YES' if result['dns_rpz_hardened'] else 'NO'}",
        f"- **Vendor Detected:** `{result['vendor_detected']}`",
        f"- **Findings:** {result['findings_count']} ({result['critical_count']} critical, {result['high_count']} high)",
        "",
        "## Findings",
        "",
    ]
    if not result["findings"]:
        lines.append("No DNS RPZ/tunneling findings detected. Meets CISA Protective DNS & NIST SP 800-81-2.")
    else:
        lines.append("| ID | Severity | Finding | Control | Remediation |")
        lines.append("| --- | --- | --- | --- | --- |")
        for f in result["findings"]:
            lines.append(
                f"| `{f['id']}` | {f['severity'].upper()} | {f['title']} | {f['control']} | {f['remediation']} |"
            )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/dns-rpz-tunneling-defense/audit")
async def api_dns_rpz_audit(request: Request):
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
    res = audit_dns_rpz_tunneling_defense(cfg, vendor=body.get("vendor"))
    return JSONResponse(res)


@router.post("/network/dns-rpz-tunneling-defense/audit.md")
async def ui_dns_rpz_audit_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_dns_rpz_tunneling_defense(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported DNS Firewall RPZ & Tunneling Defense Audit ({res['score']}/100)")
    return Response(
        render_dns_rpz_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-dns-rpz-tunneling-defense-audit.md"'},
    )
