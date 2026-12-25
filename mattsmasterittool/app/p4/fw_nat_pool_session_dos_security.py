"""Firewall NAT Pool Exhaustion, Port-Randomization & Session-Table DoS Auditor.

Audits multi-vendor firewall/ADC NAT and session-table configs (PAN-OS, FortiGate, F5 BIG-IP,
Cisco ASA/FTD) against RFC 6056 (Transport Port Randomization) and NIST SP 800-53 SC-5.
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

COLS_NAT_SESSION_DOS = (
    ("score", "0-100 NAT Pool & Session-Table DoS Resilience score", "int"),
    ("grade", "Executive letter grade (A-F)"),
    ("session_dos_hardened", "Whether NAT/session controls meet RFC 6056 & NIST SC-5", "bool"),
    ("vendor_detected", "Detected firewall / ADC vendor"),
    ("findings_count", "Total security findings detected", "int"),
    ("critical_count", "Count of critical severity findings", "int"),
    ("high_count", "Count of high severity findings", "int"),
)

_PENALTY = {"critical": 22, "high": 14, "medium": 8, "low": 4}

_VENDOR_PATTERNS = (
    ("paloalto_panos", re.compile(r"\b(dos-protection|session-timeout|nat-oversubscription|aggressive-aging)\b", re.I)),
    ("fortinet_fortios", re.compile(r"\b(config\s+firewall\s+DoS-policy|ippool|session-ttl|tcp-halfopen-timer)\b", re.I)),
    ("f5_bigip", re.compile(r"\b(snatpool|connection-limit|adaptive-reaper|eviction-policy)\b", re.I)),
    ("cisco_asa_ftd", re.compile(r"\b(set\s+connection\s+per-client-max|embryonic-conn-max|timeout\s+half-closed)\b", re.I)),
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


def audit_nat_pool_session_dos(config_text: str, *, vendor: str | None = None) -> dict[str, Any]:
    """Audit NAT pool exhaustion, RFC 6056 port randomization, and session-table DoS controls."""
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

    # 1. Sequential / non-randomized source port allocation (RFC 6056 violation)
    if re.search(r"\b(port-randomization\s+disable|sequential-port|no\s+port-randomization|fixed-port-nat)\b", text, re.I):
        _add(
            "NDOS-001",
            "critical",
            "NAT source-port randomization is disabled (sequential port allocation enables off-path spoofing)",
            "RFC 6056 / NIST SC-5",
            "Enable RFC 6056 cryptographic source-port randomization on all dynamic IP-and-port NAT pools.",
        )

    # 2. Missing per-source-IP session / embryonic connection quota
    has_per_ip = bool(re.search(r"\b(per-client-max|embryonic-conn-max|max-sessions-per-ip|connection-limit|dos-protection|tcp_src_session)\b", text, re.I))
    if not has_per_ip:
        _add(
            "NDOS-002",
            "critical",
            "No per-source-IP session or embryonic-connection cap configured (session-table exhaustion risk)",
            "NIST SP 800-53 SC-5",
            "Configure per-source-IP maximum concurrent sessions and half-open SYN limits on perimeter DoS profiles.",
        )

    # 3. Missing aggressive aging / adaptive reaper / SYN-cookie pressure protection
    has_reaper = bool(re.search(r"\b(aggressive-aging|adaptive-reaper|eviction-policy|syn-cookie|syncookie|red-activate)\b", text, re.I))
    if not has_reaper:
        _add(
            "NDOS-003",
            "high",
            "Firewall lacks aggressive session aging, adaptive reaper, or SYN-cookie activation thresholds",
            "NIST SC-5 / CP-10",
            "Enable SYN-cookies and aggressive session-table aging/eviction thresholds for high-load resilience.",
        )

    # 4. Missing hardened idle TCP/UDP/half-open session timeouts
    has_ttl = bool(re.search(r"\b(session-timeout|session-ttl|tcp-halfopen-timer|timeout\s+half-closed|idle-timeout)\b", text, re.I))
    if not has_ttl:
        _add(
            "NDOS-004",
            "medium",
            "Idle TCP, UDP, and half-open session timeouts are not explicitly hardened",
            "NIST SC-5 / SC-10",
            "Tune TCP half-open (10-30s), UDP idle (30-60s), and TCP established idle timeouts to reclaim stale slots.",
        )

    # 5. Missing NAT pool oversubscription / utilization threshold alerting
    has_alert = bool(re.search(r"\b(nat-oversubscription|pool-utilization-alert|snmp-trap|syslog|siem|nat-exhaustion-log)\b", text, re.I))
    if not has_alert:
        _add(
            "NDOS-005",
            "medium",
            "NAT pool exhaustion and session-table high-watermark alerts are not forwarded to SIEM/NOC",
            "NIST AU-2 / SI-4",
            "Configure 75%/90% NAT pool utilization traps and session-drop syslog alerts to SIEM/NOC.",
        )

    penalty = sum(_PENALTY.get(f["severity"], 5) for f in findings)
    score = max(0, min(100, 100 - penalty))
    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")

    return {
        "score": score,
        "grade": _grade(score),
        "session_dos_hardened": score >= 80 and crit == 0,
        "vendor_detected": detected,
        "findings_count": len(findings),
        "critical_count": crit,
        "high_count": high,
        "findings": findings,
        "evaluated_at": now(),
    }


def render_nat_session_dos_markdown(result: dict[str, Any]) -> str:
    """Render NAT Pool & Session-Table DoS audit as Markdown."""
    lines = [
        "# Firewall NAT Pool Exhaustion, Port-Randomization & Session-Table DoS Audit",
        "",
        f"- **Score:** {result['score']}/100 (Grade **{result['grade']}**)",
        f"- **Session DoS Hardened:** {'YES' if result['session_dos_hardened'] else 'NO'}",
        f"- **Vendor Detected:** `{result['vendor_detected']}`",
        f"- **Findings:** {result['findings_count']} ({result['critical_count']} critical, {result['high_count']} high)",
        "",
        "## Findings",
        "",
    ]
    if not result["findings"]:
        lines.append("No NAT/session DoS findings detected. Meets RFC 6056 & NIST SC-5 baseline.")
    else:
        lines.append("| ID | Severity | Finding | Control | Remediation |")
        lines.append("| --- | --- | --- | --- | --- |")
        for f in result["findings"]:
            lines.append(
                f"| `{f['id']}` | {f['severity'].upper()} | {f['title']} | {f['control']} | {f['remediation']} |"
            )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/nat-pool-session-dos/audit")
async def api_nat_session_dos_audit(request: Request):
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
    res = audit_nat_pool_session_dos(cfg, vendor=body.get("vendor"))
    return JSONResponse(res)


@router.post("/network/nat-pool-session-dos/audit.md")
async def ui_nat_session_dos_audit_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_nat_pool_session_dos(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported NAT Pool & Session-Table DoS Audit ({res['score']}/100)")
    return Response(
        render_nat_session_dos_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-nat-pool-session-dos-audit.md"'},
    )
