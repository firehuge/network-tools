"""Enterprise NAC, IEEE 802.1X EAP-TLS, MAB Spoofing Defense & Quarantine VLAN Auditor.

Audits Cisco ISE, Aruba ClearPass, Forescout, and FreeRADIUS switch/NAC policies
against NIST SP 800-207 and CIS Controls 1 & 13:
- NAC-001 (critical): 802.1X running in open/monitor-only mode or weak EAP-MD5/PEAP-MSCHAPv2 allowed
- NAC-002 (high): Missing EAP-TLS certificate-based machine/user authentication
- NAC-003 (high): Unprofiled MAB (MAC Authentication Bypass) granting full corporate VLAN access
- NAC-004 (medium): Missing automated quarantine / auth-fail / guest VLAN or dACL assignment
- NAC-005 (medium): Missing RADIUS CoA (RFC 5176) & RadSec (TLS) encrypted NAC transport
- NAC-006 (low): Missing SIEM forwarding for NAC authentication & quarantine events
"""
from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse


router = APIRouter()

COLS_NAC_8021X = [
    ("vendor_detected", "Detected NAC / 802.1X platform", "text"),
    ("score", "NAC 802.1X, MAB & quarantine security score (0-100)", "int"),
    ("nac_hardened", "True when score >= 85 with zero critical/high findings", "bool"),
    ("findings_total", "Total NAC / 802.1X findings", "int"),
    ("critical_count", "Critical findings count", "int"),
    ("high_count", "High findings count", "int"),
]

_SEV_PENALTY = {"critical": 30, "high": 20, "medium": 10, "low": 5}


def _detect_vendor(text: str, vendor: str = "auto") -> str:
    if vendor and vendor != "auto":
        return vendor
    low = text.lower()
    if "cisco-ise" in low or "dot1x pae authenticator" in low or "authentication closed" in low:
        return "cisco_ise"
    if "clearpass" in low or "aruba" in low:
        return "aruba_clearpass"
    if "forescout" in low:
        return "forescout_nac"
    if "freeradius" in low or "radsec" in low:
        return "freeradius"
    return "generic_nac"


def audit_nac_8021x_mab_quarantine(text: str, vendor: str = "auto") -> dict[str, Any]:
    v = _detect_vendor(text, vendor)
    low = text.lower()
    findings: list[dict[str, Any]] = []

    if re.search(r"authentication open|monitor-mode|eap-md5|mschapv2|dot1x\s+disable", low):
        findings.append({
            "id": "NAC-001",
            "severity": "critical",
            "title": "802.1X in open/monitor-only mode or weak EAP-MD5/MSCHAPv2 permitted",
            "framework": "NIST SP 800-207 / CIS Control 13",
            "remediation": "Transition access ports to closed-mode 802.1X enforcement and disable legacy EAP-MD5/MSCHAPv2.",
        })

    if not re.search(r"eap-tls|eap-teap|machine-cert|client-cert-auth", low):
        findings.append({
            "id": "NAC-002",
            "severity": "high",
            "title": "Certificate-based EAP-TLS / EAP-TEAP authentication not enforced",
            "framework": "OMB M-22-09 / IEEE 802.1X",
            "remediation": "Mandate EAP-TLS or EAP-TEAP with enterprise PKI machine and user certificates.",
        })

    if re.search(r"mab\s+corp-vlan|mab\s+permit-any", low) or not re.search(r"device-profiling|dhcp-fingerprint|mab-restricted|iot-dacl", low):
        findings.append({
            "id": "NAC-003",
            "severity": "high",
            "title": "MAB (MAC Authentication Bypass) lacks strict device profiling and micro-segmented dACL",
            "framework": "CIS Control 1 / NIST SC-7",
            "remediation": "Restrict MAB solely to profiled headless IoT/printer devices with tight per-device downloadable ACLs (dACLs) and spoof detection.",
        })

    if not re.search(r"quarantine-vlan|auth-fail\s+vlan|remediation-vlan|dacl|sgt-assign", low):
        findings.append({
            "id": "NAC-004",
            "severity": "medium",
            "title": "Automated quarantine / auth-fail VLAN or dACL enforcement missing",
            "framework": "NIST AC-3 / CISA ZTMM Device",
            "remediation": "Assign non-compliant or failed endpoints automatically to an isolated quarantine VLAN or restrictive dACL.",
        })

    if not re.search(r"radsec|radius-tls|coa\s+enable|rfc5176|dynamic-authorization", low):
        findings.append({
            "id": "NAC-005",
            "severity": "medium",
            "title": "RadSec (RADIUS over TLS) or RFC 5176 CoA dynamic quarantine missing",
            "framework": "RFC 6614 / RFC 5176 / NIST SC-8",
            "remediation": "Enable RadSec (TLS) for RADIUS transport and RFC 5176 CoA for real-time EDR/SIEM quarantine triggers.",
        })

    if not re.search(r"syslog|siem|accounting-update|nac-audit", low):
        findings.append({
            "id": "NAC-006",
            "severity": "low",
            "title": "NAC authentication and quarantine events not forwarded to SIEM",
            "framework": "NIST AU-6 / CIS Control 8",
            "remediation": "Stream 802.1X/MAB pass/fail, profiling anomalies, and CoA quarantine events to centralized SIEM.",
        })

    score = max(0, 100 - sum(_SEV_PENALTY[f["severity"]] for f in findings))
    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    return {
        "vendor_detected": v,
        "score": score,
        "nac_hardened": score >= 85 and crit == 0 and high == 0,
        "findings_total": len(findings),
        "critical_count": crit,
        "high_count": high,
        "findings": findings,
    }


def render_nac_8021x_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Enterprise NAC, 802.1X EAP-TLS & Quarantine Security Audit",
        f"- **Platform:** `{res['vendor_detected']}`",
        f"- **Score:** `{res['score']}/100` (Hardened: `{res['nac_hardened']}`)",
        f"- **Findings:** `{res['findings_total']}` (Critical: `{res['critical_count']}`, High: `{res['high_count']}`)",
        "",
    ]
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] {f['id']}** — {f['title']} (*{f['framework']}*): {f['remediation']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/nac-8021x-mab-quarantine/audit")
async def api_audit_nac_8021x(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_nac_8021x_mab_quarantine(str(body.get("config_text", "")), str(body.get("vendor", "auto")))
    return JSONResponse(res)


@router.post("/network/nac-8021x-mab-quarantine/audit.md")
async def ui_audit_nac_8021x_md(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_nac_8021x_mab_quarantine(str(body.get("config_text", "")), str(body.get("vendor", "auto")))
    return PlainTextResponse(render_nac_8021x_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
