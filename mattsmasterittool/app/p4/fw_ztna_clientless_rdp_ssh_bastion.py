"""Clientless ZTNA, Browser-Isolated RDP/SSH Bastion & Privileged Session Recording Auditor.

Audits Cloudflare Access, Zscaler ZPA Browser Access, Teleport/AWS SSM, and
CyberArk/Guacamole bastions against NIST SP 800-207, CISA ZTMM, and FedRAMP AC-17:
- ZTNA-001 (critical): Direct public RDP (3389) / SSH (22) exposure or unauthenticated bastion bypass
- ZTNA-002 (high): Missing phishing-resistant MFA (FIDO2/WebAuthn/PIV) & short-lived cert auth
- ZTNA-003 (high): Missing full privileged session recording (SSH/RDP audit replay)
- ZTNA-004 (medium): Missing clipboard / file-transfer / print DLP restrictions on browser sessions
- ZTNA-005 (medium): Missing per-session idle timeout & device-posture check
- ZTNA-006 (low): Missing SIEM audit-log forwarding for ZTNA bastion sessions
"""
from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse


router = APIRouter()

COLS_ZTNA_BASTION = [
    ("vendor_detected", "Detected ZTNA or privileged bastion platform", "text"),
    ("score", "Clientless ZTNA & bastion hardening score (0-100)", "int"),
    ("ztna_bastion_hardened", "True when score >= 85 with zero critical/high findings", "bool"),
    ("findings_total", "Total clientless ZTNA / bastion findings", "int"),
    ("critical_count", "Critical findings count", "int"),
    ("high_count", "High findings count", "int"),
]

_SEV_PENALTY = {"critical": 30, "high": 20, "medium": 10, "low": 5}


def _detect_vendor(text: str, vendor: str = "auto") -> str:
    if vendor and vendor != "auto":
        return vendor
    low = text.lower()
    if "cloudflare" in low or "cloudflared" in low:
        return "cloudflare_access"
    if "zscaler" in low or "zpa" in low:
        return "zscaler_zpa"
    if "teleport" in low or "tsh" in low or "aws-ssm" in low:
        return "teleport_ssm"
    if "cyberark" in low or "guacamole" in low or "psm" in low:
        return "cyberark_guacamole"
    return "generic_ztna_bastion"


def audit_ztna_clientless_rdp_ssh_bastion(text: str, vendor: str = "auto") -> dict[str, Any]:
    v = _detect_vendor(text, vendor)
    low = text.lower()
    findings: list[dict[str, Any]] = []

    if re.search(r"0\.0\.0\.0/0\s+(?:rdp|ssh|3389|22)|public-rdp\s+enable|bypass-auth|allow-anonymous", low):
        findings.append({
            "id": "ZTNA-001",
            "severity": "critical",
            "title": "Public RDP/SSH exposure or unauthenticated bastion bypass enabled",
            "framework": "NIST SP 800-207 / FedRAMP AC-17",
            "remediation": "Eliminate direct internet RDP/SSH listeners and require authenticated ZTNA broker mediation for all administrative access.",
        })

    if not re.search(r"webauthn|fido2|piv|cac|short-lived-cert|ephemeral-cert|hardware-key|mfa-required", low):
        findings.append({
            "id": "ZTNA-002",
            "severity": "high",
            "title": "Phishing-resistant MFA (FIDO2/PIV) or short-lived SSH/RDP certificates not enforced",
            "framework": "OMB M-22-09 / CISA ZTMM Identity",
            "remediation": "Mandate FIDO2/WebAuthn or PIV/CAC authentication with short-lived per-session certificates instead of static SSH keys or passwords.",
        })

    if not re.search(r"session-record|record-session|audit-replay|keystroke-log|video-record", low):
        findings.append({
            "id": "ZTNA-003",
            "severity": "high",
            "title": "Privileged SSH/RDP session recording not enabled",
            "framework": "FedRAMP AU-2 / PCI-DSS 4.0 Req 10.2",
            "remediation": "Enable tamper-evident SSH terminal and RDP graphical session recording with immutable archival storage.",
        })

    if not re.search(r"disable-clipboard|clipboard\s+deny|file-transfer\s+deny|disable-drive-redirection|dlp-block", low):
        findings.append({
            "id": "ZTNA-004",
            "severity": "medium",
            "title": "Browser-isolated clipboard or file-transfer DLP controls not configured",
            "framework": "NIST SC-7 / CISA ZTMM Data",
            "remediation": "Disable unapproved clipboard copy/paste, drive redirection, and file upload/download inside clientless RDP/SSH sessions.",
        })

    if not re.search(r"idle-timeout|max-session-duration|device-posture|edr-check|compliant-device", low):
        findings.append({
            "id": "ZTNA-005",
            "severity": "medium",
            "title": "Session idle timeout or endpoint device-posture check missing",
            "framework": "NIST AC-12 / SP 800-207",
            "remediation": "Enforce strict idle/max session timeouts (15m idle / 8h max) and continuous EDR device-posture verification.",
        })

    if not re.search(r"syslog|siem|audit-stream|log-forward|splunk|sentinel", low):
        findings.append({
            "id": "ZTNA-006",
            "severity": "low",
            "title": "ZTNA bastion audit logs not forwarded to SIEM",
            "framework": "NIST AU-6 / FedRAMP AU-12",
            "remediation": "Stream ZTNA broker authentication, authorization, and session-metadata events to centralized SIEM.",
        })

    score = max(0, 100 - sum(_SEV_PENALTY[f["severity"]] for f in findings))
    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    return {
        "vendor_detected": v,
        "score": score,
        "ztna_bastion_hardened": score >= 85 and crit == 0 and high == 0,
        "findings_total": len(findings),
        "critical_count": crit,
        "high_count": high,
        "findings": findings,
    }


def render_ztna_bastion_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Clientless ZTNA & Privileged RDP/SSH Bastion Audit",
        f"- **Platform:** `{res['vendor_detected']}`",
        f"- **Score:** `{res['score']}/100` (Hardened: `{res['ztna_bastion_hardened']}`)",
        f"- **Findings:** `{res['findings_total']}` (Critical: `{res['critical_count']}`, High: `{res['high_count']}`)",
        "",
    ]
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] {f['id']}** — {f['title']} (*{f['framework']}*): {f['remediation']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ztna-clientless-rdp-ssh-bastion/audit")
async def api_audit_ztna_bastion(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_ztna_clientless_rdp_ssh_bastion(str(body.get("config_text", "")), str(body.get("vendor", "auto")))
    return JSONResponse(res)


@router.post("/network/ztna-clientless-rdp-ssh-bastion/audit.md")
async def ui_audit_ztna_bastion_md(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_ztna_clientless_rdp_ssh_bastion(str(body.get("config_text", "")), str(body.get("vendor", "auto")))
    return PlainTextResponse(render_ztna_bastion_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
