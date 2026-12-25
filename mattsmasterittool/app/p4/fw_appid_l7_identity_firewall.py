"""NGFW Layer-7 App-ID, User-ID & Identity-Aware Micro-Perimeter Auditor.

Audits multi-vendor NGFW L7 policies (PAN-OS App-ID/User-ID, FortiGate App-Control/FSSO,
Cisco FTD AVC/ISE SGT) against NIST SP 800-207, CISA ZTMM, and DoD ZTRA.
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

COLS_APPID_IDENTITY = (
    ("score", "0-100 NGFW L7 App-ID & User-ID Identity Firewall posture score", "int"),
    ("grade", "Executive letter grade (A-F)"),
    ("l7_identity_hardened", "Whether NGFW meets NIST SP 800-207 & CISA ZTMM L7 identity baseline", "bool"),
    ("vendor_detected", "Detected NGFW vendor"),
    ("findings_count", "Total security findings detected", "int"),
    ("critical_count", "Count of critical severity findings", "int"),
    ("high_count", "Count of high severity findings", "int"),
)

_PENALTY = {"critical": 22, "high": 14, "medium": 8, "low": 4}

_VENDOR_PATTERNS = (
    ("paloalto_panos", re.compile(r"\b(application-default|user-id|app-id|source-user)\b", re.I)),
    ("fortinet_fortios", re.compile(r"\b(application-list|fsso|deep-inspection|utm-status)\b", re.I)),
    ("cisco_ftd_ise", re.compile(r"\b(sgt|security-group-tag|avc-profile|ise-pxgrid)\b", re.I)),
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


def audit_appid_l7_identity_firewall(config_text: str, *, vendor: str | None = None) -> dict[str, Any]:
    """Audit NGFW L7 App-ID, User-ID/SGT binding, and high-risk application blocking."""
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

    # 1. Port-only rules bypassing L7 App-ID (application any / service any)
    if re.search(r"\b(application\s+any.*action\s+allow|utm-status\s+disable|app-control\s+off|l7-inspection\s+disable)\b", text, re.I):
        _add(
            "APPID-001",
            "critical",
            "Port-only firewall rules permit 'application any' or disable Layer-7 App-ID classification",
            "NIST SP 800-207 / SC-7",
            "Replace port-only allow rules with explicit Layer-7 App-IDs bound to application-default ports.",
        )

    # 2. Missing User-ID / FSSO / ISE SGT identity binding on internal policies
    has_uid = bool(re.search(r"\b(user-id|source-user|fsso|sgt|security-group-tag|ise-pxgrid|ad-group)\b", text, re.I))
    if not has_uid:
        _add(
            "APPID-002",
            "high",
            "Security policies lack User-ID, FSSO, or SGT identity binding (IP-only enforcement)",
            "CISA ZTMM / NIST AC-3",
            "Integrate NGFW with IdP/AD/ISE to enforce least-privilege policies by user group and device tag.",
        )

    # 3. Missing application-default port enforcement (evasive port-hopping risk)
    has_appdef = bool(re.search(r"\b(application-default|strict-port-match|avc-strict|application-list)\b", text, re.I))
    if not has_appdef:
        _add(
            "APPID-003",
            "high",
            "L7 App-ID rules lack application-default port enforcement against evasive port-hopping",
            "NIST SC-7 / CM-7",
            "Enforce application-default service matching on all NGFW allow rules.",
        )

    # 4. Missing block policy for high-risk evasive apps (Tor, unmanaged RMM, P2P, anonymizers)
    has_evasive_block = bool(re.search(r"\b(block-tor|deny.*anonymizer|block-p2p|block-unmanaged-rmm|high-risk-apps\s+deny|risk-level\s+5\s+deny)\b", text, re.I))
    if not has_evasive_block:
        _add(
            "APPID-004",
            "high",
            "No explicit deny policy blocking high-risk evasive applications (Tor, anonymizers, P2P, rogue RMM)",
            "CISA ZTMM / NIST CM-7",
            "Create top-of-rulebase deny policies for Tor, proxy anonymizers, P2P, and unapproved remote-admin tools.",
        )

    # 5. Missing TLS decryption to enable L7 App-ID visibility inside encrypted flows
    has_decrypt = bool(re.search(r"\b(ssl-forward-proxy|deep-inspection|tls-decrypt|decryption-policy)\b", text, re.I))
    if not has_decrypt:
        _add(
            "APPID-005",
            "medium",
            "L7 App-ID policies lack TLS decryption for full visibility into encrypted SaaS and C2 traffic",
            "NIST SP 800-52r2 / SI-4",
            "Enable selective TLS forward-proxy decryption on egress zones (exempting regulated privacy categories).",
        )

    # 6. Missing App-ID/User-ID telemetry logging to SIEM
    has_log = bool(re.search(r"\b(syslog|siem|log-end\s+yes|utm-log|audit-log)\b", text, re.I))
    if not has_log:
        _add(
            "APPID-006",
            "low",
            "L7 App-ID and User-ID match events are not forwarded to centralized SIEM",
            "OMB M-21-31 / NIST AU-2",
            "Forward enriched App-ID, User-ID, and threat-verdict logs to SIEM.",
        )

    penalty = sum(_PENALTY.get(f["severity"], 5) for f in findings)
    score = max(0, min(100, 100 - penalty))
    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")

    return {
        "score": score,
        "grade": _grade(score),
        "l7_identity_hardened": score >= 80 and crit == 0,
        "vendor_detected": detected,
        "findings_count": len(findings),
        "critical_count": crit,
        "high_count": high,
        "findings": findings,
        "evaluated_at": now(),
    }


def render_appid_identity_markdown(result: dict[str, Any]) -> str:
    """Render NGFW L7 App-ID & User-ID Identity Firewall audit as Markdown."""
    lines = [
        "# NGFW Layer-7 App-ID & User-ID Identity Firewall Audit",
        "",
        f"- **Score:** {result['score']}/100 (Grade **{result['grade']}**)",
        f"- **L7 Identity Hardened:** {'YES' if result['l7_identity_hardened'] else 'NO'}",
        f"- **Vendor Detected:** `{result['vendor_detected']}`",
        f"- **Findings:** {result['findings_count']} ({result['critical_count']} critical, {result['high_count']} high)",
        "",
        "## Findings",
        "",
    ]
    if not result["findings"]:
        lines.append("No L7 App-ID/User-ID findings detected. Meets NIST SP 800-207 & CISA ZTMM baseline.")
    else:
        lines.append("| ID | Severity | Finding | Control | Remediation |")
        lines.append("| --- | --- | --- | --- | --- |")
        for f in result["findings"]:
            lines.append(
                f"| `{f['id']}` | {f['severity'].upper()} | {f['title']} | {f['control']} | {f['remediation']} |"
            )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/appid-l7-identity-firewall/audit")
async def api_appid_identity_audit(request: Request):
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
    res = audit_appid_l7_identity_firewall(cfg, vendor=body.get("vendor"))
    return JSONResponse(res)


@router.post("/network/appid-l7-identity-firewall/audit.md")
async def ui_appid_identity_audit_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_appid_l7_identity_firewall(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported NGFW L7 App-ID & User-ID Audit ({res['score']}/100)")
    return Response(
        render_appid_identity_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-appid-l7-identity-firewall-audit.md"'},
    )
