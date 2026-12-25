"""OT / ICS / SCADA Purdue-Model & IEC 62443-3-3 Firewall Segmentation Auditor (NIST SP 800-82r3).

Audits industrial and critical-infrastructure firewall segmentation across Palo Alto (Industrial App-ID),
FortiGate (OT Security Service), Cisco (FTD/IOS-XE IE), pfSense, and generic enterprise firewalls:
- IT/OT Level 3.5 DMZ conduit enforcement (no direct Enterprise/IT -> PLC/SCADA bypass).
- Zero direct outbound internet access from OT/ICS/SCADA zones (Purdue Levels 0-3).
- Industrial protocol DPI / allow-listing (Modbus, DNP3, OPC-UA, EtherNet/IP, BACnet, S7comm, IEC-104).
- Bastion / jump-host / PAM / data-diode mediated remote OT maintenance access.
- Explicit default-deny inter-zone rules between Purdue levels.
- OT anomaly & SIEM / ICS IDS (Dragos, Claroty, Nozomi, Zeek, syslog) forwarding.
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

COLS_OT_ICS_PURDUE = (
    ("vendor", "Detected or specified firewall vendor"),
    ("ot_purdue_score", "NIST SP 800-82r3 & IEC 62443-3-3 OT segmentation score (0-100)", "int"),
    ("ot_purdue_grade", "OT/ICS segmentation letter grade (A-F)"),
    ("iec62443_ready", "Whether the OT firewall meets IEC 62443-3-3 & NIST 800-82r3 baseline", "bool"),
    ("checks", "Per-control Purdue-model & IEC 62443 check outcomes", "list"),
    ("recommendations", "Prioritized OT/ICS firewall hardening actions", "list"),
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
    if "set rulebase security" in low or "application modbus" in low or "pan-os" in low:
        return "panos"
    if "config firewall policy" in low or "industrial-db" in low or "fortigate" in low:
        return "fortigate"
    if "access-list" in low or "zone-pair security" in low or "object-group" in low:
        return "cisco"
    if "pass in quick" in low or "block log" in low or "pfsense" in low:
        return "pfsense"
    return "generic"


def audit_ot_ics_purdue(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit OT/ICS/SCADA firewall segmentation against NIST SP 800-82r3 & IEC 62443-3-3."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty OT/ICS firewall configuration text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    has_dmz = bool(re.search(r"\b(?:ot[-_]?dmz|ics[-_]?dmz|idmz|level[-_]?3\.?5|purdue[-_]?3\.?5|conduit)\b", low))
    direct_it_ot = bool(
        re.search(
            r"\b(?:from|srcintf|source[-_]?zone)\s+(?:corp|enterprise|it[-_]?lan|level[-_]?4)[^\n]{0,90}\b(?:to|dstintf|dest[-_]?zone)\s+(?:ot|ics|scada|plc|level[-_]?1|level[-_]?2)\b",
            low,
        )
    ) and not bool(re.search(r"\b(?:action\s+deny|deny\s+ip|block\s+log)\b", low))
    dmz_ok = has_dmz and not direct_it_ot

    ot_to_internet = bool(
        re.search(
            r"\b(?:from|srcintf|source[-_]?zone)\s+(?:ot|ics|scada|plc|level[-_]?[0-3])[^\n]{0,90}\b(?:to|dstintf|dest[-_]?zone)\s+(?:untrust|internet|wan|external)\b[^\n]{0,60}\b(?:allow|accept|permit|pass)\b",
            low,
        )
    )
    no_ot_inet = not ot_to_internet

    ics_dpi = bool(
        re.search(
            r"\b(?:modbus|dnp3|opc[-_]?ua|ethernet[-_]?ip|bacnet|s7comm|iec[-_]?104|cip|profinet|502|20000|44818|47808|4840|2404)\b",
            low,
        )
    )

    jump_diode = bool(
        re.search(
            r"\b(?:jump[-_]?host|bastion|pam|cyberark|beyondtrust|data[-_]?diode|unidirectional|ot[-_]?jump)\b",
            low,
        )
    )

    default_deny = bool(
        re.search(
            r"\b(?:default[-_]?deny|deny[-_]?all|interzone[-_]?default\s+action\s+deny|action\s+deny|block\s+drop\s+all|deny\s+ip\s+any\s+any\s+log)\b",
            low,
        )
    )

    ot_siem = bool(
        re.search(
            r"\b(?:log[-_]?setting|logtraffic\s+all|syslog|siem|nozomi|claroty|dragos|zeek|ot[-_]?ids|mirror|span)\b",
            low,
        )
    )

    checks: list[dict[str, Any]] = [
        {
            "check": "it_ot_dmz_enforced",
            "status": "pass" if dmz_ok else "fail",
            "detail": (
                "Purdue Level 3.5 IT/OT DMZ conduit enforced with no direct Enterprise-to-PLC bypass"
                if dmz_ok
                else "Missing Level 3.5 IT/OT DMZ conduit or direct Enterprise-to-OT/PLC rule detected"
            ),
        },
        {
            "check": "no_ot_internet_egress",
            "status": "pass" if no_ot_inet else "fail",
            "detail": (
                "No direct outbound internet access permitted from OT/ICS/SCADA zones"
                if no_ot_inet
                else "Direct outbound internet/WAN access from OT/ICS zone detected (NIST 800-82r3 violation)"
            ),
        },
        {
            "check": "ics_protocol_dpi_allowlist",
            "status": "pass" if ics_dpi else "warn",
            "detail": (
                "Explicit industrial protocol DPI / port allow-listing (Modbus/DNP3/OPC-UA/BACnet/etc.) detected"
                if ics_dpi
                else "No explicit ICS/SCADA protocol DPI or industrial port allow-list detected"
            ),
        },
        {
            "check": "jump_host_or_unidirectional_access",
            "status": "pass" if jump_diode else "warn",
            "detail": (
                "Bastion/jump-host, PAM, or unidirectional data-diode mediated OT access configured"
                if jump_diode
                else "No jump-host, PAM bastion, or unidirectional gateway control detected for OT remote access"
            ),
        },
        {
            "check": "ot_default_deny_enforced",
            "status": "pass" if default_deny else "fail",
            "detail": (
                "Explicit default-deny rule enforced between Purdue security zones"
                if default_deny
                else "Explicit inter-zone default-deny policy not detected"
            ),
        },
        {
            "check": "ot_anomaly_siem_logging",
            "status": "pass" if ot_siem else "warn",
            "detail": (
                "OT firewall logs / ICS anomaly telemetry forwarded to SIEM or OT IDS sensor"
                if ot_siem
                else "No SIEM syslog forwarding or OT IDS (Dragos/Claroty/Nozomi/Zeek) telemetry detected"
            ),
        },
    ]

    weights = {
        "it_ot_dmz_enforced": (25, "Terminate all IT-to-OT traffic in a Purdue Level 3.5 IDMZ conduit; remove direct Level 4 -> Level 1/2 rules (IEC 62443-3-3)."),
        "no_ot_internet_egress": (25, "Block all direct outbound internet/WAN egress from OT/ICS/SCADA zones (NIST SP 800-82r3)."),
        "ics_protocol_dpi_allowlist": (20, "Enforce deep-packet inspection and explicit allow-lists for Modbus, DNP3, OPC-UA, BACnet, and EtherNet/IP."),
        "jump_host_or_unidirectional_access": (15, "Require MFA-gated jump-host/PAM bastions or unidirectional data diodes for all remote OT maintenance."),
        "ot_default_deny_enforced": (10, "Configure explicit inter-zone default-deny rules with logging between every Purdue level."),
        "ot_anomaly_siem_logging": (5, "Forward all OT boundary logs and passive SPAN telemetry to SIEM and OT IDS sensors."),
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
        "ot_purdue_score": score,
        "ot_purdue_grade": _grade(score),
        "iec62443_ready": dmz_ok and no_ot_inet and default_deny and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_ot_ics_purdue_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# OT / ICS Purdue-Model & IEC 62443-3-3 Firewall Segmentation Audit (NIST SP 800-82r3)",
        "",
        f"- **Vendor:** `{res['vendor']}` | **OT Segmentation Score:** **{res['ot_purdue_score']} / 100 ({res['ot_purdue_grade']})**",
        f"- **IEC 62443-3-3 / NIST 800-82r3 Ready:** `{'YES' if res['iec62443_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/ot-ics-purdue/audit")
async def api_network_ot_ics_purdue_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_ot_ics_purdue(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/ot-ics-purdue/audit.md")
async def ui_network_ot_ics_purdue_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_ot_ics_purdue(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported OT/ICS Purdue-Model audit ({res['vendor']}, {res['ot_purdue_score']}/100)")
    return Response(
        render_ot_ics_purdue_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-ot-ics-purdue-audit.md"'},
    )
