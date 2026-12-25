"""IoT, BMS & Medical-Device Network Profiling, Quarantine & NAC Auditor (NIST SP 800-213).

Audits Cisco ISE, Aruba ClearPass, Forescout, FortiNAC, Palo Alto IoT Security, and
campus/hospital/enterprise firewall & switch configurations:
- Automated IoT device profiling with MAC-spoofing defense (MAB restricted to profiled/quarantine VLANs).
- Dedicated IoT/BMS/IoMT VLAN segmentation with strict east-west lateral-movement isolation.
- Egress allowlisting blocking unrestricted internet access from headless IoT subnets.
- Dynamic RADIUS CoA / quarantine containment for rogue or anomalous IoT endpoints.
- Passive IoT asset/firmware telemetry (SPAN, NetFlow, IoT Security sensor).
- NAC profiling, CoA quarantine, and IoT firewall alert forwarding to SIEM.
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

COLS_IOT_NAC_PROFILING = (
    ("vendor", "Detected or specified NAC / IoT security platform"),
    ("iot_nac_score", "NIST SP 800-213 IoT profiling & NAC security score (0-100)", "int"),
    ("iot_nac_grade", "IoT & NAC security letter grade (A-F)"),
    ("nist_800_213_ready", "Whether IoT/NAC posture meets NIST SP 800-213 & CISA ZTMM baseline", "bool"),
    ("checks", "Per-control IoT profiling & NAC security check outcomes", "list"),
    ("recommendations", "Prioritized IoT segmentation & NAC hardening actions", "list"),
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
    if any(k in low for k in ("cisco ise", "device-sensor", "mab", "dacl")):
        return "cisco_ise"
    if any(k in low for k in ("clearpass", "aruba", "cppm")):
        return "aruba_clearpass"
    if any(k in low for k in ("fortinac", "fortios", "iot-detection")):
        return "fortinet_fortinac"
    if any(k in low for k in ("paloalto", "iot-security", "set rulebase")):
        return "paloalto_iot"
    if any(k in low for k in ("forescout", "armis", "claroty")):
        return "iot_nac_sensor"
    return "generic"


def audit_iot_nac_profiling(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit IoT/BMS/IoMT device profiling, VLAN isolation, and NAC quarantine posture."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty IoT / NAC configuration text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    mab_unrestricted = bool(re.search(r"\b(?:mab\s+allow-corp|mab\s+permit-any|unprofiled-allow-all)\b", low))
    device_profiling = (
        bool(
            re.search(
                r"\b(?:device-sensor|profiling\s+enable|dhcp-probe|lldp-probe|http-probe|iot-profiling|clearpass-profiler|endpoint-profile)\b",
                low,
            )
        )
        and not mab_unrestricted
    )

    flat_iot_corp = bool(
        re.search(r"\b(?:from\s+iot\s+to\s+(?:corp|trust|ad|dc|any)\s+.*action\s+(?:allow|permit)|iot-to-corp-any)\b", low)
    )
    iot_segmented = (
        bool(
            re.search(
                r"\b(?:iot-vlan|iomt-vlan|bms-vlan|zone\s+iot|private-vlan|pvlan|deny\s+.*iot\s+.*corp|dacl-iot|sgt-iot)\b",
                low,
            )
        )
        and not flat_iot_corp
    )

    open_egress = bool(
        re.search(r"\b(?:from\s+iot\s+to\s+untrust\s+.*destination\s+any\s+.*action\s+(?:allow|permit)|iot-internet-any)\b", low)
    )
    egress_allowlist = (
        bool(
            re.search(
                r"\b(?:iot-egress-allowlist|edl-iot|fqdn-allowlist|deny\s+.*iot\s+.*untrust|restrict-egress|url-filtering\s+iot)\b",
                low,
            )
        )
        and not open_egress
    )

    coa_quarantine = bool(
        re.search(
            r"\b(?:coa\b|change-of-authorization|quarantine-vlan|remediation-vlan|dynamic-quarantine|nac-containment)\b",
            low,
        )
    )

    passive_telemetry = bool(
        re.search(
            r"\b(?:iot-security|span|rspan|netflow|ipfix|passive-discovery|armis|claroty|forescout|device-id)\b",
            low,
        )
    )

    siem_logging = bool(
        re.search(r"\b(?:syslog|siem|log-setting|radius-accounting|audit-log)\b", low)
    )

    checks: list[dict[str, Any]] = [
        {
            "check": "automated_iot_profiling_and_mab_guard",
            "status": "pass" if device_profiling else "fail",
            "detail": (
                "Automated IoT device profiling (DHCP/LLDP/HTTP probes) active without unrestricted MAB"
                if device_profiling
                else "Automated IoT profiling missing or unrestricted MAB bypass detected"
            ),
        },
        {
            "check": "iot_vlan_segmentation_and_east_west_deny",
            "status": "pass" if iot_segmented else "fail",
            "detail": (
                "Dedicated IoT/BMS/IoMT VLAN/zone/PVLAN segmentation blocks lateral movement to corporate assets"
                if iot_segmented
                else "Flat IoT-to-corporate access detected or dedicated IoT VLAN/SGT isolation missing"
            ),
        },
        {
            "check": "iot_egress_allowlist_enforced",
            "status": "pass" if egress_allowlist else "fail",
            "detail": (
                "Strict egress allowlist restricts headless IoT outbound connections"
                if egress_allowlist
                else "Unrestricted IoT internet egress detected or FQDN/EDL allowlist missing"
            ),
        },
        {
            "check": "dynamic_coa_quarantine_containment",
            "status": "pass" if coa_quarantine else "warn",
            "detail": (
                "RADIUS CoA / dynamic quarantine VLAN containment configured for rogue or anomalous IoT devices"
                if coa_quarantine
                else "Dynamic RADIUS CoA / quarantine VLAN containment not detected"
            ),
        },
        {
            "check": "passive_iot_asset_and_firmware_telemetry",
            "status": "pass" if passive_telemetry else "warn",
            "detail": (
                "Passive IoT asset discovery & vulnerability telemetry (SPAN/NetFlow/IoT sensor) enabled"
                if passive_telemetry
                else "Passive IoT asset/firmware discovery telemetry not detected"
            ),
        },
        {
            "check": "nac_and_iot_siem_logging",
            "status": "pass" if siem_logging else "warn",
            "detail": (
                "NAC profiling, CoA quarantine, and IoT policy events forwarded to SIEM"
                if siem_logging
                else "NAC/IoT SIEM logging not detected"
            ),
        },
    ]

    weights = {
        "automated_iot_profiling_and_mab_guard": (25, "Enable multi-attribute IoT profiling (DHCP/LLDP/HTTP) and confine unprofiled MAB ports to a quarantine VLAN (NIST SP 800-213)."),
        "iot_vlan_segmentation_and_east_west_deny": (25, "Place IoT/BMS/medical devices into dedicated VLANs/PVLANs/SGTs with explicit deny rules to corporate and Active Directory subnets."),
        "iot_egress_allowlist_enforced": (20, "Replace open internet egress on IoT VLANs with strict FQDN/EDL allowlists for vendor cloud/update endpoints only."),
        "dynamic_coa_quarantine_containment": (15, "Configure RADIUS CoA dynamic quarantine so spoofed MACs or anomalous IoT hosts are auto-isolated."),
        "passive_iot_asset_and_firmware_telemetry": (10, "Feed SPAN/NetFlow/IoT-sensor telemetry for continuous unmanaged device and CVE inventory."),
        "nac_and_iot_siem_logging": (5, "Forward NAC profiling, RADIUS accounting, and IoT firewall logs to SIEM."),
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
        "iot_nac_score": score,
        "iot_nac_grade": _grade(score),
        "nist_800_213_ready": device_profiling and iot_segmented and egress_allowlist and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_iot_nac_profiling_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# IoT, BMS & Medical-Device Profiling & NAC Security Audit (NIST SP 800-213)",
        "",
        f"- **Platform:** `{res['vendor']}` | **IoT/NAC Score:** **{res['iot_nac_score']} / 100 ({res['iot_nac_grade']})**",
        f"- **NIST SP 800-213 Ready:** `{'YES' if res['nist_800_213_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/iot-nac-profiling/audit")
async def api_network_iot_nac_profiling_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_iot_nac_profiling(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/iot-nac-profiling/audit.md")
async def ui_network_iot_nac_profiling_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_iot_nac_profiling(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported IoT/NAC profiling security audit ({res['vendor']}, {res['iot_nac_score']}/100)")
    return Response(
        render_iot_nac_profiling_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-iot-nac-profiling-audit.md"'},
    )
