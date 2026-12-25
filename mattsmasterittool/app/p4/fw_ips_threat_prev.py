"""NGFW IDS/IPS, Threat-Prevention & C2 Sinkhole Posture Auditor (NIST SI-3/SI-4 / PCI-DSS 4.0).

Audits inline intrusion-prevention and threat-prevention profiles across Palo Alto PAN-OS
Threat Prevention, FortiGate IPS, Cisco Firepower/Snort 3, Suricata, and Check Point IPS:
- Inline prevention mode on Critical/High CVEs (reset-both/drop/block, flagging alert/detect-only).
- Anti-Spyware / C2 outbound blocking & DNS sinkhole configured.
- Inline Antivirus / Sandbox / WildFire file inspection across web/mail/file protocols.
- Automated threat-signature / dynamic content updates (hourly/daily, not disabled/manual).
- Forensic alert logging & packet capture (pcap) on Critical/High IPS events to SIEM.
- No blanket IPS bypass/exemption rules undermining perimeter inspection.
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

COLS_IPS_THREAT_PREV = (
    ("vendor", "Detected or specified NGFW / IPS vendor"),
    ("ips_score", "NIST SI-3/SI-4 & PCI-DSS 4.0 IPS threat-prevention score (0-100)", "int"),
    ("ips_grade", "IPS threat-prevention letter grade (A-F)"),
    ("inline_prevention_ready", "Whether IPS profile meets inline prevention & C2 blocking baseline", "bool"),
    ("checks", "Per-control IPS & threat-prevention check outcomes", "list"),
    ("recommendations", "Prioritized IPS & threat-prevention hardening actions", "list"),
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
    if any(k in low for k in ("profiles vulnerability", "profiles spyware", "wildfire", "pan-os", "reset-both")):
        return "panos"
    if any(k in low for k in ("config ips sensor", "fortiguard", "fortigate")):
        return "fortigate"
    if any(k in low for k in ("snort", "firepower", "ftd", "intrusion-policy")):
        return "cisco_ftd"
    if any(k in low for k in ("suricata", "af-packet", "ips-mode")):
        return "suricata"
    if any(k in low for k in ("checkpoint", "threat-prevention-blade")):
        return "checkpoint"
    return "generic"


def audit_ips_threat_prev(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit NGFW IDS/IPS, threat-prevention & C2 sinkhole config against NIST SI-3/SI-4 & PCI-DSS 4.0."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty NGFW IPS / threat-prevention configuration text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    alert_only = bool(
        re.search(r"\b(?:ids[-_ ]?only|detect[-_ ]?only|action\s+alert\s+only|mode\s*[:=]\s*(?:ids|detect|monitor))\b", low)
    )
    inline_block = (
        bool(
            re.search(
                r"\b(?:reset-both|action\s+(?:drop|block|reset-both|block-ip|quarantine)|inline[-_ ]?ips|ips[-_ ]?mode\s+inline|prevent)\b",
                low,
            )
        )
        and not alert_only
    )

    c2_sinkhole = bool(
        re.search(
            r"\b(?:sinkhole|dns-sinkhole|anti-spyware|profiles\s+spyware|botnet[-_ ]?block|c2[-_ ]?block|command-and-control)\b",
            low,
        )
    )

    av_sandbox = bool(
        re.search(
            r"\b(?:wildfire|antivirus|profiles\s+virus|fortisandbox|malware[-_ ]?policy|sandbox|file-blocking)\b",
            low,
        )
    )

    auto_updates = bool(
        re.search(
            r"\b(?:update-schedule\s+threats|dynamic-update|autoupdate|scheduled-update|fortiguard\s+auto|oinkmaster|suricata-update|hourly|daily)\b",
            low,
        )
    ) and not bool(re.search(r"\b(?:auto[-_ ]?update\s+(?:disable|off|none)|updates\s+disabled)\b", low))

    forensic_pcap = bool(
        re.search(
            r"\b(?:packet-capture\s+(?:single-packet|extended-capture|enable)|pcap\s+(?:on|true|enable)|log-forwarding|syslog|siem|eve-log)\b",
            low,
        )
    )

    blanket_bypass = bool(
        re.search(r"\b(?:ips[-_ ]?bypass\s+all|disable[-_ ]?ips\s+any|threat[-_ ]?exempt\s+any|pass\s+ip\s+any\s+any)\b", low)
    )
    no_bypass = not blanket_bypass

    checks: list[dict[str, Any]] = [
        {
            "check": "inline_ips_prevention_active",
            "status": "pass" if inline_block else "fail",
            "detail": (
                "Inline IPS blocking (reset-both/drop/block) enabled for Critical/High threats"
                if inline_block
                else "IPS is in detect/alert-only mode or lacks active drop/reset-both prevention"
            ),
        },
        {
            "check": "anti_spyware_and_c2_dns_sinkhole",
            "status": "pass" if c2_sinkhole else "fail",
            "detail": (
                "Anti-Spyware / C2 outbound blocking and DNS sinkhole configured"
                if c2_sinkhole
                else "Anti-Spyware / C2 DNS sinkhole blocking not detected"
            ),
        },
        {
            "check": "inline_antivirus_and_sandbox_inspection",
            "status": "pass" if av_sandbox else "warn",
            "detail": (
                "Inline Antivirus / WildFire / Sandbox malware inspection enabled"
                if av_sandbox
                else "Inline Antivirus / Sandbox / WildFire malware inspection not detected"
            ),
        },
        {
            "check": "automated_threat_signature_updates",
            "status": "pass" if auto_updates else "warn",
            "detail": (
                "Automated hourly/daily threat-signature & dynamic content updates configured"
                if auto_updates
                else "Automated threat-signature update schedule missing or disabled"
            ),
        },
        {
            "check": "forensic_pcap_and_siem_alert_logging",
            "status": "pass" if forensic_pcap else "warn",
            "detail": (
                "IPS packet capture (pcap) and SIEM threat-log forwarding enabled"
                if forensic_pcap
                else "IPS forensic packet capture (pcap) or SIEM alert forwarding not detected"
            ),
        },
        {
            "check": "no_blanket_ips_bypass_exemptions",
            "status": "pass" if no_bypass else "fail",
            "detail": (
                "No blanket IPS bypass or global threat-exemption rules detected"
                if no_bypass
                else "Blanket IPS bypass / global threat-exemption rule detected"
            ),
        },
    ]

    weights = {
        "inline_ips_prevention_active": (25, "Switch Critical and High CVE signatures from alert-only to inline drop/reset-both prevention (NIST SI-4 / PCI-DSS 4.0)."),
        "anti_spyware_and_c2_dns_sinkhole": (20, "Enable Anti-Spyware C2 blocking and DNS sinkholing to contain infected endpoints immediately."),
        "no_blanket_ips_bypass_exemptions": (15, "Remove blanket IPS bypass or global threat-exemption rules; scope exceptions to specific CVE IDs and hosts."),
        "inline_antivirus_and_sandbox_inspection": (15, "Enable inline Antivirus and cloud/on-prem Sandbox (WildFire/FortiSandbox) inspection across web and file protocols."),
        "automated_threat_signature_updates": (15, "Schedule automated hourly or daily threat-signature downloads and installs."),
        "forensic_pcap_and_siem_alert_logging": (10, "Enable single/extended packet capture on Critical/High IPS triggers and forward threat logs to SIEM."),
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
        "ips_score": score,
        "ips_grade": _grade(score),
        "inline_prevention_ready": inline_block and c2_sinkhole and no_bypass and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_ips_threat_prev_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# NGFW IDS/IPS & Threat-Prevention Posture Audit (NIST SI-3/SI-4 / PCI-DSS 4.0)",
        "",
        f"- **Vendor:** `{res['vendor']}` | **IPS Score:** **{res['ips_score']} / 100 ({res['ips_grade']})**",
        f"- **Inline Prevention Ready:** `{'YES' if res['inline_prevention_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/ips-threat-prev/audit")
async def api_network_ips_threat_prev_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_ips_threat_prev(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/ips-threat-prev/audit.md")
async def ui_network_ips_threat_prev_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_ips_threat_prev(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported NGFW IPS & threat-prevention audit ({res['vendor']}, {res['ips_score']}/100)")
    return Response(
        render_ips_threat_prev_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-ips-threat-prev-audit.md"'},
    )
