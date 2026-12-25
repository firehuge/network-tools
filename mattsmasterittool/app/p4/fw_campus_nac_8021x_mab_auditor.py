"""Campus Switch 802.1X NAC, MAB Quarantine & L2 Security Auditor.

Audits campus access/distribution switch profiles against NIST AC-17 and
CIS Network Switch Benchmarks for:
- Missing 802.1X closed-mode port authentication
- Missing MAB (MAC Authentication Bypass) device profiling & quarantine VLAN
- Disabled DHCP Snooping + Dynamic ARP Inspection (DAI)
- Missing port-security MAC limits, BPDU Guard, or shutdown of unused access ports.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_CAMPUS_NAC = [
    ("switches_evaluated", "Total campus switch/IDF profiles audited", "int"),
    ("nac_score", "Campus L2/802.1X NAC security score (0-100)", "int"),
    ("missing_dot1x_closed", "Switches lacking 802.1X closed-mode enforcement", "int"),
    ("missing_dhcp_dai", "Switches without DHCP Snooping & Dynamic ARP Inspection", "int"),
    ("unshut_unused_ports", "Switches with unused access ports left administratively up", "int"),
    ("nac_compliant", "True when score >= 85 and zero missing 802.1X/DAI criticals", "bool"),
]


def audit_campus_nac_switches(switches: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = list(switches or [])
    findings: list[dict[str, Any]] = []
    no_1x = 0
    no_dai = 0
    unshut = 0
    penalties = 0

    for sw in items:
        name = str(sw.get("name", "unnamed-switch"))
        dot1x = bool(sw.get("dot1x_closed_mode", False))
        mab_q = bool(sw.get("mab_profiling_quarantine", False))
        dai = bool(sw.get("dhcp_snooping_dai", False))
        psec = bool(sw.get("port_security_mac_limit", False))
        bpdu = bool(sw.get("bpdu_guard_enabled", False))
        shut = bool(sw.get("unused_ports_shutdown", False))

        issues: list[str] = []
        sev = "low"

        if not dot1x:
            no_1x += 1
            penalties += 30
            sev = "critical"
            issues.append("802.1X closed-mode port authentication not enforced")
        if not dai:
            no_dai += 1
            penalties += 20
            if sev != "critical":
                sev = "high"
            issues.append("DHCP Snooping & Dynamic ARP Inspection (DAI) disabled")
        if not mab_q:
            penalties += 15
            if sev == "low":
                sev = "high"
            issues.append("MAB fallback lacks device profiling & quarantine VLAN")
        if not psec or not bpdu:
            penalties += 15
            if sev == "low":
                sev = "medium"
            issues.append("Port-security MAC limit or STP BPDU Guard disabled")
        if not shut:
            unshut += 1
            penalties += 10
            issues.append("Unused physical access ports not administratively shut down")

        if issues:
            findings.append({"switch": name, "severity": sev, "issues": issues})

    score = max(0, 100 - min(100, penalties)) if items else 100
    return {
        "switches_evaluated": len(items),
        "nac_score": score,
        "missing_dot1x_closed": no_1x,
        "missing_dhcp_dai": no_dai,
        "unshut_unused_ports": unshut,
        "nac_compliant": score >= 85 and no_1x == 0 and no_dai == 0,
        "findings": findings,
    }


def render_campus_nac_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Campus Switch 802.1X NAC & L2 Security Audit",
        f"- **Switches Audited:** `{res['switches_evaluated']}` | **NAC Score:** `{res['nac_score']}/100` (Compliant: `{res['nac_compliant']}`)",
        f"- **Missing 802.1X Closed-Mode:** `{res['missing_dot1x_closed']}` | **Missing DHCP/DAI:** `{res['missing_dhcp_dai']}` | **Unshut Ports:** `{res['unshut_unused_ports']}`",
        "",
    ]
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] `{f['switch']}`**: {'; '.join(f['issues'])}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/campus-nac-8021x-mab/audit")
async def api_audit_campus_nac(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_campus_nac_switches(body.get("switches"))
    return JSONResponse(res)


@router.post("/network/campus-nac-8021x-mab/audit.md")
async def ui_audit_campus_nac_md(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_campus_nac_switches(body.get("switches"))
    return PlainTextResponse(render_campus_nac_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
