"""Campus 802.1X / EAP-TLS NAC & Dynamic Quarantine VLAN Enforcement Auditor.

Evaluates wired and wireless campus access layers for mandatory 802.1X EAP-TLS
certificate auth, RADIUS CoA dynamic quarantine on failed EDR posture,
DHCP snooping + DAI anti-spoofing, shut unused wall ports, and SIEM NAC logs.
Aligned with NIST SP 800-207 (Zero Trust), CISA ZTMM 2.0, and CIS Controls v8.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_NAC_8021X = [
    ("campus_site", "Campus access-layer NAC site or switch stack name", "text"),
    ("nac_platform", "Platform (Cisco ISE, Aruba ClearPass, Forescout, Juniper Mist Access)", "text"),
    ("eaptls_closed_mode", "802.1X EAP-TLS closed-mode enforced on wired/wireless access ports", "bool"),
    ("edr_coa_quarantine_active", "Failed EDR/compliance posture triggers RADIUS CoA Quarantine VLAN", "bool"),
    ("dhcp_snooping_dai_active", "DHCP Snooping and Dynamic ARP Inspection active on access VLANs", "bool"),
    ("unused_ports_shut_blackhole", "Unused wall-jack switch ports admin-shut in blackhole VLAN", "bool"),
    ("nac_reject_logs_siem", "802.1X auth failures and CoA quarantine events streamed to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified 802.1X NAC & quarantine findings", "text"),
]

_DEMO_NAC = [
    {
        "campus_site": "hq-campus-ise-eaptls-closed",
        "nac_platform": "Cisco ISE 3.3 + Catalyst 9300",
        "eaptls_closed_mode": True,
        "edr_coa_quarantine_active": True,
        "dhcp_snooping_dai_active": True,
        "unused_ports_shut_blackhole": True,
        "nac_reject_logs_siem": True,
    },
    {
        "campus_site": "warehouse-open-walljacks",
        "nac_platform": "Unmanaged L2 Access Switches",
        "eaptls_closed_mode": False,
        "edr_coa_quarantine_active": False,
        "dhcp_snooping_dai_active": False,
        "unused_ports_shut_blackhole": False,
        "nac_reject_logs_siem": False,
    },
]


def _grade(score: int) -> str:
    if score <= 10:
        return "A"
    if score <= 25:
        return "B"
    if score <= 45:
        return "C"
    if score <= 70:
        return "D"
    return "F"


def audit_campus_8021x_nac(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_NAC
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("eaptls_closed_mode", False):
            risk += 30
            notes.append("Access ports lack 802.1X EAP-TLS closed-mode enforcement")
        if not item.get("edr_coa_quarantine_active", False):
            risk += 25
            notes.append("Failed EDR device-posture does not trigger RADIUS CoA Quarantine VLAN")
        if not item.get("dhcp_snooping_dai_active", False):
            risk += 15
            notes.append("DHCP Snooping or Dynamic ARP Inspection disabled on access VLANs")
        if not item.get("unused_ports_shut_blackhole", False):
            risk += 15
            notes.append("Unused physical wall-jack ports remain live in corporate VLAN")
        if not item.get("nac_reject_logs_siem", False):
            risk += 15
            notes.append("802.1X reject and quarantine events not forwarded to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "campus_site": str(item.get("campus_site", "unknown")),
            "nac_platform": str(item.get("nac_platform", "unknown")),
            "eaptls_closed_mode": bool(item.get("eaptls_closed_mode", False)),
            "edr_coa_quarantine_active": bool(item.get("edr_coa_quarantine_active", False)),
            "dhcp_snooping_dai_active": bool(item.get("dhcp_snooping_dai_active", False)),
            "unused_ports_shut_blackhole": bool(item.get("unused_ports_shut_blackhole", False)),
            "nac_reject_logs_siem": bool(item.get("nac_reject_logs_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_zero_trust_device_posture_nac_8021x_quarantine_auditor",
        "standards": ["NIST SP 800-207", "CISA ZTMM 2.0", "CIS Controls v8"],
        "total_sites": len(results),
        "critical_sites": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Campus 802.1X / EAP-TLS NAC & Dynamic Quarantine VLAN Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Campus Sites Audited:** {report['total_sites']} ({report['critical_sites']} critical)",
        "",
        "| Site | NAC Platform | EAP-TLS | CoA Quar | DAI/DHCP | Shut Unused | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['campus_site']} | {r['nac_platform']} | "
            f"{'Yes' if r['eaptls_closed_mode'] else 'No'} | "
            f"{'Yes' if r['edr_coa_quarantine_active'] else 'No'} | "
            f"{'Yes' if r['dhcp_snooping_dai_active'] else 'No'} | "
            f"{'Yes' if r['unused_ports_shut_blackhole'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/campus-8021x-eaptls-nac-quarantine/audit")
async def api_audit_nac_8021x(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_campus_8021x_nac(body.get("items"))


@router.post("/network/campus-8021x-eaptls-nac-quarantine.md", response_class=PlainTextResponse)
async def md_audit_nac_8021x(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_campus_8021x_nac(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
