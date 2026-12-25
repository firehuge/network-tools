"""Enterprise Broadcast Media SMPTE ST 2110 Video-over-IP Firewall Auditor.

Evaluates live broadcast and media-production IP fabrics (SMPTE ST 2110,
ST 2022-7 Red/Blue seamless protection, AMWA NMOS IS-04/IS-05) for air-gapped
Red/Blue dual-fabric isolation, strict IGMPv3/SSM multicast source-allowlist
firewalling, SMPTE ST 2059 PTP boundary-clock slave-only port locking,
TLS/OAuth2 BCP-003 authenticated NMOS control APIs, and SOC SIEM alerting on
unauthorized multicast joins or rogue PTP grandmaster announcements.
Aligned with SMPTE ST 2110, AMWA NMOS BCP-003 & EBU Tech 3395.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_SMPTE_2110 = [
    ("media_fabric_domain", "Enterprise Broadcast SMPTE ST 2110 media-over-IP fabric domain", "text"),
    ("broadcast_network_stack", "Broadcast Stack (Arista/Cisco IPFM ST 2110 + ST 2022-7 + AMWA NMOS BCP-003)", "text"),
    ("st2022_7_red_blue_airgapped", "ST 2022-7 Red/Blue redundant media fabrics physically & logically isolated from corp LAN", "bool"),
    ("ssm_multicast_source_allowlist", "Strict IGMPv3/PIM-SSM multicast source allowlists prevent rogue video/audio stream injection", "bool"),
    ("st2059_ptp_slave_only_locked", "SMPTE ST 2059 PTP edge ports locked slave-only to block rogue Grandmaster hijacks", "bool"),
    ("nmos_bcp003_tls_oauth_enforced", "AMWA NMOS IS-04/IS-05 discovery & routing APIs enforce BCP-003 TLS & OAuth2 auth", "bool"),
    ("rogue_mcast_ptp_siem_alerts", "Unauthorized multicast joins, PTP BMCA changes & NMOS auth errors alert NOC/SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified Broadcast SMPTE ST 2110 media-over-IP security findings", "text"),
]

_DEMO_SMPTE = [
    {
        "media_fabric_domain": "prod-studio-a-st2110-redblue-fabric",
        "broadcast_network_stack": "Arista 7280R3 ST 2110 (Red/Blue ST 2022-7 + PIM-SSM Allowlist + NMOS BCP-003 TLS)",
        "st2022_7_red_blue_airgapped": True,
        "ssm_multicast_source_allowlist": True,
        "st2059_ptp_slave_only_locked": True,
        "nmos_bcp003_tls_oauth_enforced": True,
        "rogue_mcast_ptp_siem_alerts": True,
    },
    {
        "media_fabric_domain": "legacy-flat-studio-unauth-nmos",
        "broadcast_network_stack": "Flat Studio Media LAN (Open ASM Multicast / HTTP NMOS / Unlocked PTP Edge Ports)",
        "st2022_7_red_blue_airgapped": False,
        "ssm_multicast_source_allowlist": False,
        "st2059_ptp_slave_only_locked": False,
        "nmos_bcp003_tls_oauth_enforced": False,
        "rogue_mcast_ptp_siem_alerts": False,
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


def audit_broadcast_smpte_st2110(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_SMPTE
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("st2022_7_red_blue_airgapped", False):
            risk += 30
            notes.append("Unisolated ST 2022-7 Red/Blue media fabrics allow corporate malware to disrupt live on-air broadcast feeds")
        if not item.get("ssm_multicast_source_allowlist", False):
            risk += 25
            notes.append("Open ASM multicast without SSM source allowlists permits unauthorized live video/audio stream injection")
        if not item.get("nmos_bcp003_tls_oauth_enforced", False):
            risk += 20
            notes.append("Plaintext HTTP NMOS IS-05 APIs without BCP-003 TLS/OAuth allow unauthenticated broadcast stream rerouting")
        if not item.get("st2059_ptp_slave_only_locked", False):
            risk += 15
            notes.append("Unlocked PTP edge ports allow a rogue Grandmaster to desynchronize live studio video/audio genlock")
        if not item.get("rogue_mcast_ptp_siem_alerts", False):
            risk += 10
            notes.append("Unauthorized multicast joins and PTP BMCA state shifts are not alerted in Broadcast NOC/SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "media_fabric_domain": str(item.get("media_fabric_domain", "unknown")),
            "broadcast_network_stack": str(item.get("broadcast_network_stack", "unknown")),
            "st2022_7_red_blue_airgapped": bool(item.get("st2022_7_red_blue_airgapped", False)),
            "ssm_multicast_source_allowlist": bool(item.get("ssm_multicast_source_allowlist", False)),
            "st2059_ptp_slave_only_locked": bool(item.get("st2059_ptp_slave_only_locked", False)),
            "nmos_bcp003_tls_oauth_enforced": bool(item.get("nmos_bcp003_tls_oauth_enforced", False)),
            "rogue_mcast_ptp_siem_alerts": bool(item.get("rogue_mcast_ptp_siem_alerts", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_broadcast_smpte_st2110_media_ip_ptp_multicast_fw_auditor",
        "standards": ["SMPTE ST 2110 / ST 2022-7", "AMWA NMOS BCP-003", "EBU Tech 3395"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Broadcast Media SMPTE ST 2110 Video-over-IP Firewall Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Media Fabrics Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| Media Domain | Broadcast Stack | Red/Blue Iso | SSM Allowlist | PTP Lock | NMOS TLS | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['media_fabric_domain']} | {r['broadcast_network_stack']} | "
            f"{'Yes' if r['st2022_7_red_blue_airgapped'] else 'No'} | "
            f"{'Yes' if r['ssm_multicast_source_allowlist'] else 'No'} | "
            f"{'Yes' if r['st2059_ptp_slave_only_locked'] else 'No'} | "
            f"{'Yes' if r['nmos_bcp003_tls_oauth_enforced'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/broadcast-smpte-st2110-media-fw-sec/audit")
async def api_audit_smpte_2110(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_broadcast_smpte_st2110(body.get("items"))


@router.post("/network/broadcast-smpte-st2110-media-fw-sec.md", response_class=PlainTextResponse)
async def md_audit_smpte_2110(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_broadcast_smpte_st2110(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
