"""Physical Security Network (IP CCTV, Badge Access Control & PoE) Isolation Auditor.

Evaluates IP camera, badge reader, intercom, and NVR/VMS networks for dedicated
VLAN isolation with zero corporate/internet routing, 802.1X/MACsec lock on exposed
exterior PoE ports, TLS 1.2+ VMS streams, and UPS PoE failover.
Aligned with CISA Physical-Cyber Convergence, NIST SP 800-53 PE-3, and SC-7.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_PHYSSEC_NET = [
    ("site_zone", "Facility or branch physical-security network zone", "text"),
    ("device_class", "Device class (IP CCTV, Badge PACS, Intercom)", "text"),
    ("isolated_no_internet_vlan", "Dedicated VLAN with zero internet or corp lateral routing", "bool"),
    ("exterior_port_8021x_macsec", "Exposed exterior RJ45/PoE ports enforce 802.1X or MACsec", "bool"),
    ("nvr_vms_tls_encrypted", "Camera/badge streams to NVR/VMS use TLS 1.2+ encryption", "bool"),
    ("default_creds_removed", "Default vendor passwords and unauth ONVIF disabled", "bool"),
    ("ups_poe_failover_tested", "PoE switch UPS battery failover verified within 180d", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified physical-security network findings", "text"),
]

_DEMO_ZONES = [
    {
        "site_zone": "hq-datacenter-pacs-cctv",
        "device_class": "Badge PACS + IP CCTV",
        "isolated_no_internet_vlan": True,
        "exterior_port_8021x_macsec": True,
        "nvr_vms_tls_encrypted": True,
        "default_creds_removed": True,
        "ups_poe_failover_tested": True,
    },
    {
        "site_zone": "warehouse-exterior-cams",
        "device_class": "Exterior PoE IP CCTV",
        "isolated_no_internet_vlan": False,
        "exterior_port_8021x_macsec": False,
        "nvr_vms_tls_encrypted": False,
        "default_creds_removed": False,
        "ups_poe_failover_tested": False,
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


def audit_physsec_network(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_ZONES
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("isolated_no_internet_vlan", False):
            risk += 30
            notes.append("Physical-security devices can reach corporate LAN or internet")
        if not item.get("exterior_port_8021x_macsec", False):
            risk += 25
            notes.append("Exterior PoE jack lacks 802.1X/MACsec physical tamper protection")
        if not item.get("nvr_vms_tls_encrypted", False):
            risk += 20
            notes.append("Cleartext RTSP/Wiegand/ONVIF streams to NVR/VMS")
        if not item.get("default_creds_removed", False):
            risk += 15
            notes.append("Default credentials or unauthenticated ONVIF enabled")
        if not item.get("ups_poe_failover_tested", False):
            risk += 10
            notes.append("PoE switch UPS battery failover unverified")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "site_zone": str(item.get("site_zone", "unknown")),
            "device_class": str(item.get("device_class", "unknown")),
            "isolated_no_internet_vlan": bool(item.get("isolated_no_internet_vlan", False)),
            "exterior_port_8021x_macsec": bool(item.get("exterior_port_8021x_macsec", False)),
            "nvr_vms_tls_encrypted": bool(item.get("nvr_vms_tls_encrypted", False)),
            "default_creds_removed": bool(item.get("default_creds_removed", False)),
            "ups_poe_failover_tested": bool(item.get("ups_poe_failover_tested", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_branch_sd_branch_poe_cam_physsec_auditor",
        "standards": ["CISA Physical-Cyber Convergence", "NIST SP 800-53 PE-3", "NIST SC-7"],
        "total_zones": len(results),
        "critical_zones": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Physical Security Network (CCTV, Badge PACS & PoE) Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Site Zones Audited:** {report['total_zones']} ({report['critical_zones']} critical)",
        "",
        "| Site Zone | Device Class | Isolated VLAN | 802.1X/MACsec | TLS VMS | Hardened | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['site_zone']} | {r['device_class']} | "
            f"{'Yes' if r['isolated_no_internet_vlan'] else 'No'} | "
            f"{'Yes' if r['exterior_port_8021x_macsec'] else 'No'} | "
            f"{'Yes' if r['nvr_vms_tls_encrypted'] else 'No'} | "
            f"{'Yes' if r['default_creds_removed'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/branch-physsec-cctv-badge-vlan/audit")
async def api_audit_physsec(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_physsec_network(body.get("items"))


@router.post("/network/branch-physsec-cctv-badge-vlan.md", response_class=PlainTextResponse)
async def md_audit_physsec(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_physsec_network(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
