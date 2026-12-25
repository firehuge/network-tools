"""Enterprise SAN Storage Fabric (Fibre Channel / iSCSI / NVMe-oF) Zoning & Air-Gap Auditor.

Evaluates data-center storage fabrics (Brocade SAN, Cisco MDS, iSCSI/NVMe-oF)
for single-initiator hardware WWN zoning (zero default-zone access), dedicated
non-routable storage VLAN isolation, DH-CHAP / TLS 1.3 NVMe-oF mutual auth,
hardened SAN management (SSHv2/TACACS+), and SIEM rogue-WWN alerting.
Aligned with NIST SP 800-209 (Storage Security) and DISA Fibre Channel SAN STIG.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_SAN_FABRIC = [
    ("san_fabric", "Data-center SAN fabric or iSCSI/NVMe-oF storage network name", "text"),
    ("san_platform", "Storage Fabric Stack (Brocade FOS, Cisco MDS NX-OS, Pure/NetApp NVMe-oF)", "text"),
    ("single_init_wwn_no_default_zone", "Strict single-initiator hardware WWN zoning enforced (default zone set to No Access)", "bool"),
    ("dedicated_nonroutable_storage_vlan", "iSCSI/NVMe-oF storage VLANs isolated & non-routable from user/corp LANs", "bool"),
    ("dhchap_or_tls13_mutual_auth", "FC-SP DH-CHAP or NVMe-oF TLS 1.3 mutual authentication active for LUN mounts", "bool"),
    ("san_mgmt_ssh_tacacs_mfa", "SAN switch management restricted to OOB SSHv2/HTTPS + TACACS+ MFA (no Telnet/HTTP)", "bool"),
    ("rogue_wwn_zoning_alerts_siem", "Unauthorized WWN logins, zone-set edits & LUN masking changes alert SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified SAN storage fabric zoning & isolation findings", "text"),
]

_DEMO_SAN = [
    {
        "san_fabric": "dc1-prod-mds-fc-fabric-a",
        "san_platform": "Cisco MDS 9700 + Brocade Dual-Fabric (Single-Init WWN + DH-CHAP)",
        "single_init_wwn_no_default_zone": True,
        "dedicated_nonroutable_storage_vlan": True,
        "dhchap_or_tls13_mutual_auth": True,
        "san_mgmt_ssh_tacacs_mfa": True,
        "rogue_wwn_zoning_alerts_siem": True,
    },
    {
        "san_fabric": "legacy-iscsi-routable-default-zone",
        "san_platform": "Shared VLAN iSCSI Array (No CHAP / Default Zone All-Access)",
        "single_init_wwn_no_default_zone": False,
        "dedicated_nonroutable_storage_vlan": False,
        "dhchap_or_tls13_mutual_auth": False,
        "san_mgmt_ssh_tacacs_mfa": False,
        "rogue_wwn_zoning_alerts_siem": False,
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


def audit_san_storage_fabric_zoning(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_SAN
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("single_init_wwn_no_default_zone", False):
            risk += 30
            notes.append("Default zone open or missing single-initiator WWN zoning exposes raw LUNs")
        if not item.get("dedicated_nonroutable_storage_vlan", False):
            risk += 25
            notes.append("Storage VLAN reachable from corporate LAN risks ransomware LUN encryption")
        if not item.get("dhchap_or_tls13_mutual_auth", False):
            risk += 20
            notes.append("Missing DH-CHAP / NVMe-oF TLS 1.3 allows spoofed initiator storage mounts")
        if not item.get("san_mgmt_ssh_tacacs_mfa", False):
            risk += 15
            notes.append("SAN switch management lacks OOB SSHv2/HTTPS or centralized TACACS+ MFA")
        if not item.get("rogue_wwn_zoning_alerts_siem", False):
            risk += 10
            notes.append("Rogue WWN logins and SAN zone-set modifications not alerting SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "san_fabric": str(item.get("san_fabric", "unknown")),
            "san_platform": str(item.get("san_platform", "unknown")),
            "single_init_wwn_no_default_zone": bool(item.get("single_init_wwn_no_default_zone", False)),
            "dedicated_nonroutable_storage_vlan": bool(item.get("dedicated_nonroutable_storage_vlan", False)),
            "dhchap_or_tls13_mutual_auth": bool(item.get("dhchap_or_tls13_mutual_auth", False)),
            "san_mgmt_ssh_tacacs_mfa": bool(item.get("san_mgmt_ssh_tacacs_mfa", False)),
            "rogue_wwn_zoning_alerts_siem": bool(item.get("rogue_wwn_zoning_alerts_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_fibre_channel_iscsi_san_storage_fabric_zoning_auditor",
        "standards": ["NIST SP 800-209 (Storage Security)", "DISA Fibre Channel SAN STIG"],
        "total_fabrics": len(results),
        "critical_fabrics": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise SAN Storage Fabric (Fibre Channel / iSCSI / NVMe-oF) Zoning Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **SAN Fabrics Audited:** {report['total_fabrics']} ({report['critical_fabrics']} critical)",
        "",
        "| SAN Fabric | Platform | WWN Zone | Iso VLAN | DH-CHAP/TLS | Mgmt Auth | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['san_fabric']} | {r['san_platform']} | "
            f"{'Yes' if r['single_init_wwn_no_default_zone'] else 'No'} | "
            f"{'Yes' if r['dedicated_nonroutable_storage_vlan'] else 'No'} | "
            f"{'Yes' if r['dhchap_or_tls13_mutual_auth'] else 'No'} | "
            f"{'Yes' if r['san_mgmt_ssh_tacacs_mfa'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/san-fc-iscsi-nvmeof-zoning/audit")
async def api_audit_san_fabric(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_san_storage_fabric_zoning(body.get("items"))


@router.post("/network/san-fc-iscsi-nvmeof-zoning.md", response_class=PlainTextResponse)
async def md_audit_san_fabric(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_san_storage_fabric_zoning(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
