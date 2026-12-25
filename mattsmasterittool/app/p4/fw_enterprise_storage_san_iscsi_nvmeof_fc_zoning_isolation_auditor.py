"""Enterprise Storage Network (SAN / iSCSI / NVMe-oF / NFSv4) Isolation Auditor.

Evaluates data-center storage fabrics (Brocade/Cisco MDS FC, iSCSI VLANs,
NVMe/TCP, NetApp/Pure NFS) for dedicated non-routable storage VLANs/VRFs,
hardware WWN zoning & LUN masking, CHAP/mTLS/Kerberos (krb5p) transport
security, air-gapped immutable snapshot vault mgmt, and SIEM rogue-initiator alerts.
Aligned with NIST SP 800-209 Storage Security & DISA SAN/NAS STIG.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_STORAGE_NET = [
    ("storage_fabric_name", "Enterprise storage fabric, SAN switch pair or iSCSI/NVMe-oF cluster", "text"),
    ("storage_stack", "Storage Network Stack (Cisco MDS FC, iSCSI VLAN, NVMe/TCP, NetApp ONTAP NFSv4)", "text"),
    ("non_routable_storage_vrf", "Storage data plane isolated on dedicated non-routable VLANs/VRFs (zero user-LAN path)", "bool"),
    ("wwn_zoning_lun_masking_strict", "Strict hardware WWN FC zoning and per-host LUN masking enforced (zero open targets)", "bool"),
    ("transport_auth_encryption_on", "Mutual CHAP / TLS 1.3 (NVMe/TCP) / Kerberos sec=krb5p (NFSv4.1+) enforced", "bool"),
    ("immutable_vault_mgmt_airgap", "Immutable backup/snapshot vault management isolated from storage data & AD domains", "bool"),
    ("rogue_initiator_lun_probe_siem", "Unauthorized WWN/IQN login attempts and snapshot-delete probes alert SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified storage network (SAN/iSCSI/NVMe-oF/NFS) isolation & crypto findings", "text"),
]

_DEMO_STORAGE = [
    {
        "storage_fabric_name": "dc-prod-mds-fc-nvmeof-airgap",
        "storage_stack": "Cisco MDS FC + Pure FlashArray (Non-Routable VRF + Strict WWN Zoning + Air-Gapped Vault)",
        "non_routable_storage_vrf": True,
        "wwn_zoning_lun_masking_strict": True,
        "transport_auth_encryption_on": True,
        "immutable_vault_mgmt_airgap": True,
        "rogue_initiator_lun_probe_siem": True,
    },
    {
        "storage_fabric_name": "legacy-routed-iscsi-open-nfs",
        "storage_stack": "Routed Corp-LAN iSCSI/NFSv3 (No CHAP / Open /24 Exports / AD-Joined Backup Vault)",
        "non_routable_storage_vrf": False,
        "wwn_zoning_lun_masking_strict": False,
        "transport_auth_encryption_on": False,
        "immutable_vault_mgmt_airgap": False,
        "rogue_initiator_lun_probe_siem": False,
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


def audit_storage_san_iscsi_nvmeof_isolation(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_STORAGE
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("non_routable_storage_vrf", False):
            risk += 30
            notes.append("Storage VLAN routed to corp LAN allows ransomware direct iSCSI/NFS encryption")
        if not item.get("immutable_vault_mgmt_airgap", False):
            risk += 25
            notes.append("Backup/snapshot vault shares AD/corp plane enabling attacker snapshot wipe")
        if not item.get("wwn_zoning_lun_masking_strict", False):
            risk += 20
            notes.append("Open FC zoning or unmasked LUNs/NFS exports expose raw block data to any host")
        if not item.get("transport_auth_encryption_on", False):
            risk += 15
            notes.append("Unauthenticated/cleartext iSCSI/NFSv3/NVMe traffic permits sniffing & hijacking")
        if not item.get("rogue_initiator_lun_probe_siem", False):
            risk += 10
            notes.append("Rogue WWN/IQN login attempts and storage admin changes not alerted in SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "storage_fabric_name": str(item.get("storage_fabric_name", "unknown")),
            "storage_stack": str(item.get("storage_stack", "unknown")),
            "non_routable_storage_vrf": bool(item.get("non_routable_storage_vrf", False)),
            "wwn_zoning_lun_masking_strict": bool(item.get("wwn_zoning_lun_masking_strict", False)),
            "transport_auth_encryption_on": bool(item.get("transport_auth_encryption_on", False)),
            "immutable_vault_mgmt_airgap": bool(item.get("immutable_vault_mgmt_airgap", False)),
            "rogue_initiator_lun_probe_siem": bool(item.get("rogue_initiator_lun_probe_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_storage_san_iscsi_nvmeof_fc_zoning_isolation_auditor",
        "standards": ["NIST SP 800-209 Storage Security", "DISA SAN/NAS STIG"],
        "total_fabrics": len(results),
        "critical_fabrics": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Storage Network (SAN / iSCSI / NVMe-oF / NFSv4) Isolation Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Storage Fabrics Audited:** {report['total_fabrics']} ({report['critical_fabrics']} critical)",
        "",
        "| Storage Fabric | Stack | Non-Routable | WWN/LUN | Auth/Crypto | Vault Air-Gap | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['storage_fabric_name']} | {r['storage_stack']} | "
            f"{'Yes' if r['non_routable_storage_vrf'] else 'No'} | "
            f"{'Yes' if r['wwn_zoning_lun_masking_strict'] else 'No'} | "
            f"{'Yes' if r['transport_auth_encryption_on'] else 'No'} | "
            f"{'Yes' if r['immutable_vault_mgmt_airgap'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/storage-san-iscsi-nvmeof-isolation/audit")
async def api_audit_storage_net(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_storage_san_iscsi_nvmeof_isolation(body.get("items"))


@router.post("/network/storage-san-iscsi-nvmeof-isolation.md", response_class=PlainTextResponse)
async def md_audit_storage_net(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_storage_san_iscsi_nvmeof_isolation(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
