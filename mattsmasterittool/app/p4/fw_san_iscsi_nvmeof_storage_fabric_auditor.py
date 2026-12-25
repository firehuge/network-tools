"""Enterprise Storage Fabric (SAN / iSCSI / NVMe-oF / NFSv4) Network Auditor.

Evaluates data-center storage networks for dedicated non-routable VLANs/VRFs,
in-flight encryption and authentication (iSCSI CHAP/TLS, NVMe-oF TLS, NFSv4
krb5p), zero user-subnet reachability, isolated snapshot-replication VRFs, and
OOB/PAM-only storage array management.
Aligned with NIST SP 800-53 SC-7, CISA Ransomware Guidance, and SNIA.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_STORAGE_FABRIC = [
    ("storage_fabric", "Storage fabric or array network zone name", "text"),
    ("protocol", "Protocol (iSCSI, NVMe-oF TCP, NFSv4.1, Fibre Channel)", "text"),
    ("dedicated_nonroutable_vlan", "Isolated on dedicated non-routable storage VLAN/VRF", "bool"),
    ("wire_auth_encryption", "In-flight auth & encryption (NVMe-oF TLS, krb5p, mutual CHAP)", "bool"),
    ("zero_user_subnet_access", "Zero routing from corporate user or Wi-Fi subnets to storage", "bool"),
    ("replication_vrf_isolated", "Immutable snapshot/DR replication traffic uses dedicated VRF", "bool"),
    ("array_mgmt_oob_pam_only", "Storage array admin UI/SSH restricted to OOB/PAM bastion", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified storage fabric isolation findings", "text"),
]

_DEMO_STORAGE = [
    {
        "storage_fabric": "dc-ash-pure-nvmeof-fabric",
        "protocol": "NVMe-oF/TCP + TLS 1.3",
        "dedicated_nonroutable_vlan": True,
        "wire_auth_encryption": True,
        "zero_user_subnet_access": True,
        "replication_vrf_isolated": True,
        "array_mgmt_oob_pam_only": True,
    },
    {
        "storage_fabric": "legacy-iscsi-nfs-flat-lan",
        "protocol": "iSCSI + NFSv3 Cleartext",
        "dedicated_nonroutable_vlan": False,
        "wire_auth_encryption": False,
        "zero_user_subnet_access": False,
        "replication_vrf_isolated": False,
        "array_mgmt_oob_pam_only": False,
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


def audit_storage_fabric_isolation(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_STORAGE
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("dedicated_nonroutable_vlan", False):
            risk += 25
            notes.append("Storage traffic shares routable production/server VLAN")
        if not item.get("wire_auth_encryption", False):
            risk += 25
            notes.append("Cleartext unauthenticated iSCSI/NFS storage protocol on wire")
        if not item.get("zero_user_subnet_access", False):
            risk += 20
            notes.append("Storage targets reachable from user/corporate subnets (ransomware risk)")
        if not item.get("replication_vrf_isolated", False):
            risk += 15
            notes.append("Snapshot/DR storage replication shares general WAN/LAN VRF")
        if not item.get("array_mgmt_oob_pam_only", False):
            risk += 15
            notes.append("Storage array admin interfaces exposed outside OOB/PAM bastion")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "storage_fabric": str(item.get("storage_fabric", "unknown")),
            "protocol": str(item.get("protocol", "unknown")),
            "dedicated_nonroutable_vlan": bool(item.get("dedicated_nonroutable_vlan", False)),
            "wire_auth_encryption": bool(item.get("wire_auth_encryption", False)),
            "zero_user_subnet_access": bool(item.get("zero_user_subnet_access", False)),
            "replication_vrf_isolated": bool(item.get("replication_vrf_isolated", False)),
            "array_mgmt_oob_pam_only": bool(item.get("array_mgmt_oob_pam_only", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_san_iscsi_nvmeof_storage_fabric_auditor",
        "standards": ["NIST SP 800-53 SC-7", "CISA Ransomware Guidance", "SNIA"],
        "total_fabrics": len(results),
        "critical_fabrics": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Storage Fabric (SAN / iSCSI / NVMe-oF) Network Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Storage Fabrics Audited:** {report['total_fabrics']} ({report['critical_fabrics']} critical)",
        "",
        "| Fabric | Protocol | Non-Routable | Wire Enc | No User Path | OOB Mgmt | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['storage_fabric']} | {r['protocol']} | "
            f"{'Yes' if r['dedicated_nonroutable_vlan'] else 'No'} | "
            f"{'Yes' if r['wire_auth_encryption'] else 'No'} | "
            f"{'Yes' if r['zero_user_subnet_access'] else 'No'} | "
            f"{'Yes' if r['array_mgmt_oob_pam_only'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/san-iscsi-nvmeof-storage-fabric/audit")
async def api_audit_storage_fabric(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_storage_fabric_isolation(body.get("items"))


@router.post("/network/san-iscsi-nvmeof-storage-fabric.md", response_class=PlainTextResponse)
async def md_audit_storage_fabric(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_storage_fabric_isolation(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
