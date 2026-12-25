"""Enterprise SmartNIC / DPU Hardware-Offloaded Firewall & Host Isolation Auditor.

Evaluates NVIDIA BlueField, AMD Pensando, and Intel IPU Data Processing Units
(DPUs) enforcing hardware-offloaded stateful firewalling isolated from the host
OS: Zero-Trust DPU mode (host cannot administer DPU), signed DOCA/P4 firmware
images, dedicated out-of-band DPU management network, PCIe DMA / SR-IOV VF
isolation preventing lateral host escape, and SIEM telemetry for DPU policy
drops and tamper alerts. Aligned with NIST SP 800-207 & CISA ZTMM v2.0.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_DPU_SMARTNIC = [
    ("dpu_fabric_domain", "Enterprise SmartNIC / DPU hardware-offload firewall domain", "text"),
    ("dpu_hardware_stack", "DPU Stack (NVIDIA BlueField-3, AMD Pensando Elba, Intel IPU)", "text"),
    ("zero_trust_dpu_mode_isolated", "Zero-Trust DPU mode enforced (host OS blocked from administering DPU control plane)", "bool"),
    ("signed_doca_p4_firmware_boot", "Cryptographically signed DOCA/P4 DPU firmware & secure boot verified", "bool"),
    ("oob_dpu_mgmt_vrf_isolated", "DPU management & BMC interfaces isolated on dedicated OOB management VRF", "bool"),
    ("sriov_vf_pcie_dma_isolated", "SR-IOV Virtual Function & PCIe ACS/IOMMU DMA isolation enforced per tenant", "bool"),
    ("dpu_policy_drop_tamper_siem", "Hardware-offloaded ACL drops & DPU control-plane tamper events streamed to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified SmartNIC / DPU hardware-offload firewall findings", "text"),
]

_DEMO_DPU = [
    {
        "dpu_fabric_domain": "prod-bluefield3-zt-offload-cluster",
        "dpu_hardware_stack": "NVIDIA BlueField-3 + DOCA Firewall (ZT Mode + Signed FW + OOB VRF + SR-IOV ACS)",
        "zero_trust_dpu_mode_isolated": True,
        "signed_doca_p4_firmware_boot": True,
        "oob_dpu_mgmt_vrf_isolated": True,
        "sriov_vf_pcie_dma_isolated": True,
        "dpu_policy_drop_tamper_siem": True,
    },
    {
        "dpu_fabric_domain": "legacy-nic-mode-host-managed-dpu",
        "dpu_hardware_stack": "DPU in Legacy NIC Mode (Host RShim Unlocked / Unsigned FW / In-Band Mgmt)",
        "zero_trust_dpu_mode_isolated": False,
        "signed_doca_p4_firmware_boot": False,
        "oob_dpu_mgmt_vrf_isolated": False,
        "sriov_vf_pcie_dma_isolated": False,
        "dpu_policy_drop_tamper_siem": False,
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


def audit_dpu_smartnic_firewall(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_DPU
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("zero_trust_dpu_mode_isolated", False):
            risk += 30
            notes.append("Host OS can reach DPU RShim/control plane, letting a compromised hypervisor disable firewall offload")
        if not item.get("signed_doca_p4_firmware_boot", False):
            risk += 25
            notes.append("Unsigned DPU firmware or disabled secure boot exposes hardware offload pipeline to persistent rootkits")
        if not item.get("oob_dpu_mgmt_vrf_isolated", False):
            risk += 20
            notes.append("DPU management interface shares tenant production VLAN instead of dedicated OOB management VRF")
        if not item.get("sriov_vf_pcie_dma_isolated", False):
            risk += 15
            notes.append("Missing SR-IOV VF anti-spoofing and PCIe ACS/IOMMU isolation risks cross-tenant DMA escape")
        if not item.get("dpu_policy_drop_tamper_siem", False):
            risk += 10
            notes.append("Hardware-offloaded firewall drops and DPU integrity alerts not forwarded to SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "dpu_fabric_domain": str(item.get("dpu_fabric_domain", "unknown")),
            "dpu_hardware_stack": str(item.get("dpu_hardware_stack", "unknown")),
            "zero_trust_dpu_mode_isolated": bool(item.get("zero_trust_dpu_mode_isolated", False)),
            "signed_doca_p4_firmware_boot": bool(item.get("signed_doca_p4_firmware_boot", False)),
            "oob_dpu_mgmt_vrf_isolated": bool(item.get("oob_dpu_mgmt_vrf_isolated", False)),
            "sriov_vf_pcie_dma_isolated": bool(item.get("sriov_vf_pcie_dma_isolated", False)),
            "dpu_policy_drop_tamper_siem": bool(item.get("dpu_policy_drop_tamper_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_smartnic_dpu_hardware_offload_firewall_isolation_auditor",
        "standards": ["NIST SP 800-207 Zero Trust", "CISA ZTMM v2.0"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise SmartNIC / DPU Hardware-Offloaded Firewall Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **DPU Domains Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| DPU Domain | Hardware Stack | ZT Mode | Signed FW | OOB VRF | SR-IOV ACS | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['dpu_fabric_domain']} | {r['dpu_hardware_stack']} | "
            f"{'Yes' if r['zero_trust_dpu_mode_isolated'] else 'No'} | "
            f"{'Yes' if r['signed_doca_p4_firmware_boot'] else 'No'} | "
            f"{'Yes' if r['oob_dpu_mgmt_vrf_isolated'] else 'No'} | "
            f"{'Yes' if r['sriov_vf_pcie_dma_isolated'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/dpu-smartnic-bluefield-pensando-sec/audit")
async def api_audit_dpu_smartnic(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_dpu_smartnic_firewall(body.get("items"))


@router.post("/network/dpu-smartnic-bluefield-pensando-sec.md", response_class=PlainTextResponse)
async def md_audit_dpu_smartnic(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_dpu_smartnic_firewall(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
