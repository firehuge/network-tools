"""Healthcare IoMT & Medical Device VLAN Segmentation (HIPAA/FDA) Auditor.

Evaluates clinical medical-device enclaves (infusion pumps, PACS/DICOM, patient
monitors) for dedicated IoMT VLAN isolation, HL7/DICOM TLS enforcement, inline
IPS virtual-patching for unpatchable FDA devices, lateral SMB/RDP blocking, and
passive device profiling.
Aligned with HIPAA Security Rule, NIST SP 1800-8, and CISA Healthcare Guidance.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_IOMT_VLAN = [
    ("clinical_zone", "Clinical IoMT enclave or hospital VLAN name", "text"),
    ("device_family", "Medical device family (Infusion, DICOM, Telemetry)", "text"),
    ("dedicated_iomt_vlan", "Isolated IoMT VLAN with zero direct internet egress", "bool"),
    ("hl7_dicom_tls_enforced", "HL7/DICOM traffic TLS-encrypted or brokered via gateway", "bool"),
    ("inline_ips_virtual_patch", "Inline IPS virtual-patching active for legacy FDA firmware", "bool"),
    ("lateral_smb_rdp_blocked", "East-west SMB/RDP/WinRM blocked between clinical endpoints", "bool"),
    ("passive_profiling_active", "Passive IoMT asset profiling & anomaly alerting enabled", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified clinical IoMT network findings", "text"),
]

_DEMO_IOMT = [
    {
        "clinical_zone": "icu-telemetry-vlan-410",
        "device_family": "Patient Monitors & Infusion Pumps",
        "dedicated_iomt_vlan": True,
        "hl7_dicom_tls_enforced": True,
        "inline_ips_virtual_patch": True,
        "lateral_smb_rdp_blocked": True,
        "passive_profiling_active": True,
    },
    {
        "clinical_zone": "radiology-legacy-pacs-flat",
        "device_family": "MRI/CT DICOM Modalities",
        "dedicated_iomt_vlan": False,
        "hl7_dicom_tls_enforced": False,
        "inline_ips_virtual_patch": False,
        "lateral_smb_rdp_blocked": False,
        "passive_profiling_active": False,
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


def audit_healthcare_iomt_vlan(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_IOMT
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("dedicated_iomt_vlan", False):
            risk += 30
            notes.append("Clinical IoMT shares flat corporate LAN or has direct internet access")
        if not item.get("hl7_dicom_tls_enforced", False):
            risk += 20
            notes.append("Cleartext HL7/DICOM ePHI traffic on wire (HIPAA SC-8 risk)")
        if not item.get("inline_ips_virtual_patch", False):
            risk += 20
            notes.append("No inline IPS virtual-patching for legacy unpatchable FDA devices")
        if not item.get("lateral_smb_rdp_blocked", False):
            risk += 20
            notes.append("East-west SMB/RDP open between clinical devices (ransomware risk)")
        if not item.get("passive_profiling_active", False):
            risk += 10
            notes.append("Missing passive IoMT profiling and drift detection")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "clinical_zone": str(item.get("clinical_zone", "unknown")),
            "device_family": str(item.get("device_family", "unknown")),
            "dedicated_iomt_vlan": bool(item.get("dedicated_iomt_vlan", False)),
            "hl7_dicom_tls_enforced": bool(item.get("hl7_dicom_tls_enforced", False)),
            "inline_ips_virtual_patch": bool(item.get("inline_ips_virtual_patch", False)),
            "lateral_smb_rdp_blocked": bool(item.get("lateral_smb_rdp_blocked", False)),
            "passive_profiling_active": bool(item.get("passive_profiling_active", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_healthcare_iomt_medical_vlan_hipaa_auditor",
        "standards": ["HIPAA Security Rule", "NIST SP 1800-8", "CISA Healthcare"],
        "total_zones": len(results),
        "critical_zones": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Healthcare IoMT & Medical Device VLAN Segmentation Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Clinical Zones Audited:** {report['total_zones']} ({report['critical_zones']} critical)",
        "",
        "| Clinical Zone | Device Family | IoMT VLAN | HL7/DICOM TLS | IPS vPatch | No SMB/RDP | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['clinical_zone']} | {r['device_family']} | "
            f"{'Yes' if r['dedicated_iomt_vlan'] else 'No'} | "
            f"{'Yes' if r['hl7_dicom_tls_enforced'] else 'No'} | "
            f"{'Yes' if r['inline_ips_virtual_patch'] else 'No'} | "
            f"{'Yes' if r['lateral_smb_rdp_blocked'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/healthcare-iomt-medical-vlan/audit")
async def api_audit_iomt(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_healthcare_iomt_vlan(body.get("items"))


@router.post("/network/healthcare-iomt-medical-vlan.md", response_class=PlainTextResponse)
async def md_audit_iomt(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_healthcare_iomt_vlan(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
