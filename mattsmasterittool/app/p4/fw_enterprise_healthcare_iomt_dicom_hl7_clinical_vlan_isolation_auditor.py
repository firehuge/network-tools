"""Enterprise Healthcare Medical IoMT (DICOM / HL7) Clinical VLAN Isolation Auditor.

Evaluates hospital and clinical network enclaves hosting Internet of Medical
Things (IoMT) endpoints (infusion pumps, patient monitors, MRI/CT PACS DICOM
scanners, HL7/FHIR integration engines) for strict VLAN/VRF microsegmentation
away from corporate/guest Wi-Fi, zero direct internet egress, TLS-encrypted
DICOM/HL7 transport, passive IoMT profiling (Claroty Medigate / Armis / Ordr),
and SOC SIEM alerting on unauthorized east-west clinical lateral probes.
Aligned with HIPAA Security Rule, FDA Cyber Guidance & NIST SP 1800-8.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_IOMT_CLINICAL = [
    ("clinical_iomt_enclave", "Enterprise healthcare / clinical IoMT network enclave", "text"),
    ("iomt_security_stack", "IoMT Stack (Claroty Medigate, Armis, Ordr + Palo Alto/FortiGate Clinical VRF)", "text"),
    ("clinical_vlan_vrf_isolated", "IoMT devices microsegmented into dedicated clinical VRFs isolated from corp/guest LAN", "bool"),
    ("zero_direct_internet_egress", "Zero direct internet egress allowed from medical devices (vendor remote via audited PAM)", "bool"),
    ("dicom_hl7_tls_wrapped", "DICOM PACS & HL7/FHIR clinical interfaces enforce TLS encryption & allow-listed peers", "bool"),
    ("passive_iomt_nac_profiling", "Passive IoMT fingerprinting (Medigate/Armis/Ordr) enforces dynamic NAC allow-lists", "bool"),
    ("clinical_lateral_probe_siem", "Unauthorized east-west clinical SMB/RDP scans & rogue IoMT alerts sent to SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified Healthcare Medical IoMT clinical network isolation findings", "text"),
]

_DEMO_IOMT = [
    {
        "clinical_iomt_enclave": "prod-hospital-icu-pacs-iomt-vrf",
        "iomt_security_stack": "PAN-OS Clinical VRF + Medigate Passive Profiling (Zero Internet + TLS DICOM/HL7)",
        "clinical_vlan_vrf_isolated": True,
        "zero_direct_internet_egress": True,
        "dicom_hl7_tls_wrapped": True,
        "passive_iomt_nac_profiling": True,
        "clinical_lateral_probe_siem": True,
    },
    {
        "clinical_iomt_enclave": "legacy-flat-clinic-imaging-lan",
        "iomt_security_stack": "Flat Hospital Subnet (Shared with Admin PCs / Cleartext DICOM / Direct Internet NAT)",
        "clinical_vlan_vrf_isolated": False,
        "zero_direct_internet_egress": False,
        "dicom_hl7_tls_wrapped": False,
        "passive_iomt_nac_profiling": False,
        "clinical_lateral_probe_siem": False,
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


def audit_healthcare_iomt_clinical(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_IOMT
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("clinical_vlan_vrf_isolated", False):
            risk += 30
            notes.append("Medical IoMT devices share corporate/admin VLANs, exposing life-safety equipment to workstation ransomware")
        if not item.get("zero_direct_internet_egress", False):
            risk += 25
            notes.append("Direct internet egress from legacy clinical devices enables C2 callbacks and unmonitored ePHI exfiltration")
        if not item.get("dicom_hl7_tls_wrapped", False):
            risk += 20
            notes.append("Cleartext DICOM and HL7 traffic exposes patient ePHI to on-path interception and tampering")
        if not item.get("passive_iomt_nac_profiling", False):
            risk += 15
            notes.append("Lack of passive IoMT profiling leaves unmanaged legacy medical gear uninventoried and unguarded")
        if not item.get("clinical_lateral_probe_siem", False):
            risk += 10
            notes.append("East-west SMB/RDP lateral movement probes into clinical VLANs are not alerted in SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "clinical_iomt_enclave": str(item.get("clinical_iomt_enclave", "unknown")),
            "iomt_security_stack": str(item.get("iomt_security_stack", "unknown")),
            "clinical_vlan_vrf_isolated": bool(item.get("clinical_vlan_vrf_isolated", False)),
            "zero_direct_internet_egress": bool(item.get("zero_direct_internet_egress", False)),
            "dicom_hl7_tls_wrapped": bool(item.get("dicom_hl7_tls_wrapped", False)),
            "passive_iomt_nac_profiling": bool(item.get("passive_iomt_nac_profiling", False)),
            "clinical_lateral_probe_siem": bool(item.get("clinical_lateral_probe_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_healthcare_iomt_dicom_hl7_clinical_vlan_isolation_auditor",
        "standards": ["HIPAA Security Rule", "NIST SP 1800-8 (Medical Device Security)", "FDA Cybersecurity Guidance"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Healthcare Medical IoMT (DICOM / HL7) Clinical VLAN Isolation Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Clinical Enclaves Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| Clinical Enclave | Security Stack | VRF Isolated | Zero Internet | TLS DICOM/HL7 | Passive NAC | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['clinical_iomt_enclave']} | {r['iomt_security_stack']} | "
            f"{'Yes' if r['clinical_vlan_vrf_isolated'] else 'No'} | "
            f"{'Yes' if r['zero_direct_internet_egress'] else 'No'} | "
            f"{'Yes' if r['dicom_hl7_tls_wrapped'] else 'No'} | "
            f"{'Yes' if r['passive_iomt_nac_profiling'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/healthcare-iomt-dicom-hl7-clinical-sec/audit")
async def api_audit_iomt_clinical(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_healthcare_iomt_clinical(body.get("items"))


@router.post("/network/healthcare-iomt-dicom-hl7-clinical-sec.md", response_class=PlainTextResponse)
async def md_audit_iomt_clinical(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_healthcare_iomt_clinical(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
