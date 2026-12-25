"""Enterprise DWDM / 400G-ZR+ Coherent Optical L1 Encryption & OTDR Tap Auditor.

Evaluates inter-datacenter DWDM optical transponders and 400G-ZR/ZR+ coherent
pluggables (Ciena Waveserver, Cisco NCS 1000, Infinera GX, Adva FSP 3000) for
wire-speed FIPS 140-3 Layer-1 AES-256-GCM encryption, automated ephemeral key
rotation, continuous OTDR optical-attenuation fiber-tap intrusion detection,
isolated Optical Supervisory Channel (OSC) / NMS management VRFs, and SOC SIEM
fiber-tamper alarming. Aligned with FIPS 140-3 & NIST SP 800-53 SC-8.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_DWDM_OPTICAL = [
    ("dwdm_span_domain", "Enterprise DWDM / 400G-ZR+ coherent optical DCI span domain", "text"),
    ("optical_platform_stack", "Optical Stack (Ciena Waveserver 5, Cisco NCS 1010, Infinera GX, 400G-ZR+)", "text"),
    ("fips140_l1_aes256_gcm_active", "Wire-speed FIPS 140-3 Layer-1 AES-256-GCM optical encryption enabled on all wavelengths", "bool"),
    ("otdr_optical_loss_tap_detect", "Continuous OTDR & dB optical-power monitoring alerts on >0.5dB macro-bend fiber taps", "bool"),
    ("automated_ephemeral_key_rotate", "Automated sub-hourly ephemeral DH/PQC-hybrid optical key rotation enforced", "bool"),
    ("osc_optical_nms_vrf_isolated", "Optical Supervisory Channel (OSC) & transponder NMS isolated on OOB management VRF", "bool"),
    ("fiber_tamper_loss_siem_alerts", "Optical tap-loss anomalies, key-exchange failures & span cuts alert NOC & SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified DWDM / 400G-ZR+ optical Layer-1 security findings", "text"),
]

_DEMO_DWDM = [
    {
        "dwdm_span_domain": "prod-dci-east-west-400gzr-dwdm",
        "optical_platform_stack": "Ciena Waveserver 5 / Cisco NCS (FIPS L1 AES-256-GCM + OTDR Tap Detect + OOB OSC)",
        "fips140_l1_aes256_gcm_active": True,
        "otdr_optical_loss_tap_detect": True,
        "automated_ephemeral_key_rotate": True,
        "osc_optical_nms_vrf_isolated": True,
        "fiber_tamper_loss_siem_alerts": True,
    },
    {
        "dwdm_span_domain": "legacy-unencrypted-metro-darkfiber",
        "optical_platform_stack": "Cleartext Leased Metro Wavelength (No L1 Crypto / No OTDR / Shared NMS)",
        "fips140_l1_aes256_gcm_active": False,
        "otdr_optical_loss_tap_detect": False,
        "automated_ephemeral_key_rotate": False,
        "osc_optical_nms_vrf_isolated": False,
        "fiber_tamper_loss_siem_alerts": False,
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


def audit_dwdm_400gzr_optical(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_DWDM
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("fips140_l1_aes256_gcm_active", False):
            risk += 30
            notes.append("Unencrypted DWDM/400G-ZR wavelengths expose full inter-datacenter replication traffic to passive clip-on fiber taps")
        if not item.get("otdr_optical_loss_tap_detect", False):
            risk += 25
            notes.append("Absent OTDR and optical-power attenuation monitoring leaves physical macro-bend fiber taps undetected")
        if not item.get("automated_ephemeral_key_rotate", False):
            risk += 20
            notes.append("Static optical PSKs without frequent ephemeral key rotation weaken forward secrecy on high-rate 400G spans")
        if not item.get("osc_optical_nms_vrf_isolated", False):
            risk += 15
            notes.append("In-band optical transponder NMS exposes DWDM wavelength provisioning and crypto keys to LAN compromise")
        if not item.get("fiber_tamper_loss_siem_alerts", False):
            risk += 10
            notes.append("Sudden dB attenuation spikes and optical crypto alarms are not correlated in SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "dwdm_span_domain": str(item.get("dwdm_span_domain", "unknown")),
            "optical_platform_stack": str(item.get("optical_platform_stack", "unknown")),
            "fips140_l1_aes256_gcm_active": bool(item.get("fips140_l1_aes256_gcm_active", False)),
            "otdr_optical_loss_tap_detect": bool(item.get("otdr_optical_loss_tap_detect", False)),
            "automated_ephemeral_key_rotate": bool(item.get("automated_ephemeral_key_rotate", False)),
            "osc_optical_nms_vrf_isolated": bool(item.get("osc_optical_nms_vrf_isolated", False)),
            "fiber_tamper_loss_siem_alerts": bool(item.get("fiber_tamper_loss_siem_alerts", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_dwdm_400gzr_coherent_optical_otdr_fiber_tap_auditor",
        "standards": ["FIPS 140-3", "NIST SP 800-53 SC-8", "OIF 400ZR+"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise DWDM / 400G-ZR+ Coherent Optical L1 & OTDR Tap Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Optical Spans Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| Optical Span | Platform Stack | FIPS L1 AES | OTDR Tap | Key Rotate | OOB OSC | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['dwdm_span_domain']} | {r['optical_platform_stack']} | "
            f"{'Yes' if r['fips140_l1_aes256_gcm_active'] else 'No'} | "
            f"{'Yes' if r['otdr_optical_loss_tap_detect'] else 'No'} | "
            f"{'Yes' if r['automated_ephemeral_key_rotate'] else 'No'} | "
            f"{'Yes' if r['osc_optical_nms_vrf_isolated'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/dwdm-400gzr-otdr-fibertap-sec/audit")
async def api_audit_dwdm_optical(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_dwdm_400gzr_optical(body.get("items"))


@router.post("/network/dwdm-400gzr-otdr-fibertap-sec.md", response_class=PlainTextResponse)
async def md_audit_dwdm_optical(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_dwdm_400gzr_optical(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
