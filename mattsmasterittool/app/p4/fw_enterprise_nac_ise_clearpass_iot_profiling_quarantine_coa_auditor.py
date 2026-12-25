"""Enterprise NAC (Cisco ISE / Aruba ClearPass / Forescout) IoT & CoA Auditor.

Evaluates enterprise Network Access Control (NAC) platforms for active RADIUS
CoA (RFC 5176) dynamic quarantine on EDR/posture failures, continuous IoT/OT
behavioral profiling defeating MAC-spoofing impersonation, EAP-TLS certificate
auth (eliminating PEAP/MSCHAPv2 relay), redundant PAN/PSN HA with critical-VLAN
survivability, and SIEM NAC-quarantine/MAC-spoof alerting.
Aligned with NIST SP 800-207 Zero Trust Architecture & RFC 5176 RADIUS CoA.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_NAC_COA = [
    ("nac_deployment_domain", "Enterprise NAC (Cisco ISE / Aruba ClearPass / Forescout) enforcement domain", "text"),
    ("nac_platform_stack", "NAC Stack (Cisco ISE 3.3, Aruba ClearPass 6.12, Forescout eyeSight + EDR pxGrid)", "text"),
    ("eap_tls_cert_no_mschapv2", "EAP-TLS mutual X.509 certificate auth enforced (legacy PEAP/MSCHAPv2 disabled)", "bool"),
    ("radius_coa_edr_quarantine", "Automated RADIUS CoA (RFC 5176) instantly quarantines EDR-compromised/noncompliant hosts", "bool"),
    ("iot_profiling_mac_spoof_guard", "Continuous IoT/printer/OT profiling detects & blocks MAC-address spoofing impersonation", "bool"),
    ("ha_psn_critical_vlan_tested", "Multi-node PAN/PSN HA cluster with tested critical-VLAN failover prevents auth outages", "bool"),
    ("nac_quarantine_spoof_siem", "NAC CoA quarantines, MAC-spoof anomalies & EAP auth failures stream to SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified enterprise NAC, IoT profiling & CoA quarantine findings", "text"),
]

_DEMO_NAC = [
    {
        "nac_deployment_domain": "prod-cisco-ise-eaptls-pxgrid-coa",
        "nac_platform_stack": "Cisco ISE 3.3 HA + CrowdStrike pxGrid (EAP-TLS + CoA Quarantine + IoT Profiling)",
        "eap_tls_cert_no_mschapv2": True,
        "radius_coa_edr_quarantine": True,
        "iot_profiling_mac_spoof_guard": True,
        "ha_psn_critical_vlan_tested": True,
        "nac_quarantine_spoof_siem": True,
    },
    {
        "nac_deployment_domain": "legacy-peap-mab-static-monitor-nac",
        "nac_platform_stack": "Monitor-Only NAC (PEAP-MSCHAPv2 / Static MAB Whitelist / Single Node / No CoA)",
        "eap_tls_cert_no_mschapv2": False,
        "radius_coa_edr_quarantine": False,
        "iot_profiling_mac_spoof_guard": False,
        "ha_psn_critical_vlan_tested": False,
        "nac_quarantine_spoof_siem": False,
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


def audit_nac_ise_clearpass_iot_coa(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_NAC
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("eap_tls_cert_no_mschapv2", False):
            risk += 30
            notes.append("PEAP/MSCHAPv2 enables evil-twin NTLMv2 credential capture and offline hash cracking")
        if not item.get("radius_coa_edr_quarantine", False):
            risk += 25
            notes.append("Missing RADIUS CoA EDR integration lets compromised workstations keep LAN access until manual port shut")
        if not item.get("iot_profiling_mac_spoof_guard", False):
            risk += 20
            notes.append("Static MAB MAC allowlists without behavioral profiling allow trivial printer/phone MAC cloning")
        if not item.get("ha_psn_critical_vlan_tested", False):
            risk += 15
            notes.append("Single-node NAC without tested critical-VLAN survivability risks campus-wide outage during patching")
        if not item.get("nac_quarantine_spoof_siem", False):
            risk += 10
            notes.append("NAC CoA quarantines and MAC-spoof anomalies not correlated in SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "nac_deployment_domain": str(item.get("nac_deployment_domain", "unknown")),
            "nac_platform_stack": str(item.get("nac_platform_stack", "unknown")),
            "eap_tls_cert_no_mschapv2": bool(item.get("eap_tls_cert_no_mschapv2", False)),
            "radius_coa_edr_quarantine": bool(item.get("radius_coa_edr_quarantine", False)),
            "iot_profiling_mac_spoof_guard": bool(item.get("iot_profiling_mac_spoof_guard", False)),
            "ha_psn_critical_vlan_tested": bool(item.get("ha_psn_critical_vlan_tested", False)),
            "nac_quarantine_spoof_siem": bool(item.get("nac_quarantine_spoof_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_nac_ise_clearpass_iot_profiling_quarantine_coa_auditor",
        "standards": ["NIST SP 800-207 Zero Trust", "RFC 5176 RADIUS CoA"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise NAC (Cisco ISE / Aruba ClearPass / Forescout) IoT & CoA Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **NAC Domains Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| NAC Domain | Stack | EAP-TLS | CoA Quar | IoT Profile | HA Tested | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['nac_deployment_domain']} | {r['nac_platform_stack']} | "
            f"{'Yes' if r['eap_tls_cert_no_mschapv2'] else 'No'} | "
            f"{'Yes' if r['radius_coa_edr_quarantine'] else 'No'} | "
            f"{'Yes' if r['iot_profiling_mac_spoof_guard'] else 'No'} | "
            f"{'Yes' if r['ha_psn_critical_vlan_tested'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/nac-ise-clearpass-iot-coa-sec/audit")
async def api_audit_nac_coa(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_nac_ise_clearpass_iot_coa(body.get("items"))


@router.post("/network/nac-ise-clearpass-iot-coa-sec.md", response_class=PlainTextResponse)
async def md_audit_nac_coa(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_nac_ise_clearpass_iot_coa(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
