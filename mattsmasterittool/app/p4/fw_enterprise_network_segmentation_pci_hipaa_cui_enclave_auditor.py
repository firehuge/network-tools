"""Enterprise Regulated Enclave Segmentation (PCI CDE / HIPAA ePHI / CMMC CUI) Auditor.

Evaluates regulated network enclaves for strict default-deny boundary firewalls,
zero direct internet ingress/egress, semi-annual penetration-tested segmentation
proof (PCI 11.4.5), dedicated enclave jump/logging infrastructure, and SIEM
enclave-boundary alerting.
Aligned with PCI-DSS v4.0.1 Req 1.3 & 11.4.5, NIST SP 800-171 (3.13.1), and HIPAA.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_REG_ENCLAVE = [
    ("enclave_name", "Regulated network enclave name (PCI CDE, CMMC CUI, HIPAA ePHI)", "text"),
    ("compliance_regime", "Regime (PCI-DSS v4.0.1 CDE, CMMC L2 CUI Enclave, HIPAA ePHI Zone)", "text"),
    ("default_deny_boundary_fw", "Dedicated stateful boundary firewall enforces explicit default-deny in & out", "bool"),
    ("zero_direct_internet_routes", "Zero direct internet ingress or unproxied outbound egress from enclave hosts", "bool"),
    ("pentest_seg_verified_6m", "Independent segmentation penetration test passed within last 6 months", "bool"),
    ("dedicated_enclave_jump_log", "Enclave uses isolated MFA jump host & FIPS-validated local log forwarder", "bool"),
    ("enclave_crossings_siem", "Every allowed & denied enclave boundary crossing streamed to SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified regulated enclave segmentation findings", "text"),
]

_DEMO_ENCLAVE = [
    {
        "enclave_name": "prod-cui-govcloud-enclave-01",
        "compliance_regime": "CMMC L2 CUI + PCI-DSS v4.0.1 CDE",
        "default_deny_boundary_fw": True,
        "zero_direct_internet_routes": True,
        "pentest_seg_verified_6m": True,
        "dedicated_enclave_jump_log": True,
        "enclave_crossings_siem": True,
    },
    {
        "enclave_name": "flat-corp-vlan-hosting-cardholder",
        "compliance_regime": "Unsegmented PCI CDE / CUI Flat LAN",
        "default_deny_boundary_fw": False,
        "zero_direct_internet_routes": False,
        "pentest_seg_verified_6m": False,
        "dedicated_enclave_jump_log": False,
        "enclave_crossings_siem": False,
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


def audit_regulated_enclave_segmentation(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_ENCLAVE
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("default_deny_boundary_fw", False):
            risk += 30
            notes.append("Regulated enclave lacks dedicated default-deny boundary firewall (scope sprawl)")
        if not item.get("zero_direct_internet_routes", False):
            risk += 25
            notes.append("Regulated CDE/CUI hosts have direct internet routing or unproxied egress")
        if not item.get("pentest_seg_verified_6m", False):
            risk += 20
            notes.append("Segmentation controls not validated by independent pen-test within 6 months")
        if not item.get("dedicated_enclave_jump_log", False):
            risk += 15
            notes.append("Enclave lacks dedicated MFA jump host or FIPS-validated log collector")
        if not item.get("enclave_crossings_siem", False):
            risk += 10
            notes.append("Enclave boundary crossing logs not streamed to SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "enclave_name": str(item.get("enclave_name", "unknown")),
            "compliance_regime": str(item.get("compliance_regime", "unknown")),
            "default_deny_boundary_fw": bool(item.get("default_deny_boundary_fw", False)),
            "zero_direct_internet_routes": bool(item.get("zero_direct_internet_routes", False)),
            "pentest_seg_verified_6m": bool(item.get("pentest_seg_verified_6m", False)),
            "dedicated_enclave_jump_log": bool(item.get("dedicated_enclave_jump_log", False)),
            "enclave_crossings_siem": bool(item.get("enclave_crossings_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_network_segmentation_pci_hipaa_cui_enclave_auditor",
        "standards": ["PCI-DSS v4.0.1 Req 1.3 & 11.4.5", "NIST SP 800-171 (3.13.1)", "HIPAA Security Rule"],
        "total_enclaves": len(results),
        "critical_enclaves": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Regulated Enclave Segmentation (PCI CDE / HIPAA / CMMC CUI) Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Enclaves Audited:** {report['total_enclaves']} ({report['critical_enclaves']} critical)",
        "",
        "| Enclave | Regime | Default Deny | No Direct Inet | 6m PenTest | Enclave Jump | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['enclave_name']} | {r['compliance_regime']} | "
            f"{'Yes' if r['default_deny_boundary_fw'] else 'No'} | "
            f"{'Yes' if r['zero_direct_internet_routes'] else 'No'} | "
            f"{'Yes' if r['pentest_seg_verified_6m'] else 'No'} | "
            f"{'Yes' if r['dedicated_enclave_jump_log'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/regulated-enclave-cde-cui-seg/audit")
async def api_audit_reg_enclave(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_regulated_enclave_segmentation(body.get("items"))


@router.post("/network/regulated-enclave-cde-cui-seg.md", response_class=PlainTextResponse)
async def md_audit_reg_enclave(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_regulated_enclave_segmentation(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
