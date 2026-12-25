"""Payment HSM & PCI-DSS Cardholder Data Environment (CDE) Segmentation Auditor.

Evaluates PCI-DSS v4.0.1 CDE and payment HSM enclaves for stateful dual-tier
firewall isolation, zero direct internet access, TLS 1.3/mTLS on payment
switch links, semi-annual segmentation test evidence, and OOB HSM management.
Aligned with PCI-DSS v4.0.1 Req 1 & 4, and NIST SP 800-53 SC-7.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_PCI_HSM = [
    ("cde_enclave", "PCI-DSS CDE or payment HSM enclave name", "text"),
    ("hsm_platform", "Platform (Thales payShield, Futurex, AWS Payment Crypto)", "text"),
    ("stateful_cde_isolation", "Stateful firewall enforces deny-all ingress/egress around CDE/HSM VLAN", "bool"),
    ("zero_direct_internet", "Zero direct internet ingress or egress permitted from CDE/HSM subnet", "bool"),
    ("payment_switch_tls13_mtls", "Payment switch & HSM host links enforce TLS 1.3 + mTLS", "bool"),
    ("semiannual_seg_test_current", "Semi-annual PCI segmentation penetration-test evidence is current", "bool"),
    ("hsm_oob_mgmt_only", "HSM admin consoles restricted to dedicated OOB management VLAN + MFA", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified PCI-DSS CDE & HSM segmentation findings", "text"),
]

_DEMO_PCI_HSM = [
    {
        "cde_enclave": "prod-pci-cde-payshield-hsm",
        "hsm_platform": "Thales payShield 10K",
        "stateful_cde_isolation": True,
        "zero_direct_internet": True,
        "payment_switch_tls13_mtls": True,
        "semiannual_seg_test_current": True,
        "hsm_oob_mgmt_only": True,
    },
    {
        "cde_enclave": "legacy-pos-shared-server-vlan",
        "hsm_platform": "Legacy Payment Switch",
        "stateful_cde_isolation": False,
        "zero_direct_internet": False,
        "payment_switch_tls13_mtls": False,
        "semiannual_seg_test_current": False,
        "hsm_oob_mgmt_only": False,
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


def audit_pci_cde_hsm_segmentation(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_PCI_HSM
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("stateful_cde_isolation", False):
            risk += 25
            notes.append("CDE/HSM VLAN lacks stateful deny-all firewall isolation")
        if not item.get("zero_direct_internet", False):
            risk += 25
            notes.append("Direct internet ingress or egress permitted from PCI CDE/HSM subnet")
        if not item.get("payment_switch_tls13_mtls", False):
            risk += 20
            notes.append("Payment switch or HSM links lack TLS 1.3/mTLS encryption")
        if not item.get("semiannual_seg_test_current", False):
            risk += 15
            notes.append("Semi-annual PCI segmentation test evidence is missing or expired")
        if not item.get("hsm_oob_mgmt_only", False):
            risk += 15
            notes.append("HSM management console reachable outside dedicated OOB VLAN")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "cde_enclave": str(item.get("cde_enclave", "unknown")),
            "hsm_platform": str(item.get("hsm_platform", "unknown")),
            "stateful_cde_isolation": bool(item.get("stateful_cde_isolation", False)),
            "zero_direct_internet": bool(item.get("zero_direct_internet", False)),
            "payment_switch_tls13_mtls": bool(item.get("payment_switch_tls13_mtls", False)),
            "semiannual_seg_test_current": bool(item.get("semiannual_seg_test_current", False)),
            "hsm_oob_mgmt_only": bool(item.get("hsm_oob_mgmt_only", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_hardware_hsm_payment_switch_pci_cde_segmentation_auditor",
        "standards": ["PCI-DSS v4.0.1 Req 1 & 4", "NIST SP 800-53 SC-7"],
        "total_enclaves": len(results),
        "critical_enclaves": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Payment HSM & PCI-DSS CDE Network Segmentation Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Enclaves Audited:** {report['total_enclaves']} ({report['critical_enclaves']} critical)",
        "",
        "| Enclave | Platform | Stateful Iso | Zero Inet | Switch mTLS | Seg Test | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['cde_enclave']} | {r['hsm_platform']} | "
            f"{'Yes' if r['stateful_cde_isolation'] else 'No'} | "
            f"{'Yes' if r['zero_direct_internet'] else 'No'} | "
            f"{'Yes' if r['payment_switch_tls13_mtls'] else 'No'} | "
            f"{'Yes' if r['semiannual_seg_test_current'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/pci-cde-hsm-network-segmentation/audit")
async def api_audit_pci_hsm(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_pci_cde_hsm_segmentation(body.get("items"))


@router.post("/network/pci-cde-hsm-network-segmentation.md", response_class=PlainTextResponse)
async def md_audit_pci_hsm(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_pci_cde_hsm_segmentation(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
