"""Enterprise Retail / Branch POS & PCI-DSS v4.0 CDE Network Segmentation Auditor.

Evaluates PCI-DSS v4.0 Req 1 & 11.4.5 Cardholder Data Environments (CDE) for
stateful default-deny isolation from corporate/guest/internet zones, semi-annual
independent segmentation testing, strict payment-processor-only egress from POS
terminals, wireless-to-CDE firewall boundary + WIPS rogue-AP suppression, and
SIEM CDE-boundary-violation alerting.
Aligned with PCI-DSS v4.0 Requirements 1.2, 1.3, 1.4 & 11.4.5.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_PCI_CDE = [
    ("cde_enclave_site", "Enterprise PCI-DSS CDE enclave or retail POS store cohort", "text"),
    ("cde_fw_stack", "CDE Firewall Stack (FortiGate Retail SD-WAN, PAN-OS CDE Vsys, Meraki MX)", "text"),
    ("default_deny_cde_isolated", "Stateful default-deny firewall strictly isolates CDE/POS VLANs from corp & guest", "bool"),
    ("semiannual_seg_pentest_passed", "Independent PCI-DSS Req 11.4.5 segmentation-bypass test passed within 6 months", "bool"),
    ("pos_egress_processor_only", "POS terminals have zero general internet access (allowlisted payment gateway IPs only)", "bool"),
    ("wireless_cde_fw_and_wips", "Strict firewall mediates any wireless-to-CDE path and WIPS suppresses rogue APs", "bool"),
    ("cde_boundary_drops_siem", "All CDE firewall denies, rule edits and rogue-AP detections alert SOC via SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified PCI-DSS v4.0 CDE / POS network segmentation findings", "text"),
]

_DEMO_PCI_CDE = [
    {
        "cde_enclave_site": "retail-pos-cde-vsys-pci-v4",
        "cde_fw_stack": "PAN-OS Dedicated CDE Vsys + FortiAP WIPS (Processor-Only Egress + Semi-Annual Test)",
        "default_deny_cde_isolated": True,
        "semiannual_seg_pentest_passed": True,
        "pos_egress_processor_only": True,
        "wireless_cde_fw_and_wips": True,
        "cde_boundary_drops_siem": True,
    },
    {
        "cde_enclave_site": "branch-flat-pos-corp-shared-vlan",
        "cde_fw_stack": "Shared Corp/POS VLAN (Direct Internet Egress / No 11.4.5 Segmentation Test)",
        "default_deny_cde_isolated": False,
        "semiannual_seg_pentest_passed": False,
        "pos_egress_processor_only": False,
        "wireless_cde_fw_and_wips": False,
        "cde_boundary_drops_siem": False,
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


def audit_pci_cde_pos_segmentation(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_PCI_CDE
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("default_deny_cde_isolated", False):
            risk += 35
            notes.append("Unsegmented CDE/POS VLAN pulls entire corporate network into PCI-DSS audit scope")
        if not item.get("pos_egress_processor_only", False):
            risk += 25
            notes.append("General outbound internet from POS/CDE allows card-skimmer malware exfiltration")
        if not item.get("semiannual_seg_pentest_passed", False):
            risk += 15
            notes.append("Overdue/missing PCI-DSS Req 11.4.5 semi-annual segmentation validation test")
        if not item.get("wireless_cde_fw_and_wips", False):
            risk += 15
            notes.append("Unmediated wireless-to-CDE path or missing rogue-AP WIPS suppression")
        if not item.get("cde_boundary_drops_siem", False):
            risk += 10
            notes.append("CDE boundary firewall violations and rule changes not streamed to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "cde_enclave_site": str(item.get("cde_enclave_site", "unknown")),
            "cde_fw_stack": str(item.get("cde_fw_stack", "unknown")),
            "default_deny_cde_isolated": bool(item.get("default_deny_cde_isolated", False)),
            "semiannual_seg_pentest_passed": bool(item.get("semiannual_seg_pentest_passed", False)),
            "pos_egress_processor_only": bool(item.get("pos_egress_processor_only", False)),
            "wireless_cde_fw_and_wips": bool(item.get("wireless_cde_fw_and_wips", False)),
            "cde_boundary_drops_siem": bool(item.get("cde_boundary_drops_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_branch_pos_pci_cde_cardholder_network_segmentation_auditor",
        "standards": ["PCI-DSS v4.0 Req 1.2/1.3/1.4", "PCI-DSS v4.0 Req 11.4.5"],
        "total_enclaves": len(results),
        "critical_enclaves": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Retail / Branch POS & PCI-DSS v4.0 CDE Network Segmentation Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **CDE Enclaves Audited:** {report['total_enclaves']} ({report['critical_enclaves']} critical)",
        "",
        "| CDE Enclave | FW Stack | Isolated | 11.4.5 Test | Proc-Only | Wireless/WIPS | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['cde_enclave_site']} | {r['cde_fw_stack']} | "
            f"{'Yes' if r['default_deny_cde_isolated'] else 'No'} | "
            f"{'Yes' if r['semiannual_seg_pentest_passed'] else 'No'} | "
            f"{'Yes' if r['pos_egress_processor_only'] else 'No'} | "
            f"{'Yes' if r['wireless_cde_fw_and_wips'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/pci-cde-pos-network-segmentation/audit")
async def api_audit_pci_cde(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_pci_cde_pos_segmentation(body.get("items"))


@router.post("/network/pci-cde-pos-network-segmentation.md", response_class=PlainTextResponse)
async def md_audit_pci_cde(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_pci_cde_pos_segmentation(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
