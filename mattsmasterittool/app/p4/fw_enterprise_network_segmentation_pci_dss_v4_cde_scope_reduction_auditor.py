"""Enterprise PCI DSS v4.0 CDE Firewall Segmentation & Scope-Reduction Auditor.

Evaluates payment/Cardholder Data Environment (CDE) firewalls for strict
default-deny CDE-to-corporate/untrusted isolation (Req 1.2/1.3), zero direct
inbound internet-to-CDE database/app routes (enforcing DMZ mediation),
semi-annual pen-tested segmentation verification (Req 11.4.5), strict outbound
CDE egress allowlisting (Req 1.3.2), and SIEM CDE-boundary violation alerting.
Aligned with PCI DSS v4.0 Req 1 & 11.4.5 and NIST SP 800-53 SC-7.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_PCI_CDE = [
    ("cde_enclave_name", "Enterprise PCI DSS v4.0 Cardholder Data Environment (CDE) firewall enclave", "text"),
    ("cde_fw_stack", "CDE Firewall Stack (Palo Alto PA-Series, FortiGate, Check Point, AWS Network FW)", "text"),
    ("default_deny_cde_corp_isolation", "Default-deny firewall policy isolates CDE from corporate/untrusted VLANs (Req 1.2/1.3)", "bool"),
    ("no_direct_inet_to_cde_dmz_only", "Zero direct inbound internet-to-CDE routes; all payment traffic mediated via hardened DMZ", "bool"),
    ("strict_outbound_cde_egress_cap", "Strict outbound CDE egress allowlist blocks unauthorized internet/DNS/card-data exfil", "bool"),
    ("biannual_pentest_seg_verified", "Semi-annual segmentation penetration test passed with zero cross-zone leak paths (Req 11.4.5)", "bool"),
    ("cde_boundary_violation_siem", "CDE firewall denies, rule edits and boundary anomalies alert SOC SIEM in real time", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified PCI DSS v4.0 CDE firewall segmentation & scope-reduction findings", "text"),
]

_DEMO_PCI = [
    {
        "cde_enclave_name": "prod-payment-cde-panos-dmz-isolated",
        "cde_fw_stack": "Palo Alto PA-5400 HA (Default-Deny CDE + DMZ Proxy + Strict Egress + Req 11.4.5)",
        "default_deny_cde_corp_isolation": True,
        "no_direct_inet_to_cde_dmz_only": True,
        "strict_outbound_cde_egress_cap": True,
        "biannual_pentest_seg_verified": True,
        "cde_boundary_violation_siem": True,
    },
    {
        "cde_enclave_name": "legacy-pos-flat-corp-open-egress",
        "cde_fw_stack": "Flat Corp/POS Subnet (Direct Inet DB Port / Any-Any Outbound / Untested Scope)",
        "default_deny_cde_corp_isolation": False,
        "no_direct_inet_to_cde_dmz_only": False,
        "strict_outbound_cde_egress_cap": False,
        "biannual_pentest_seg_verified": False,
        "cde_boundary_violation_siem": False,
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


def audit_pci_dss_v4_cde_segmentation(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_PCI
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("default_deny_cde_corp_isolation", False):
            risk += 30
            notes.append("Flat corporate-to-CDE reachability drags entire enterprise network into PCI DSS v4.0 audit scope")
        if not item.get("no_direct_inet_to_cde_dmz_only", False):
            risk += 25
            notes.append("Direct inbound internet access into CDE violates PCI DSS Req 1.3.1 DMZ mediation requirement")
        if not item.get("strict_outbound_cde_egress_cap", False):
            risk += 20
            notes.append("Unrestricted outbound CDE egress lets payment skimmers/malware exfiltrate PAN data")
        if not item.get("biannual_pentest_seg_verified", False):
            risk += 15
            notes.append("Missing semi-annual segmentation penetration test fails PCI DSS v4.0 Req 11.4.5")
        if not item.get("cde_boundary_violation_siem", False):
            risk += 10
            notes.append("CDE boundary firewall denies and policy changes not alerted in SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "cde_enclave_name": str(item.get("cde_enclave_name", "unknown")),
            "cde_fw_stack": str(item.get("cde_fw_stack", "unknown")),
            "default_deny_cde_corp_isolation": bool(item.get("default_deny_cde_corp_isolation", False)),
            "no_direct_inet_to_cde_dmz_only": bool(item.get("no_direct_inet_to_cde_dmz_only", False)),
            "strict_outbound_cde_egress_cap": bool(item.get("strict_outbound_cde_egress_cap", False)),
            "biannual_pentest_seg_verified": bool(item.get("biannual_pentest_seg_verified", False)),
            "cde_boundary_violation_siem": bool(item.get("cde_boundary_violation_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_network_segmentation_pci_dss_v4_cde_scope_reduction_auditor",
        "standards": ["PCI DSS v4.0 Req 1 & 11.4.5", "NIST SP 800-53 SC-7"],
        "total_enclaves": len(results),
        "critical_enclaves": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise PCI DSS v4.0 CDE Firewall Segmentation & Scope-Reduction Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **CDE Enclaves Audited:** {report['total_enclaves']} ({report['critical_enclaves']} critical)",
        "",
        "| CDE Enclave | Stack | Default-Deny | DMZ Only | Strict Egress | Pen-Tested | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['cde_enclave_name']} | {r['cde_fw_stack']} | "
            f"{'Yes' if r['default_deny_cde_corp_isolation'] else 'No'} | "
            f"{'Yes' if r['no_direct_inet_to_cde_dmz_only'] else 'No'} | "
            f"{'Yes' if r['strict_outbound_cde_egress_cap'] else 'No'} | "
            f"{'Yes' if r['biannual_pentest_seg_verified'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/pci-dss-v4-cde-segmentation-sec/audit")
async def api_audit_pci_cde(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_pci_dss_v4_cde_segmentation(body.get("items"))


@router.post("/network/pci-dss-v4-cde-segmentation-sec.md", response_class=PlainTextResponse)
async def md_audit_pci_cde(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_pci_dss_v4_cde_segmentation(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
