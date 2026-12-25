"""Enterprise ERP (SAP S/4HANA / Oracle EBS) Financial Enclave Network Auditor.

Evaluates SOX-scoped financial ERP enclaves for dedicated firewall zoning,
SNC/TLS encryption on RFC/DIAG ports, zero direct internet or flat user-LAN
exposure, DMZ MFT-only batch EDI transfers, and PAM bastion-only admin access.
Aligned with SOX ITGC, NIST SP 800-53 SC-7, and CISA ERP Hardening Guidance.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_ERP_ENCLAVE = [
    ("erp_enclave", "Financial ERP enclave or SOX network zone name", "text"),
    ("erp_platform", "ERP platform (SAP S/4HANA, Oracle EBS, Dynamics)", "text"),
    ("dedicated_sox_fw_zone", "Isolated in dedicated SOX financial firewall zone", "bool"),
    ("snc_tls_rfc_encrypted", "ERP GUI/RFC/DIAG application ports encrypted via SNC/TLS", "bool"),
    ("zero_direct_internet", "ERP app and DB tiers have zero direct internet routing", "bool"),
    ("edi_via_dmz_mft_only", "External bank/EDI batch feeds brokered via DMZ MFT only", "bool"),
    ("admin_via_pam_bastion", "Basis/DBA privileged admin access strictly via PAM bastion", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "SOX network posture grade (A-F)", "text"),
    ("findings", "Identified ERP financial-enclave findings", "text"),
]

_DEMO_ERPS = [
    {
        "erp_enclave": "sox-prod-sap-s4hana-ash",
        "erp_platform": "SAP S/4HANA",
        "dedicated_sox_fw_zone": True,
        "snc_tls_rfc_encrypted": True,
        "zero_direct_internet": True,
        "edi_via_dmz_mft_only": True,
        "admin_via_pam_bastion": True,
    },
    {
        "erp_enclave": "legacy-oracle-ebs-flat",
        "erp_platform": "Oracle E-Business Suite",
        "dedicated_sox_fw_zone": False,
        "snc_tls_rfc_encrypted": False,
        "zero_direct_internet": False,
        "edi_via_dmz_mft_only": False,
        "admin_via_pam_bastion": False,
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


def audit_erp_financial_enclave(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_ERPS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("dedicated_sox_fw_zone", False):
            risk += 25
            notes.append("SOX ERP servers share flat corporate VLAN without dedicated zone")
        if not item.get("snc_tls_rfc_encrypted", False):
            risk += 25
            notes.append("Cleartext SAP DIAG/RFC or ERP protocol traffic on wire")
        if not item.get("zero_direct_internet", False):
            risk += 20
            notes.append("ERP app/DB tier has direct outbound or inbound internet routing")
        if not item.get("edi_via_dmz_mft_only", False):
            risk += 15
            notes.append("External bank/EDI transfers bypass DMZ MFT gateway")
        if not item.get("admin_via_pam_bastion", False):
            risk += 15
            notes.append("Basis/DBA admin ports reachable outside PAM bastion")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "erp_enclave": str(item.get("erp_enclave", "unknown")),
            "erp_platform": str(item.get("erp_platform", "unknown")),
            "dedicated_sox_fw_zone": bool(item.get("dedicated_sox_fw_zone", False)),
            "snc_tls_rfc_encrypted": bool(item.get("snc_tls_rfc_encrypted", False)),
            "zero_direct_internet": bool(item.get("zero_direct_internet", False)),
            "edi_via_dmz_mft_only": bool(item.get("edi_via_dmz_mft_only", False)),
            "admin_via_pam_bastion": bool(item.get("admin_via_pam_bastion", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_erp_sap_oracle_financial_enclave_auditor",
        "standards": ["SOX ITGC", "NIST SP 800-53 SC-7", "CISA ERP Hardening"],
        "total_enclaves": len(results),
        "critical_enclaves": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise ERP Financial Enclave Network Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **ERP Enclaves Audited:** {report['total_enclaves']} ({report['critical_enclaves']} critical)",
        "",
        "| ERP Enclave | Platform | SOX Zone | SNC/TLS | No Inet | DMZ MFT | PAM Admin | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['erp_enclave']} | {r['erp_platform']} | "
            f"{'Yes' if r['dedicated_sox_fw_zone'] else 'No'} | "
            f"{'Yes' if r['snc_tls_rfc_encrypted'] else 'No'} | "
            f"{'Yes' if r['zero_direct_internet'] else 'No'} | "
            f"{'Yes' if r['edi_via_dmz_mft_only'] else 'No'} | "
            f"{'Yes' if r['admin_via_pam_bastion'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/erp-sap-financial-enclave/audit")
async def api_audit_erp_enclave(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_erp_financial_enclave(body.get("items"))


@router.post("/network/erp-sap-financial-enclave.md", response_class=PlainTextResponse)
async def md_audit_erp_enclave(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_erp_financial_enclave(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
