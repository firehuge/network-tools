"""Enterprise Network DLP (ICAP / SMTP-TLS / SFTP / Web-Upload) Exfiltration Auditor.

Evaluates inline network DLP fabrics (Broadcom DLP, Forcepoint, Trellix, PAN-OS
Enterprise DLP) for active inline ICAP blocking of PII/PCI/CUI/source-code
uploads to personal cloud/webmail/unmanaged GenAI, SMTP MTA-STS/TLS + DLP
scanning, outbound SFTP/SCP/FTP egress allowlisting, covert DNS/ICMP exfil
detection, and SIEM DLP-block alerting.
Aligned with NIST SP 800-53 SC-7(10) / AC-4, PCI-DSS v4.0 & HIPAA Security.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_NET_DLP = [
    ("dlp_egress_enclave", "Enterprise network DLP inspection cluster or egress boundary", "text"),
    ("dlp_platform", "Network DLP Stack (PAN-OS Enterprise DLP, Broadcom ICAP, Forcepoint, Zscaler DLP)", "text"),
    ("inline_icap_blocks_pii_cui_genai", "Inline ICAP/proxy DLP actively blocks PII/PCI/CUI/code uploads to personal cloud & GenAI", "bool"),
    ("smtp_relay_tls_dlp_scanned", "Outbound SMTP relays enforce TLS 1.2+/MTA-STS and inline DLP attachment scanning", "bool"),
    ("outbound_sftp_ftp_allowlisted", "Outbound SFTP/SCP/FTP/rsync blocked by default except approved partner IP allowlists", "bool"),
    ("dns_icmp_covert_exfil_blocked", "Firewall/NDR blocks high-entropy DNS tunneling & oversized ICMP covert exfiltration", "bool"),
    ("dlp_blocks_overrides_siem", "Every DLP block, quarantine and user justification override streams to SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified network DLP (ICAP/SMTP/SFTP) egress exfiltration findings", "text"),
]

_DEMO_NET_DLP = [
    {
        "dlp_egress_enclave": "prod-egress-panos-dlp-icap-enforce",
        "dlp_platform": "PAN-OS Enterprise DLP + ICAP Enforce (GenAI/Cloud Block + SFTP Allowlist)",
        "inline_icap_blocks_pii_cui_genai": True,
        "smtp_relay_tls_dlp_scanned": True,
        "outbound_sftp_ftp_allowlisted": True,
        "dns_icmp_covert_exfil_blocked": True,
        "dlp_blocks_overrides_siem": True,
    },
    {
        "dlp_egress_enclave": "branch-monitor-only-dlp-open-sftp",
        "dlp_platform": "Monitor-Only DLP (No Blocking / Open Outbound SFTP & Personal Cloud Uploads)",
        "inline_icap_blocks_pii_cui_genai": False,
        "smtp_relay_tls_dlp_scanned": False,
        "outbound_sftp_ftp_allowlisted": False,
        "dns_icmp_covert_exfil_blocked": False,
        "dlp_blocks_overrides_siem": False,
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


def audit_net_dlp_icap_egress_exfil(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_NET_DLP
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("inline_icap_blocks_pii_cui_genai", False):
            risk += 30
            notes.append("Monitor-only or absent inline web DLP allows bulk PII/CUI/source-code exfil to personal cloud/GenAI")
        if not item.get("outbound_sftp_ftp_allowlisted", False):
            risk += 25
            notes.append("Unrestricted outbound SFTP/SCP/FTP permits silent ransomware double-extortion staging")
        if not item.get("smtp_relay_tls_dlp_scanned", False):
            risk += 20
            notes.append("Outbound SMTP lacks TLS/MTA-STS or inline DLP attachment inspection")
        if not item.get("dns_icmp_covert_exfil_blocked", False):
            risk += 15
            notes.append("No DNS-tunneling or ICMP covert-channel exfiltration blocking at egress")
        if not item.get("dlp_blocks_overrides_siem", False):
            risk += 10
            notes.append("Network DLP blocks and user overrides not forwarded to SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "dlp_egress_enclave": str(item.get("dlp_egress_enclave", "unknown")),
            "dlp_platform": str(item.get("dlp_platform", "unknown")),
            "inline_icap_blocks_pii_cui_genai": bool(item.get("inline_icap_blocks_pii_cui_genai", False)),
            "smtp_relay_tls_dlp_scanned": bool(item.get("smtp_relay_tls_dlp_scanned", False)),
            "outbound_sftp_ftp_allowlisted": bool(item.get("outbound_sftp_ftp_allowlisted", False)),
            "dns_icmp_covert_exfil_blocked": bool(item.get("dns_icmp_covert_exfil_blocked", False)),
            "dlp_blocks_overrides_siem": bool(item.get("dlp_blocks_overrides_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_network_dlp_icap_smtp_sftp_egress_exfiltration_auditor",
        "standards": ["NIST SP 800-53 SC-7(10)/AC-4", "PCI-DSS v4.0", "HIPAA Security Rule"],
        "total_enclaves": len(results),
        "critical_enclaves": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Network DLP (ICAP / SMTP-TLS / SFTP / Web-Upload) Exfiltration Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Egress Enclaves Audited:** {report['total_enclaves']} ({report['critical_enclaves']} critical)",
        "",
        "| Egress Enclave | DLP Stack | Inline ICAP | SMTP DLP | SFTP Allow | Covert Exfil | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['dlp_egress_enclave']} | {r['dlp_platform']} | "
            f"{'Yes' if r['inline_icap_blocks_pii_cui_genai'] else 'No'} | "
            f"{'Yes' if r['smtp_relay_tls_dlp_scanned'] else 'No'} | "
            f"{'Yes' if r['outbound_sftp_ftp_allowlisted'] else 'No'} | "
            f"{'Yes' if r['dns_icmp_covert_exfil_blocked'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/net-dlp-icap-smtp-egress-exfil/audit")
async def api_audit_net_dlp(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_net_dlp_icap_egress_exfil(body.get("items"))


@router.post("/network/net-dlp-icap-smtp-egress-exfil.md", response_class=PlainTextResponse)
async def md_audit_net_dlp(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_net_dlp_icap_egress_exfil(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
