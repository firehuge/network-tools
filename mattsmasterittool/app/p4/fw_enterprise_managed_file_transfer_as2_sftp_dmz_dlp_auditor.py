"""Enterprise MFT / AS2 / SFTP Gateway DMZ Proxy & Zero-Trust DLP Auditor.

Evaluates B2B managed file transfer platforms (GoAnywhere, MOVEit, Axway,
Globalscape) for dual-tier DMZ gateway isolation (zero direct DB/storage in DMZ),
FIPS TLS 1.3 / SSH key-only auth, inline ICAP AV/DLP scanning, B2B partner IP
allowlists, and SIEM file-transfer audit trails.
Aligned with NIST SP 800-53 SC-7 / SC-8 and PCI-DSS v4.0.1.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_MFT_DMZ = [
    ("mft_gateway", "Enterprise MFT / AS2 / SFTP gateway identifier", "text"),
    ("mft_platform", "Platform (GoAnywhere Gateway, Axway SecureTransport, AWS Transfer Family)", "text"),
    ("dual_tier_dmz_proxy_only", "DMZ hosts stateless reverse proxy only; MFT app/DB/files stay in internal tier", "bool"),
    ("fips_tls13_ssh_key_only", "Enforces TLS 1.3 / FIPS ciphers and SSH key-only auth (zero FTP/cleartext)", "bool"),
    ("inline_icap_av_dlp_scan", "Uploaded/downloaded B2B payloads undergo inline ICAP AV + DLP inspection", "bool"),
    ("partner_ip_allowlist_locked", "External SFTP/AS2/HTTPS ports restricted to approved B2B partner CIDRs", "bool"),
    ("mft_audit_logs_siem", "Partner logins, file hashes and admin config edits streamed to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified MFT / AS2 / SFTP DMZ perimeter findings", "text"),
]

_DEMO_MFT = [
    {
        "mft_gateway": "prod-b2b-mft-dmz-gateway",
        "mft_platform": "AWS Transfer Family + ICAP DLP",
        "dual_tier_dmz_proxy_only": True,
        "fips_tls13_ssh_key_only": True,
        "inline_icap_av_dlp_scan": True,
        "partner_ip_allowlist_locked": True,
        "mft_audit_logs_siem": True,
    },
    {
        "mft_gateway": "legacy-internet-ftp-sftp-box",
        "mft_platform": "Exposed Monolithic MFT Server (Password Auth)",
        "dual_tier_dmz_proxy_only": False,
        "fips_tls13_ssh_key_only": False,
        "inline_icap_av_dlp_scan": False,
        "partner_ip_allowlist_locked": False,
        "mft_audit_logs_siem": False,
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


def audit_mft_dmz_dlp_gateway(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_MFT
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("dual_tier_dmz_proxy_only", False):
            risk += 30
            notes.append("MFT application/database/file store directly exposed in internet DMZ")
        if not item.get("fips_tls13_ssh_key_only", False):
            risk += 20
            notes.append("MFT allows cleartext FTP, weak ciphers or password-only SFTP logins")
        if not item.get("inline_icap_av_dlp_scan", False):
            risk += 20
            notes.append("B2B file transfers bypass inline ICAP antivirus and DLP inspection")
        if not item.get("partner_ip_allowlist_locked", False):
            risk += 15
            notes.append("MFT admin or B2B transfer ports open to unrestricted internet CIDRs")
        if not item.get("mft_audit_logs_siem", False):
            risk += 15
            notes.append("MFT partner transfers and admin changes not streamed to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "mft_gateway": str(item.get("mft_gateway", "unknown")),
            "mft_platform": str(item.get("mft_platform", "unknown")),
            "dual_tier_dmz_proxy_only": bool(item.get("dual_tier_dmz_proxy_only", False)),
            "fips_tls13_ssh_key_only": bool(item.get("fips_tls13_ssh_key_only", False)),
            "inline_icap_av_dlp_scan": bool(item.get("inline_icap_av_dlp_scan", False)),
            "partner_ip_allowlist_locked": bool(item.get("partner_ip_allowlist_locked", False)),
            "mft_audit_logs_siem": bool(item.get("mft_audit_logs_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_managed_file_transfer_as2_sftp_dmz_dlp_auditor",
        "standards": ["NIST SP 800-53 SC-7 / SC-8", "PCI-DSS v4.0.1"],
        "total_gateways": len(results),
        "critical_gateways": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise MFT / AS2 / SFTP Gateway DMZ Proxy & Zero-Trust DLP Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **MFT Gateways Audited:** {report['total_gateways']} ({report['critical_gateways']} critical)",
        "",
        "| Gateway | Platform | Dual-Tier DMZ | FIPS/Key | ICAP DLP | Partner ACL | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['mft_gateway']} | {r['mft_platform']} | "
            f"{'Yes' if r['dual_tier_dmz_proxy_only'] else 'No'} | "
            f"{'Yes' if r['fips_tls13_ssh_key_only'] else 'No'} | "
            f"{'Yes' if r['inline_icap_av_dlp_scan'] else 'No'} | "
            f"{'Yes' if r['partner_ip_allowlist_locked'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/mft-as2-sftp-dmz-dlp-gateway/audit")
async def api_audit_mft_dmz(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_mft_dmz_dlp_gateway(body.get("items"))


@router.post("/network/mft-as2-sftp-dmz-dlp-gateway.md", response_class=PlainTextResponse)
async def md_audit_mft_dmz(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_mft_dmz_dlp_gateway(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
