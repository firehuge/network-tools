"""Managed File Transfer (MFT), SFTP/FTPS & AS2 Perimeter Gateway Auditor.

Evaluates MFT gateways (MOVEit, GoAnywhere, Axway, Sterling) for DMZ reverse-proxy
isolation, cleartext FTP/HTTP disablement, SSH-key/cert authentication, inline
ICAP AV/DLP scanning before internal landing, and <=24h critical CVE patch SLA.
Aligned with CISA MFT Guidance, NIST SP 800-53 SC-8, and PCI-DSS 4.0 Req 4.2.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_MFT_GW = [
    ("gateway_name", "MFT or SFTP/AS2 perimeter gateway name", "text"),
    ("mft_platform", "MFT vendor platform", "text"),
    ("dmz_reverse_proxy", "Terminated in DMZ reverse proxy with no direct DB access", "bool"),
    ("cleartext_ftp_disabled", "Cleartext FTP and plain HTTP listeners disabled", "bool"),
    ("strong_auth_key_cert", "SSH keys, client certs, or MFA enforced (no password-only)", "bool"),
    ("icap_av_dlp_inline", "Inline ICAP malware and DLP scan before internal staging", "bool"),
    ("patch_sla_hours", "Critical CVE patch turnaround in hours (<=24h)", "int"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified MFT perimeter findings", "text"),
]

_DEMO_GATEWAYS = [
    {
        "gateway_name": "mft-dmz-prod-east",
        "mft_platform": "Axway SecureTransport",
        "dmz_reverse_proxy": True,
        "cleartext_ftp_disabled": True,
        "strong_auth_key_cert": True,
        "icap_av_dlp_inline": True,
        "patch_sla_hours": 12,
    },
    {
        "gateway_name": "legacy-ftp-edi-west",
        "mft_platform": "Legacy MFT Server",
        "dmz_reverse_proxy": False,
        "cleartext_ftp_disabled": False,
        "strong_auth_key_cert": False,
        "icap_av_dlp_inline": False,
        "patch_sla_hours": 168,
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


def audit_mft_sftp_gateway(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_GATEWAYS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("dmz_reverse_proxy", False):
            risk += 25
            notes.append("MFT server exposed directly without DMZ reverse proxy")
        if not item.get("cleartext_ftp_disabled", False):
            risk += 25
            notes.append("Cleartext FTP or HTTP listener still enabled")
        if not item.get("strong_auth_key_cert", False):
            risk += 20
            notes.append("Password-only external MFT auth (enforce SSH key/mTLS/MFA)")
        if not item.get("icap_av_dlp_inline", False):
            risk += 15
            notes.append("Missing inline ICAP AV/DLP scan before internal landing")
        sla = int(item.get("patch_sla_hours", 999))
        if sla > 24:
            risk += 15
            notes.append(f"Critical MFT CVE patch SLA {sla}h exceeds 24h target")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "gateway_name": str(item.get("gateway_name", "unknown")),
            "mft_platform": str(item.get("mft_platform", "unknown")),
            "dmz_reverse_proxy": bool(item.get("dmz_reverse_proxy", False)),
            "cleartext_ftp_disabled": bool(item.get("cleartext_ftp_disabled", False)),
            "strong_auth_key_cert": bool(item.get("strong_auth_key_cert", False)),
            "icap_av_dlp_inline": bool(item.get("icap_av_dlp_inline", False)),
            "patch_sla_hours": sla,
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_managed_file_transfer_sftp_as2_gateway_auditor",
        "standards": ["CISA MFT Hardening", "NIST SP 800-53 SC-8", "PCI-DSS 4.0 Req 4.2"],
        "total_gateways": len(results),
        "critical_gateways": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Managed File Transfer (MFT) & SFTP/AS2 Perimeter Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Gateways Audited:** {report['total_gateways']} ({report['critical_gateways']} critical)",
        "",
        "| Gateway | Platform | DMZ Proxy | No FTP | Key/Cert | ICAP DLP | Patch SLA (h) | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | ---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['gateway_name']} | {r['mft_platform']} | "
            f"{'Yes' if r['dmz_reverse_proxy'] else 'No'} | "
            f"{'Yes' if r['cleartext_ftp_disabled'] else 'No'} | "
            f"{'Yes' if r['strong_auth_key_cert'] else 'No'} | "
            f"{'Yes' if r['icap_av_dlp_inline'] else 'No'} | {r['patch_sla_hours']} | "
            f"{r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/mft-sftp-as2-gateway/audit")
async def api_audit_mft_gw(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_mft_sftp_gateway(body.get("items"))


@router.post("/network/mft-sftp-as2-gateway.md", response_class=PlainTextResponse)
async def md_audit_mft_gw(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_mft_sftp_gateway(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
