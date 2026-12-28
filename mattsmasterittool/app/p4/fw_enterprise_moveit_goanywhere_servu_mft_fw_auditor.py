"""Firewall Enterprise Auditor FWV221D: Progress MOVEit / Fortra GoAnywhere / SolarWinds Serv-U MFT DMZ-Relay FW Auditor."""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS = [
    ("vendor", "Platform vendor", "text"),
    ("zone", "Security zone", "text"),
    ("score", "Posture score 0-100", "int"),
    ("grade", "Posture grade A-F", "text"),
    ("finding_count", "Number of findings", "int"),
    ("findings", "Audit findings", "list"),
]


def audit_posture(payload: dict[str, Any]) -> dict[str, Any]:
    """Evaluate Progress MOVEit / Fortra GoAnywhere / SolarWinds Serv-U MFT DMZ-Relay FW Auditor firewall posture."""
    vendor = str(payload.get("vendor") or "progress-moveit").strip()
    zone = str(payload.get("zone") or "dmz-ingress").strip()
    findings: list[dict[str, Any]] = []
    score = 100

    if payload.get("mft_admin_console_blocked_on_wan", True) is False:
        score -= 35
        findings.append({"id": "FWV221D-01", "severity": "high", "title": "MFT administration portal (TCP/8000/8001/443 admin) is exposed to the internet", "remediation": "Block all MFT admin UI/API ports from WAN; permit admin access strictly from OOB management VLAN."})
    if payload.get("dmz_gateway_no_data_at_rest", True) is False:
        score -= 25
        findings.append({"id": "FWV221D-02", "severity": "high", "title": "MFT DMZ reverse-proxy stores customer payloads or credentials in the public DMZ", "remediation": "Deploy stateless DMZ Gateway/reverse-proxy that keeps files, DB, and keys inside the internal zone."})
    if payload.get("sftp_ftps_only_plaintext_ftp_blocked", True) is False:
        score -= 20
        findings.append({"id": "FWV221D-03", "severity": "high", "title": "MFT server accepts legacy plaintext FTP (TCP/21) or weak SSHv1/CBC ciphers", "remediation": "Block plaintext FTP and require SFTP (SSHv2 AEAD) or FTPS (TLS 1.2+/1.3) only."})
    if payload.get("waf_sqli_virtual_patch_in_front", True) is False:
        score -= 10
        findings.append({"id": "FWV221D-04", "severity": "medium", "title": "External MFT HTTPS portal lacks inline WAF SQLi/RCE inspection and IP allowlisting", "remediation": "Place an inline blocking WAF in front of external MFT HTTPS portals with partner IP allowlists."})
    if payload.get("icap_av_dlp_scan_enforced", True) is False:
        score -= 10
        findings.append({"id": "FWV221D-05", "severity": "low", "title": "Uploaded MFT files bypass ICAP antivirus/DLP inspection before internal delivery", "remediation": "Enforce inline ICAP AV/DLP scanning on every inbound and outbound MFT transfer."})

    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "schema": "mmit.fw.mft_moveit_goanywhere_servu_dmz.v1",
        "vendor": vendor,
        "zone": zone,
        "score": score,
        "grade": grade,
        "finding_count": len(findings),
        "findings": findings,
    }


@router.post("/api/v1/network/fw-moveit-goanywhere-servu-mft/audit")
async def api_audit(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(audit_posture(payload))


@router.get("/network/fw-moveit-goanywhere-servu-mft/report.md")
async def md_report():
    res = audit_posture({})
    lines = [
        "# Progress MOVEit / Fortra GoAnywhere / SolarWinds Serv-U MFT DMZ-Relay FW Auditor (FWV221D)",
        f"- Vendor: {res['vendor']} | Zone: {res['zone']}",
        f"- Score: {res['score']}/100 (Grade {res['grade']})",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
