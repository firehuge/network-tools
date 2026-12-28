"""Enterprise Varonis / Forcepoint / Symantec DLP-DSPM Collector Firewall Auditor (FWV222D).

Audits firewall segmentation and transport encryption for enterprise DSPM and DLP
collectors (Varonis DatAdvantage, Forcepoint DLP, Symantec DLP Enforce/Detection):
- ICAP-TLS TCP/11344 vs cleartext ICAP TCP/1344 payload inspection
- Collector-to-NAS/file-server SMBv3 signing & read-only enclave segmentation
- Enforce console 443/8443 administrative plane isolation
- Endpoint DLP agent mTLS certificate pinning & quarantine exfiltration block
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("suite", "DLP/DSPM suite (varonis, forcepoint, symantec)", "text"),
    ("icap_tls_enforced", "Whether ICAP-TLS TCP/11344 is enforced", "bool"),
    ("smbv3_signing_enforced", "Whether SMBv3 signing/encryption is enforced to file shares", "bool"),
    ("enforce_console_isolated", "Whether DLP/DSPM console is isolated to admin VLAN", "bool"),
    ("agent_mtls_pinned", "Whether endpoint agents use mTLS pinning", "bool"),
    ("finding_count", "Total findings detected", "int"),
    ("risk_score", "Composite risk score (0-100)", "int"),
    ("posture_grade", "A-F posture grade", "text"),
]


def _evaluate_dspm_dlp(payload: dict[str, Any]) -> dict[str, Any]:
    suite = str(payload.get("suite") or "varonis").strip().lower()
    icap_tls_enforced = bool(payload.get("icap_tls_enforced", False))
    smbv3_signing_enforced = bool(payload.get("smbv3_signing_enforced", False))
    enforce_console_isolated = bool(payload.get("enforce_console_isolated", False))
    agent_mtls_pinned = bool(payload.get("agent_mtls_pinned", False))
    quarantine_egress_blocked = bool(payload.get("quarantine_egress_blocked", False))

    findings: list[dict[str, Any]] = []
    if not icap_tls_enforced:
        findings.append({
            "id": "FWV222D-001",
            "severity": "high",
            "title": "Cleartext ICAP TCP/1344 permitted between proxy and DLP detector",
            "detail": f"{suite} inspects sensitive payloads over unencrypted ICAP; enforce ICAP-TLS TCP/11344.",
        })
    if not smbv3_signing_enforced:
        findings.append({
            "id": "FWV222D-002",
            "severity": "high",
            "title": "DSPM collector accesses NAS/SMB shares without SMBv3 signing",
            "detail": "Require SMBv3 signing/encryption and restrict collector source IPs on storage-enclave firewalls.",
        })
    if not enforce_console_isolated:
        findings.append({
            "id": "FWV222D-003",
            "severity": "critical",
            "title": "DLP/DSPM Enforce management console reachable from user VLANs",
            "detail": f"{suite} management plane holds matched sensitive evidence; restrict to PAW/admin VLAN only.",
        })
    if not agent_mtls_pinned:
        findings.append({
            "id": "FWV222D-004",
            "severity": "medium",
            "title": "Endpoint DLP agent telemetry lacks mTLS certificate pinning",
            "detail": "Enforce mutual TLS between endpoint agents and detection servers across firewall boundaries.",
        })
    if not quarantine_egress_blocked:
        findings.append({
            "id": "FWV222D-005",
            "severity": "medium",
            "title": "DLP quarantine/evidence store permits outbound internet egress",
            "detail": "Block direct internet egress from DLP evidence/quarantine servers to prevent secondary exfiltration.",
        })

    sev_weight = {"critical": 35, "high": 25, "medium": 12, "low": 5}
    risk_score = min(100, sum(sev_weight.get(f["severity"], 10) for f in findings))
    grade = "A" if risk_score == 0 else ("B" if risk_score <= 20 else ("C" if risk_score <= 45 else ("D" if risk_score <= 70 else "F")))

    return {
        "schema": "mmit.fw.varonis_forcepoint_symantec_dspm_dlp.v1",
        "suite": suite,
        "icap_tls_enforced": icap_tls_enforced,
        "smbv3_signing_enforced": smbv3_signing_enforced,
        "enforce_console_isolated": enforce_console_isolated,
        "agent_mtls_pinned": agent_mtls_pinned,
        "findings": findings,
        "finding_count": len(findings),
        "risk_score": risk_score,
        "posture_grade": grade,
    }


@router.post("/api/v1/network/varonis-forcepoint-symantec-dspm-dlp/audit")
async def api_audit_dspm_dlp(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(_evaluate_dspm_dlp(payload))


@router.get("/network/varonis-forcepoint-symantec-dspm-dlp/report.md")
async def md_report_dspm_dlp(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    res = _evaluate_dspm_dlp({"suite": "varonis", "icap_tls_enforced": True, "smbv3_signing_enforced": True, "enforce_console_isolated": True, "agent_mtls_pinned": True, "quarantine_egress_blocked": True})
    lines = [
        "# Enterprise DLP/DSPM Collector Firewall Audit Report",
        f"- Suite: `{res['suite']}`",
        f"- Posture Grade: **{res['posture_grade']}** (Risk {res['risk_score']}/100)",
        f"- Findings: {res['finding_count']}",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
