"""NICE CXone / Verint / Calabrio Contact-Center SIPREC RFC 7866 FW Auditor (FWV227C).

Audits firewall and media-security controls for enterprise contact-center
session recording (SIPREC RFC 7866): SIP-TLS 1.3 signaling with SRTP media
encryption, SBC-to-SRS pinned source ACLs, PCI-DSS DTMF pause-and-resume
masking, prohibition of unencrypted RTP SPAN mirrors, and locked archive egress.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("platform", "Contact-center WFO/recording platform", "text"),
    ("siprec_tls_srtp_enforced", "SIPREC RFC 7866 SIP-TLS 1.3 and SRTP enforced", "bool"),
    ("sbc_to_srs_acl_pinned", "SRS ingress pinned strictly to authorized SBC IPs", "bool"),
    ("pci_dtmf_masking_active", "PCI-DSS DTMF pause/resume suppression verified", "bool"),
    ("cleartext_rtp_mirror_blocked", "Unencrypted RTP SPAN/mirror to recorder blocked", "bool"),
    ("archive_egress_locked", "Recording archive egress restricted to WORM vault", "bool"),
    ("posture_grade", "Computed posture grade (A-F)", "text"),
    ("finding_count", "Number of security findings", "int"),
    ("findings", "Detailed findings list", "list"),
]


def _evaluate_siprec_recording(payload: dict[str, Any]) -> dict[str, Any]:
    platform = str(payload.get("platform") or "nice_cxone").strip().lower()
    tls_srtp = bool(payload.get("siprec_tls_srtp_enforced", False))
    sbc_acl = bool(payload.get("sbc_to_srs_acl_pinned", False))
    dtmf_mask = bool(payload.get("pci_dtmf_masking_active", False))
    no_rtp = bool(payload.get("cleartext_rtp_mirror_blocked", False))
    archive_lock = bool(payload.get("archive_egress_locked", False))

    findings: list[str] = []
    if not tls_srtp:
        findings.append("siprec_rfc7866_tls_or_srtp_not_enforced")
    if not sbc_acl:
        findings.append("srs_recording_server_ingress_not_pinned_to_sbc")
    if not dtmf_mask:
        findings.append("pci_dss_dtmf_cardholder_masking_missing")
    if not no_rtp:
        findings.append("cleartext_rtp_mirror_permitted_to_recorder")
    if not archive_lock:
        findings.append("call_recording_archive_egress_unrestricted")

    fc = len(findings)
    grade = "A" if fc == 0 else ("B" if fc == 1 else ("C" if fc == 2 else ("D" if fc == 3 else "F")))
    return {
        "platform": platform,
        "siprec_tls_srtp_enforced": tls_srtp,
        "sbc_to_srs_acl_pinned": sbc_acl,
        "pci_dtmf_masking_active": dtmf_mask,
        "cleartext_rtp_mirror_blocked": no_rtp,
        "archive_egress_locked": archive_lock,
        "posture_grade": grade,
        "finding_count": fc,
        "findings": findings,
    }


@router.post("/api/v1/network/nice-verint-calabrio-siprec-rfc7866/audit")
async def api_audit_siprec_recording(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(_evaluate_siprec_recording(payload))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
