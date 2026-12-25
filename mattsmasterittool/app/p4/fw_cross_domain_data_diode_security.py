"""Cross-Domain Solution (CDS), Unidirectional Data Diode & Air-Gap Transfer Security Auditor (NSA RTB / NIST SC-7).

Audits Owl Cyber Defense, Waterfall Unidirectional, Fox-IT DataDiode, and BAE STOP CDS configs:
- Hardware unidirectional optical TX-only data diode enforcement (zero return RX path / TCP backchannel).
- Content Disarm & Reconstruction (CDR), schema validation, and malware scanning prior to transfer.
- Dual-proxy protocol break (isolated low-side and high-side proxies, zero direct L3 routing).
- Cryptographic SHA-256/SHA-384 payload integrity hashing or digital signature attestation.
- Zero dual-homed jump hosts, removable-media bridges, or wireless links spanning enclaves.
- Immutable transfer audit logs, optical link-loss, and chassis-tamper alerts forwarded to SIEM.
"""
from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response

from ..db import now
from ..main import audit, user
from . import apiq
from .apiq import ApiError

router = APIRouter()

COLS_CROSS_DOMAIN_DIODE = (
    ("vendor", "Detected or specified cross-domain / data-diode platform"),
    ("cds_diode_score", "NSA Raise-the-Bar / NIST SC-7 cross-domain data-diode security score (0-100)", "int"),
    ("cds_diode_grade", "Cross-domain data-diode security letter grade (A-F)"),
    ("nsa_rtb_ready", "Whether CDS / data-diode meets NSA Raise-the-Bar & NIST SC-7 baseline", "bool"),
    ("checks", "Per-control hardware-diode, CDR, protocol-break, signing & air-gap check outcomes", "list"),
    ("recommendations", "Prioritized cross-domain and air-gap hardening actions", "list"),
    ("generated_at", "UTC ISO timestamp of evaluation"),
)


def _grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def _detect_vendor(text: str, hint: str = "") -> str:
    h = (hint or "").strip().lower()
    if h:
        return h
    low = text.lower()
    if any(k in low for k in ("owl cyber", "owl-diode", "opds")):
        return "owl_cyber_defense"
    if any(k in low for k in ("waterfall", "unidirectional-gateway")):
        return "waterfall_unidirectional"
    if any(k in low for k in ("fox-it", "fox_datadiode", "datadiode")):
        return "fox_it_datadiode"
    if any(k in low for k in ("bae stop", "xts-400", "ncdsmo")):
        return "bae_stop_cds"
    return "multi_vendor_cds"


def audit_cross_domain_data_diode(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit Cross-Domain Solution & Unidirectional Data Diode configuration against NSA RTB & NIST SC-7."""
    txt = (config_text or "").strip()
    if not txt:
        raise ValueError("Provide non-empty config_text")

    low = txt.lower()
    plat = _detect_vendor(txt, vendor)
    checks: list[dict[str, Any]] = []
    recs: list[str] = []
    score = 100

    # 1. Hardware Unidirectional Optical Diode (No Return RX Path)
    has_diode = bool(re.search(r"tx-only|unidirectional|optical-diode|data-?diode|hardware-air-?gap", low))
    has_bidir = bool(re.search(r"bidirectional-bypass|return-channel\s+enable|rx-fiber\s+enable", low))
    if has_diode and not has_bidir:
        checks.append({"control": "hardware_unidirectional_diode", "status": "pass", "detail": "Hardware TX-only optical data diode enforced with no return RX path"})
    else:
        score -= 25
        checks.append({"control": "hardware_unidirectional_diode", "status": "fail", "detail": "Missing hardware unidirectional diode enforcement or return backchannel detected"})
        recs.append("Enforce physical TX-only optical data diodes with no RX return fiber between isolated security enclaves.")

    # 2. Content Disarm & Reconstruction (CDR) & Schema Validation
    has_cdr = bool(re.search(r"cdr|content-disarm|schema-validat|xml-guard|deep-content-inspect|av-scan", low))
    if has_cdr:
        checks.append({"control": "cdr_content_sanitization", "status": "pass", "detail": "CDR content sanitization, schema validation, and malware scanning enforced"})
    else:
        score -= 20
        checks.append({"control": "cdr_content_sanitization", "status": "fail", "detail": "No CDR file sanitization or strict schema validation detected"})
        recs.append("Require multi-engine malware scanning, strict XML/JSON schema validation, and CDR sanitization before domain crossing.")

    # 3. Dual-Proxy Protocol Break (Zero Direct L3 Routing)
    has_proxy = bool(re.search(r"protocol-break|low-side-proxy|high-side-proxy|udp-relay|non-routable", low))
    if has_proxy:
        checks.append({"control": "dual_proxy_protocol_break", "status": "pass", "detail": "Isolated low-side and high-side protocol-break proxies configured"})
    else:
        score -= 15
        checks.append({"control": "dual_proxy_protocol_break", "status": "fail", "detail": "No dual-proxy protocol break or isolated relay tier detected"})
        recs.append("Terminate sessions at separate low-side and high-side protocol-break proxies with zero direct L3 IP routing across domains.")

    # 4. Cryptographic Payload Integrity & Signature Attestation
    has_sign = bool(re.search(r"sha-?256|sha-?384|signature-verify|cms-sign|hmac-verify|integrity-hash", low))
    if has_sign:
        checks.append({"control": "payload_integrity_signing", "status": "pass", "detail": "Cryptographic SHA-256/384 hash and signature verification enabled on transfers"})
    else:
        score -= 15
        checks.append({"control": "payload_integrity_signing", "status": "fail", "detail": "No cryptographic payload hash or digital signature verification detected"})
        recs.append("Verify SHA-256/SHA-384 manifests or detached digital signatures on high-side ingest to guarantee transfer integrity.")

    # 5. Zero Air-Gap Bypass Bridges (Dual-Homed / USB / Wireless)
    has_bypass = bool(re.search(r"dual-homed\s+allow|usb-transfer\s+enable|wireless-bridge|wifi-uplink", low))
    has_lock = bool(re.search(r"no-dual-homed|usb-disable|airgap-strict|port-security-lock", low))
    if not has_bypass and has_lock:
        checks.append({"control": "no_airgap_bypass_bridges", "status": "pass", "detail": "Strict air-gap boundary enforced with USB and dual-homed bridges blocked"})
    else:
        score -= 15
        checks.append({"control": "no_airgap_bypass_bridges", "status": "fail", "detail": "Potential air-gap bypass (dual-homed/USB/wireless) or missing strict boundary lock"})
        recs.append("Eliminate all dual-homed jump hosts, USB media bridges, and wireless uplinks across air-gapped enclaves.")

    # 6. Immutable Transfer Audit, Link-Loss & Tamper SIEM Telemetry
    has_siem = bool(re.search(r"syslog|siem|tamper-alarm|link-loss-alert|immutable-audit", low))
    if has_siem:
        checks.append({"control": "cds_tamper_audit_siem", "status": "pass", "detail": "Immutable transfer audit logs, link-loss, and chassis-tamper alarms sent to SIEM"})
    else:
        score -= 10
        checks.append({"control": "cds_tamper_audit_siem", "status": "fail", "detail": "No SIEM forwarding for CDS transfer logs or chassis-tamper alarms detected"})
        recs.append("Stream immutable CDS transfer manifests, optical link-loss events, and physical tamper alarms to SIEM.")

    score = max(0, min(100, score))
    return {
        "vendor": plat,
        "cds_diode_score": score,
        "cds_diode_grade": _grade(score),
        "nsa_rtb_ready": score >= 80 and not has_bidir and not has_bypass,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_cross_domain_diode_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Cross-Domain Solution & Unidirectional Data Diode Security Audit (NSA RTB / NIST SC-7)",
        "",
        f"- **Platform:** `{res['vendor']}`",
        f"- **CDS / Data-Diode Score:** **{res['cds_diode_score']} / 100 ({res['cds_diode_grade']})**",
        f"- **NSA Raise-the-Bar / NIST SC-7 Ready:** `{'YES' if res['nsa_rtb_ready'] else 'NO'}`",
        "",
        "| Control | Status | Detail |",
        "| --- | :---: | --- |",
    ]
    for c in res.get("checks") or []:
        lines.append(f"| `{c['control']}` | {c['status'].upper()} | {c['detail']} |")
    if res.get("recommendations"):
        lines.extend(["", "## Hardening Recommendations", ""])
        for r in res["recommendations"]:
            lines.append(f"- {r}")
    lines.append("")
    return "\n".join(lines)


@router.post("/api/v1/network/cross-domain-data-diode/audit")
async def api_cross_domain_diode_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_cross_domain_data_diode(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/cross-domain-data-diode/audit.md")
async def ui_cross_domain_diode_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_cross_domain_data_diode(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported Cross-Domain Data Diode Security Audit ({res['cds_diode_score']}/100)")
    return Response(
        render_cross_domain_diode_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-cross-domain-data-diode-audit.md"'},
    )
