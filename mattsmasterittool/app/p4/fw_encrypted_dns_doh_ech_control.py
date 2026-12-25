"""Encrypted DNS (DoH/DoT/DoQ) & TLS Encrypted Client Hello (ECH) Egress Control Auditor (NSA/CISA / NIST SC-7).

Audits PAN-OS, FortiGate, Cisco FTD, and Infoblox NIOS encrypted-DNS & ECH egress policies:
- Blocks unauthorized third-party public DoH/DoT/DoQ resolvers (TCP/853, UDP/853, external DoH app-id).
- Forces internal endpoints through approved Protective DNS (PDNS) forwarders with DNSSEC & sinkholing.
- Enforces TLS Encrypted Client Hello (ECH) egress control so corporate TLS/SNI inspection is preserved.
- Returns NXDOMAIN on browser canary domain (use-application-dns.net) with MDM/GPO enterprise DNS lock.
- Detects DNS tunneling, DGA, and unauthorized encrypted-DNS evasion with SIEM/NDR alerting.
- Scopes any break-glass external resolver exceptions with owner and expiry (zero wildcard bypass).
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

COLS_ENCRYPTED_DNS_DOH_ECH = (
    ("vendor", "Detected or specified NGFW / Protective DNS platform"),
    ("encrypted_dns_score", "NSA/CISA Encrypted DNS & ECH egress control score (0-100)", "int"),
    ("encrypted_dns_grade", "Encrypted DNS & ECH control letter grade (A-F)"),
    ("nsa_doh_ready", "Whether policy meets NSA/CISA Encrypted DNS & ECH visibility baseline", "bool"),
    ("checks", "Per-control DoH/DoT block, PDNS, ECH, canary-domain & tunneling check outcomes", "list"),
    ("recommendations", "Prioritized encrypted DNS & ECH egress hardening actions", "list"),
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
    if any(k in low for k in ("pan-os", "set rulebase", "dns-over-https")):
        return "palo_alto_panos"
    if any(k in low for k in ("fortigate", "config firewall", "dnsfilter")):
        return "fortinet_fortigate"
    if any(k in low for k in ("cisco ftd", "firepower", "access-control-policy")):
        return "cisco_ftd"
    if any(k in low for k in ("infoblox", "nios", "rpz")):
        return "infoblox_nios"
    return "multi_vendor_dns_edge"


def audit_encrypted_dns_doh_ech(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit Encrypted DNS (DoH/DoT/DoQ) & TLS ECH egress controls against NSA/CISA & NIST SC-7."""
    txt = (config_text or "").strip()
    if not txt:
        raise ValueError("Provide non-empty config_text")

    low = txt.lower()
    plat = _detect_vendor(txt, vendor)
    checks: list[dict[str, Any]] = []
    recs: list[str] = []
    score = 100

    # 1. Block Unauthorized Public DoH/DoT/DoQ Resolvers
    has_block_doh = bool(re.search(r"block-doh|deny.*(853|doh|dot|doq|dns-over-https)|action\s+(deny|drop).*doh", low))
    has_allow_any_doh = bool(re.search(r"allow.*any.*(853|doh|dns-over-https)", low))
    if has_block_doh and not has_allow_any_doh:
        checks.append({"control": "block_unauthorized_doh_dot", "status": "pass", "detail": "Unauthorized third-party DoH, DoT (TCP/853), and DoQ resolvers blocked at perimeter"})
    else:
        score -= 25
        checks.append({"control": "block_unauthorized_doh_dot", "status": "fail", "detail": "Missing perimeter block for unauthorized public DoH/DoT/DoQ resolvers"})
        recs.append("Block outbound TCP/UDP 853 and third-party DoH application-IDs at perimeter firewalls so endpoints cannot bypass DNS filtering.")

    # 2. Approved Enterprise Protective DNS (PDNS) with DNSSEC & Sinkhole
    has_pdns = bool(re.search(r"protective-dns|pdns|dns-sinkhole|rpz|dnssec-validat|internal-doh", low))
    if has_pdns:
        checks.append({"control": "enterprise_protective_dns", "status": "pass", "detail": "Enterprise Protective DNS (PDNS) with DNSSEC validation and sinkholing enforced"})
    else:
        score -= 20
        checks.append({"control": "enterprise_protective_dns", "status": "fail", "detail": "No enterprise Protective DNS forwarder, RPZ sinkhole, or DNSSEC validation detected"})
        recs.append("Direct all internal endpoints to enterprise Protective DNS (PDNS) resolvers with RPZ sinkholing and DNSSEC validation.")

    # 3. TLS Encrypted Client Hello (ECH) Visibility & Egress Control
    has_ech = bool(re.search(r"block-ech|ech-strip|strip-ech|ech-policy|encrypted-client-hello", low))
    if has_ech:
        checks.append({"control": "ech_tls_visibility_control", "status": "pass", "detail": "TLS Encrypted Client Hello (ECH) egress control preserves corporate SNI/TLS inspection"})
    else:
        score -= 15
        checks.append({"control": "ech_tls_visibility_control", "status": "fail", "detail": "No TLS Encrypted Client Hello (ECH) egress visibility or strip policy detected"})
        recs.append("Enforce ECH egress policy (strip HTTPS/SVCB ECH parameters on internal DNS or block unmanaged ECH) where TLS inspection is mandated.")

    # 4. Browser Canary Domain & MDM/GPO Lock
    has_canary = bool(re.search(r"use-application-dns\.net|canary-nxdomain|gpo-dns-lock|mdm-doh-disable", low))
    if has_canary:
        checks.append({"control": "browser_canary_domain_control", "status": "pass", "detail": "Browser DoH canary domain returns NXDOMAIN and MDM/GPO locks enterprise DNS"})
    else:
        score -= 15
        checks.append({"control": "browser_canary_domain_control", "status": "fail", "detail": "No browser canary-domain (use-application-dns.net) NXDOMAIN or MDM/GPO lock detected"})
        recs.append("Return NXDOMAIN for use-application-dns.net on internal resolvers and lock browser DNS-over-HTTPS settings via GPO/MDM.")

    # 5. DNS Tunneling, DGA & Evasion SIEM/NDR Telemetry
    has_siem = bool(re.search(r"dns-tunnel|dga-detect|syslog|siem|ndr-alert|log-setting", low))
    if has_siem:
        checks.append({"control": "dns_tunnel_evasion_detection", "status": "pass", "detail": "DNS tunneling, DGA, and encrypted-DNS evasion alerts forwarded to SIEM/NDR"})
    else:
        score -= 15
        checks.append({"control": "dns_tunnel_evasion_detection", "status": "fail", "detail": "No DNS tunneling/DGA detection or SIEM forwarding for DoH evasion detected"})
        recs.append("Enable DNS tunneling and DGA behavioral detection and forward blocked DoH/DoT/ECH evasion attempts to SIEM/NDR.")

    # 6. Scoped Resolver Exceptions (No Wildcard Bypass)
    has_scoped = bool(re.search(r"exception-expiry|approved-resolver-list|scoped-dns-allow|no-wildcard-dns", low))
    if has_scoped:
        checks.append({"control": "scoped_resolver_exceptions", "status": "pass", "detail": "External resolver exceptions are explicitly scoped with owner and expiration"})
    else:
        score -= 10
        checks.append({"control": "scoped_resolver_exceptions", "status": "fail", "detail": "No scoped resolver exception list or expiration governance detected"})
        recs.append("Restrict any break-glass external DNS resolver exceptions to a documented allow-list with owner and expiration date.")

    score = max(0, min(100, score))
    return {
        "vendor": plat,
        "encrypted_dns_score": score,
        "encrypted_dns_grade": _grade(score),
        "nsa_doh_ready": score >= 80 and not has_allow_any_doh,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_encrypted_dns_doh_ech_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Encrypted DNS (DoH/DoT/DoQ) & TLS ECH Egress Control Audit (NSA/CISA / NIST SC-7)",
        "",
        f"- **Platform:** `{res['vendor']}`",
        f"- **Encrypted DNS & ECH Score:** **{res['encrypted_dns_score']} / 100 ({res['encrypted_dns_grade']})**",
        f"- **NSA/CISA Encrypted DNS Ready:** `{'YES' if res['nsa_doh_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/encrypted-dns-doh-ech/audit")
async def api_encrypted_dns_doh_ech_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_encrypted_dns_doh_ech(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/encrypted-dns-doh-ech/audit.md")
async def ui_encrypted_dns_doh_ech_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_encrypted_dns_doh_ech(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported Encrypted DNS (DoH/DoT/DoQ) & ECH Audit ({res['encrypted_dns_score']}/100)")
    return Response(
        render_encrypted_dns_doh_ech_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-encrypted-dns-doh-ech-audit.md"'},
    )
