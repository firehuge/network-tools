"""Authoritative DNS, DNSSEC, TSIG Zone-Transfer & RRL Security Auditor (NIST SP 800-81-2).

Audits authoritative DNS and DNSSEC server configurations across BIND 9, Infoblox NIOS,
Windows DNS, AWS Route 53, Cloudflare DNS, and PowerDNS:
- DNSSEC zone signing with modern ECDSA/Ed25519/SHA-256 algorithms & NSEC3 (flags SHA-1 / unsigned).
- Restricted AXFR/IXFR zone transfers using explicit secondary IPs + TSIG keys (flags allow-transfer any).
- Open-resolver prevention (recursion disabled on authoritative or locked to internal ACLs).
- Response Rate Limiting (RRL) enabled to prevent DNS amplification DDoS abuse.
- Server fingerprinting / version hiding (`version "none"`, `minimal-responses yes`) and CAA/split-horizon hygiene.
- DNS query, RPZ, and zone-transfer audit logging forwarded to SIEM.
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

COLS_DNSSEC_ZONE_SECURITY = (
    ("vendor", "Detected or specified DNS server / platform"),
    ("dnssec_score", "NIST SP 800-81-2 authoritative DNS & DNSSEC security score (0-100)", "int"),
    ("dnssec_grade", "DNSSEC / DNS security letter grade (A-F)"),
    ("nist_800_81_ready", "Whether DNS config meets NIST SP 800-81-2 & OMB M-08-23 baseline", "bool"),
    ("checks", "Per-control DNSSEC & zone security check outcomes", "list"),
    ("recommendations", "Prioritized authoritative DNS & DNSSEC hardening actions", "list"),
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
    if any(k in low for k in ("named.conf", "allow-transfer", "dnssec-policy", "bind")):
        return "bind9"
    if any(k in low for k in ("infoblox", "nios", "grid-member")):
        return "infoblox"
    if any(k in low for k in ("route53", "hosted-zone", "kms-key-arn")):
        return "aws_route53"
    if any(k in low for k in ("cloudflare", "dnssec_status")):
        return "cloudflare"
    if any(k in low for k in ("powerdns", "pdns")):
        return "powerdns"
    if any(k in low for k in ("dnscmd", "windows dns", "securesocket")):
        return "windows_dns"
    return "generic"


def audit_dnssec_zone_security(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit authoritative DNS, DNSSEC, TSIG zone-transfer & RRL security against NIST SP 800-81-2."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty authoritative DNS / DNSSEC configuration text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    weak_dnssec = bool(re.search(r"\b(?:rsasha1|algorithm\s+(?:5|7)\b|dnssec-enable\s+no|dnssec\s+disable)\b", low))
    dnssec_signed = (
        bool(
            re.search(
                r"\b(?:dnssec-policy|dnssec-enable\s+yes|dnssec\s+enable|ecdsap256sha256|ecdsap384sha384|ed25519|rsasha256|nsec3param|inline-signing\s+yes)\b",
                low,
            )
        )
        and not weak_dnssec
    )

    open_axfr = bool(re.search(r"\b(?:allow-transfer\s*\{\s*any|axfr\s+allow\s+any|zone-transfer\s+any)\b", low))
    tsig_axfr_locked = (
        bool(
            re.search(
                r"\b(?:allow-transfer\s*\{\s*(?:none|key\s+\S+|\d+\.\d+\.\d+\.\d+)|tsig|hmac-sha256|hmac-sha512|axfr-restricted)\b",
                low,
            )
        )
        and not open_axfr
    )

    open_resolver = bool(re.search(r"\b(?:allow-recursion\s*\{\s*any|recursion\s+yes.{0,40}allow-query\s*\{\s*any)\b", low, re.DOTALL))
    recursion_locked = (
        bool(
            re.search(
                r"\b(?:recursion\s+no|allow-recursion\s*\{\s*(?:none|internal|trusted|localhost)|split-horizon|view\s+\"internal\")\b",
                low,
            )
        )
        and not open_resolver
    )

    rrl_enabled = bool(
        re.search(r"\b(?:rate-limit\b|responses-per-second|rrl\s+enable|dns-rate-limit)\b", low)
    )

    version_hidden = bool(
        re.search(r"\b(?:version\s+\"none\"|version\s+none|minimal-responses\s+yes|hide-version|caa\s+0\s+issue)\b", low)
    )

    dns_logging = bool(
        re.search(r"\b(?:channel\s+\S+\s*\{\s*syslog|querylog\s+yes|category\s+queries|category\s+xfer|syslog|siem|dnstap)\b", low)
    )

    checks: list[dict[str, Any]] = [
        {
            "check": "dnssec_modern_signing_enabled",
            "status": "pass" if dnssec_signed else "fail",
            "detail": (
                "DNSSEC signing enabled with modern ECDSA/Ed25519/SHA-256 algorithm"
                if dnssec_signed
                else "DNSSEC disabled, missing, or using deprecated SHA-1 algorithm"
            ),
        },
        {
            "check": "axfr_ixfr_restricted_with_tsig",
            "status": "pass" if tsig_axfr_locked else "fail",
            "detail": (
                "AXFR/IXFR zone transfers locked to authorized secondaries / TSIG keys (no open transfer)"
                if tsig_axfr_locked
                else "Open AXFR zone transfer (`any`) detected or TSIG/IP restriction missing"
            ),
        },
        {
            "check": "open_resolver_recursion_blocked",
            "status": "pass" if recursion_locked else "fail",
            "detail": (
                "Recursion disabled on authoritative server or locked to internal ACL / split-horizon view"
                if recursion_locked
                else "Open DNS resolver (`allow-recursion any`) detected or recursion restriction missing"
            ),
        },
        {
            "check": "response_rate_limiting_rrl_enabled",
            "status": "pass" if rrl_enabled else "warn",
            "detail": (
                "Response Rate Limiting (RRL) configured to prevent DNS amplification attacks"
                if rrl_enabled
                else "Response Rate Limiting (RRL) not detected"
            ),
        },
        {
            "check": "version_hiding_and_minimal_responses",
            "status": "pass" if version_hidden else "warn",
            "detail": (
                "DNS server version hiding, minimal-responses, or CAA hygiene configured"
                if version_hidden
                else "DNS server version hiding (`version \"none\"`) and `minimal-responses` not detected"
            ),
        },
        {
            "check": "dns_query_and_xfer_siem_logging",
            "status": "pass" if dns_logging else "warn",
            "detail": (
                "DNS query/dnstap and zone-transfer logging forwarded to SIEM"
                if dns_logging
                else "DNS query/dnstap or zone-transfer SIEM logging not detected"
            ),
        },
    ]

    weights = {
        "dnssec_modern_signing_enabled": (25, "Enable DNSSEC zone signing with ECDSA P-256 (algo 13) or Ed25519 (algo 15) and NSEC3 (NIST SP 800-81-2)."),
        "axfr_ixfr_restricted_with_tsig": (25, "Restrict AXFR/IXFR zone transfers to explicit secondary IPs authenticated with HMAC-SHA256 TSIG keys."),
        "open_resolver_recursion_blocked": (20, "Disable recursion on authoritative DNS servers (`recursion no`) or lock recursion strictly to internal ACLs."),
        "response_rate_limiting_rrl_enabled": (15, "Enable Response Rate Limiting (RRL) to prevent authoritative servers from being abused in DNS amplification DDoS."),
        "version_hiding_and_minimal_responses": (10, "Hide server version strings (`version \"none\"`), enable `minimal-responses yes`, and publish CAA records."),
        "dns_query_and_xfer_siem_logging": (5, "Enable `dnstap`/syslog query and zone-transfer logging to SIEM for tunneling and exfiltration detection."),
    }

    penalty = 0
    recs: list[str] = []
    for chk in checks:
        if chk["status"] != "pass":
            pen, rec = weights[chk["check"]]
            penalty += pen
            recs.append(rec)

    score = max(0, 100 - min(100, penalty))
    return {
        "vendor": v_used,
        "dnssec_score": score,
        "dnssec_grade": _grade(score),
        "nist_800_81_ready": dnssec_signed and tsig_axfr_locked and recursion_locked and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_dnssec_zone_security_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Authoritative DNS, DNSSEC & Zone-Transfer Security Audit (NIST SP 800-81-2)",
        "",
        f"- **Platform:** `{res['vendor']}` | **DNSSEC Score:** **{res['dnssec_score']} / 100 ({res['dnssec_grade']})**",
        f"- **NIST SP 800-81-2 Ready:** `{'YES' if res['nist_800_81_ready'] else 'NO'}`",
        "",
        "| Check | Status | Detail |",
        "| --- | --- | --- |",
    ]
    for c in res.get("checks") or []:
        lines.append(f"| `{c['check']}` | {str(c['status']).upper()} | {c['detail']} |")
    if res.get("recommendations"):
        lines.extend(["", "## Hardening Recommendations", ""])
        for r in res["recommendations"]:
            lines.append(f"- {r}")
    lines.append("")
    return "\n".join(lines)


@router.post("/api/v1/network/dnssec-zone-security/audit")
async def api_network_dnssec_zone_security_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_dnssec_zone_security(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/dnssec-zone-security/audit.md")
async def ui_network_dnssec_zone_security_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_dnssec_zone_security(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported authoritative DNS/DNSSEC security audit ({res['vendor']}, {res['dnssec_score']}/100)")
    return Response(
        render_dnssec_zone_security_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-dnssec-zone-security-audit.md"'},
    )
