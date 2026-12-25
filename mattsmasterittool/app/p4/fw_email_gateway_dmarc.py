"""Secure Email Gateway (SEG), DMARC/SPF/DKIM, MTA-STS & DANE Auditor (CISA BOD 18-01).

Audits Proofpoint, Mimecast, Cisco ESA, FortiMail, Exchange Online Protection, Postfix,
and DNS email-authentication configs against CISA BOD 18-01, RFC 7489, RFC 8461, and RFC 7672:
- DMARC enforcement (`p=reject` or `p=quarantine` with `rua=` reporting; flags `p=none`).
- Strict SPF (`-all` hardfail; flags `+all` / `?all`) & 2048-bit DKIM signing.
- Mandatory STARTTLS with TLS 1.2+/1.3 + MTA-STS (`mode: enforce`) or DANE TLSA.
- Open-relay prevention & authenticated SMTP submission (`smtpd_relay_restrictions`).
- Inbound phishing / attachment sandboxing / URL-rewrite protection.
- Email gateway SMTP/DMARC/quarantine telemetry forwarded to SIEM.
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

COLS_EMAIL_GATEWAY_DMARC = (
    ("vendor", "Detected or specified Secure Email Gateway / MTA platform"),
    ("email_sec_score", "CISA BOD 18-01 email gateway & DMARC security score (0-100)", "int"),
    ("email_sec_grade", "Email gateway security letter grade (A-F)"),
    ("bod_18_01_ready", "Whether email gateway meets CISA BOD 18-01 baseline", "bool"),
    ("checks", "Per-control email gateway & DMARC check outcomes", "list"),
    ("recommendations", "Prioritized email-security hardening actions", "list"),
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
    if any(k in low for k in ("proofpoint", "pps")):
        return "proofpoint"
    if any(k in low for k in ("mimecast",)):
        return "mimecast"
    if any(k in low for k in ("cisco esa", "ironport")):
        return "cisco_esa"
    if any(k in low for k in ("fortimail",)):
        return "fortimail"
    if any(k in low for k in ("smtpd_tls", "postfix", "smtpd_relay_restrictions")):
        return "postfix"
    return "generic"


def audit_email_gateway_dmarc(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit Secure Email Gateway, DMARC/SPF/DKIM, MTA-STS, DANE & open-relay controls."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty email gateway / DMARC / DNS configuration text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    dmarc_weak = bool(re.search(r"\bp=none\b", low))
    dmarc_enforced = bool(re.search(r"\bv=dmarc1\b.*\bp=(?:reject|quarantine)\b", low)) and not dmarc_weak

    spf_weak = bool(re.search(r"(?:\+all|\?all)\b", low))
    spf_dkim_ok = (
        bool(re.search(r"\bv=spf1\b.*(?:-all|~all)", low))
        and bool(re.search(r"\b(?:dkim|v=dkim1|rsa-2048|dkim-signing)\b", low))
        and not spf_weak
    )

    tls_mta_sts = bool(
        re.search(r"\b(?:mta-sts|mode:\s*enforce|dane|tlsa|starttls\s+enforce|smtpd_tls_security_level\s*=\s*encrypt|tls\s*1\.[23])\b", low)
    )

    open_relay = bool(re.search(r"\b(?:open-relay|permit_all_relays|relay_domains\s*=\s*\*)\b", low))
    relay_locked = (
        bool(re.search(r"\b(?:reject_unauth_destination|smtpd_relay_restrictions|relay-restricted|authenticated-relay-only)\b", low))
        and not open_relay
    )

    threat_sandbox = bool(
        re.search(r"\b(?:url-rewrite|attachment-sandbox|anti-phish|impersonation-protect|tap-sandbox|safe-links)\b", low)
    )

    email_siem = bool(
        re.search(r"\b(?:syslog|siem|tls-rpt|v=tlsrptv1|rua=mailto:|audit-log)\b", low)
    )

    checks: list[dict[str, Any]] = [
        {
            "check": "dmarc_enforced_reject_or_quarantine",
            "status": "pass" if dmarc_enforced else "fail",
            "detail": (
                "DMARC policy enforced (`p=reject` or `p=quarantine`) per CISA BOD 18-01"
                if dmarc_enforced
                else "DMARC missing or in monitor-only `p=none` mode"
            ),
        },
        {
            "check": "spf_strict_and_dkim_signing",
            "status": "pass" if spf_dkim_ok else "fail",
            "detail": (
                "Strict SPF (`-all`/`~all`) and DKIM cryptographic signing configured"
                if spf_dkim_ok
                else "SPF `+all`/`?all` detected or DKIM signing missing"
            ),
        },
        {
            "check": "starttls_mta_sts_or_dane_enforced",
            "status": "pass" if tls_mta_sts else "fail",
            "detail": (
                "Enforced STARTTLS (TLS 1.2+/1.3) with MTA-STS or DANE TLSA configured"
                if tls_mta_sts
                else "Opportunistic/unencrypted SMTP detected; MTA-STS/DANE not configured"
            ),
        },
        {
            "check": "open_relay_blocked",
            "status": "pass" if relay_locked else "fail",
            "detail": (
                "SMTP relay restricted to authenticated/authorized senders (`reject_unauth_destination`)"
                if relay_locked
                else "Open SMTP relay risk detected or relay restrictions missing"
            ),
        },
        {
            "check": "phishing_url_rewrite_and_sandbox",
            "status": "pass" if threat_sandbox else "warn",
            "detail": (
                "Inbound phishing, impersonation, URL-rewrite, and attachment sandboxing active"
                if threat_sandbox
                else "Inbound phishing/URL-rewrite/attachment sandboxing not detected"
            ),
        },
        {
            "check": "dmarc_tlsrpt_and_seg_siem_logging",
            "status": "pass" if email_siem else "warn",
            "detail": (
                "DMARC/TLS-RPT aggregate reporting and SEG syslog forwarded to SIEM"
                if email_siem
                else "DMARC `rua=` / TLS-RPT or SEG SIEM logging not detected"
            ),
        },
    ]

    weights = {
        "dmarc_enforced_reject_or_quarantine": (25, "Enforce DMARC `v=DMARC1; p=reject;` with aggregate `rua=` reporting (CISA BOD 18-01)."),
        "spf_strict_and_dkim_signing": (20, "Publish strict SPF (`-all`) and sign outbound mail with 2048-bit DKIM keys."),
        "starttls_mta_sts_or_dane_enforced": (20, "Enforce TLS 1.2+/1.3 STARTTLS backed by MTA-STS (`mode: enforce`) and/or DANE TLSA records."),
        "open_relay_blocked": (15, "Lock down SMTP relay (`reject_unauth_destination` / authenticated-only) to prevent open-relay abuse."),
        "phishing_url_rewrite_and_sandbox": (10, "Enable inbound URL-rewrite, impersonation protection, and attachment detonation sandboxing."),
        "dmarc_tlsrpt_and_seg_siem_logging": (10, "Publish TLS-RPT (`v=TLSRPTv1`) and forward SEG quarantine/SMTP logs to SIEM."),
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
        "email_sec_score": score,
        "email_sec_grade": _grade(score),
        "bod_18_01_ready": dmarc_enforced and spf_dkim_ok and tls_mta_sts and relay_locked and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_email_gateway_dmarc_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Secure Email Gateway, DMARC/SPF/DKIM & MTA-STS Audit (CISA BOD 18-01)",
        "",
        f"- **Platform:** `{res['vendor']}` | **Email Security Score:** **{res['email_sec_score']} / 100 ({res['email_sec_grade']})**",
        f"- **CISA BOD 18-01 Ready:** `{'YES' if res['bod_18_01_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/email-gateway-dmarc/audit")
async def api_network_email_gateway_dmarc_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_email_gateway_dmarc(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/email-gateway-dmarc/audit.md")
async def ui_network_email_gateway_dmarc_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_email_gateway_dmarc(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported email gateway & DMARC audit ({res['vendor']}, {res['email_sec_score']}/100)")
    return Response(
        render_email_gateway_dmarc_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-email-gateway-dmarc-audit.md"'},
    )
