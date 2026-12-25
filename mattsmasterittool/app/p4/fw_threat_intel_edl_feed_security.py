"""NGFW External Dynamic Lists (EDL), Threat-Intel Feed & Automated Blocklist Auditor (NIST SI-4 / SI-5 / CISA AIS).

Audits Palo Alto EDL, FortiGate External Connectors, Cisco FMC TID/STIX, and pfSense pfBlockerNG configs:
- HTTPS TLS 1.2+ certificate-verified feed transport (flags cleartext `http://` or `verify-cert disable`).
- Authenticated / cryptographically signed TAXII 2.1 / STIX / AIS threat-intel feed sources.
- Rapid feed refresh cadence (<= 15 minutes / five-minute polling) to block fast-flux C2 indicators.
- Fail-closed / last-known-good cache preservation on upstream feed outage (prevents empty-list bypass).
- Bidirectional inbound + outbound enforcement blocking C2, Tor exit, and bulletproof-hoster IOCs.
- EDL hit matches and feed refresh-failure alerts forwarded to SIEM/SOAR.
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

COLS_THREAT_INTEL_EDL = (
    ("vendor", "Detected or specified NGFW EDL / threat-intel platform"),
    ("edl_security_score", "NIST SI-4 / SI-5 NGFW EDL & threat-intel feed security score (0-100)", "int"),
    ("edl_security_grade", "EDL & threat-intel security letter grade (A-F)"),
    ("cisa_ais_edl_ready", "Whether NGFW EDL / threat-intel feeds meet NIST SI-4/SI-5 & CISA AIS baseline", "bool"),
    ("checks", "Per-control HTTPS cert-verify, auth, refresh-cadence & bidirectional block outcomes", "list"),
    ("recommendations", "Prioritized NGFW EDL & threat-intel hardening actions", "list"),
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
    if any(k in low for k in ("external-list", "certificate-profile", "pan-os", "paloalto")):
        return "paloalto_edl"
    if any(k in low for k in ("system external-resource", "fortigate", "fortios")):
        return "fortigate_ext_feed"
    if any(k in low for k in ("taxii", "stix", "fmc", "firepower")):
        return "cisco_fmc_tid"
    if any(k in low for k in ("pfblockerng", "pfsense")):
        return "pfsense_pfblocker"
    return "multi_vendor_edl"


def audit_threat_intel_edl_feeds(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit NGFW EDL & threat-intel feed configuration against NIST SI-4 / SI-5 / CISA AIS."""
    txt = (config_text or "").strip()
    if not txt:
        raise ValueError("Provide non-empty config_text")

    low = txt.lower()
    plat = _detect_vendor(txt, vendor)
    checks: list[dict[str, Any]] = []
    recs: list[str] = []
    score = 100

    # 1. HTTPS TLS 1.2+ Certificate-Verified Feed Transport
    has_https_verify = bool(re.search(r"https://.*|certificate-profile|verify-cert\s+enable|tls-verify\s+true", low))
    has_insecure_feed = bool(re.search(r"http://|verify-cert\s+disable|insecure-skip-verify|tls-verify\s+false", low))
    if has_https_verify and not has_insecure_feed:
        checks.append({"control": "edl_https_cert_verify", "status": "pass", "detail": "HTTPS feed transport with strict TLS certificate verification enabled"})
    else:
        score -= 25
        checks.append({"control": "edl_https_cert_verify", "status": "fail", "detail": "Cleartext HTTP feed or disabled TLS certificate verification detected"})
        recs.append("Serve all NGFW EDLs exclusively over HTTPS with a pinned `certificate-profile` (zero `http://` or disabled cert checks).")

    # 2. Authenticated / Signed TAXII / Feed Source
    has_feed_auth = bool(re.search(r"client-cert|mtls|api-key|basic-auth|taxii|stix|hmac|gpg-verify|auth-profile", low))
    if has_feed_auth:
        checks.append({"control": "edl_source_authentication", "status": "pass", "detail": "Authenticated / signed threat-intel feed source configured"})
    else:
        score -= 15
        checks.append({"control": "edl_source_authentication", "status": "fail", "detail": "No client-cert, mTLS, or authenticated TAXII/STIX feed auth detected"})
        recs.append("Authenticate threat-intel EDL fetches with mTLS client certificates or scoped API credentials to prevent feed poisoning.")

    # 3. Rapid Refresh Cadence (<= 15 min)
    has_fast_refresh = bool(re.search(r"five-minute|refresh-rate\s+([1-9]|1[0-5])\b|interval\s+([1-9]|1[0-5])m|recurring\s+five-minute", low))
    if has_fast_refresh:
        checks.append({"control": "edl_fast_refresh_cadence", "status": "pass", "detail": "Sub-15-minute EDL refresh cadence keeps C2 blocklists fresh"})
    else:
        score -= 15
        checks.append({"control": "edl_fast_refresh_cadence", "status": "fail", "detail": "No sub-15-minute EDL refresh interval detected"})
        recs.append("Set high-priority C2/ransomware EDL refresh intervals to `five-minute` (<= 15 min) to block fast-flux infrastructure.")

    # 4. Last-Known-Good Cache / Fail-Closed on Feed Outage
    has_cache_guard = bool(re.search(r"retain-cache|last-known-good|fail-closed|cache-fallback|keep-previous", low))
    if has_cache_guard:
        checks.append({"control": "edl_fail_closed_cache", "status": "pass", "detail": "Last-known-good EDL cache preserved on upstream feed outage"})
    else:
        score -= 15
        checks.append({"control": "edl_fail_closed_cache", "status": "fail", "detail": "No last-known-good cache preservation configured for feed outage"})
        recs.append("Retain last-known-good EDL entries on upstream fetch failures so a feed outage never opens a fail-open bypass.")

    # 5. Bidirectional Inbound + Outbound C2 Block Enforcement
    has_bidir = bool(re.search(r"inbound.*outbound|egress.*block|action\s+(deny|drop|block).*edl|block-c2|bidirectional", low))
    if has_bidir:
        checks.append({"control": "edl_bidirectional_blocking", "status": "pass", "detail": "Bidirectional inbound + outbound C2/IOC block rules enforced"})
    else:
        score -= 20
        checks.append({"control": "edl_bidirectional_blocking", "status": "fail", "detail": "Missing bidirectional inbound + outbound EDL block enforcement"})
        recs.append("Enforce EDL block rules bidirectionally (both inbound perimeter and outbound egress C2 beaconing) at the top of the rulebase.")

    # 6. EDL Hit & Refresh-Failure SIEM Telemetry
    has_siem = bool(re.search(r"log-setting|syslog|siem|log-at-start|alert-on-fail|edl-log", low))
    if has_siem:
        checks.append({"control": "edl_siem_alerting", "status": "pass", "detail": "EDL block hits and feed refresh failures forwarded to SIEM"})
    else:
        score -= 10
        checks.append({"control": "edl_siem_alerting", "status": "fail", "detail": "No SIEM logging for EDL hits or refresh failures detected"})
        recs.append("Forward EDL hit logs and feed fetch/certificate failure alerts to SIEM/SOAR for immediate SOC triage.")

    score = max(0, min(100, score))
    return {
        "vendor": plat,
        "edl_security_score": score,
        "edl_security_grade": _grade(score),
        "cisa_ais_edl_ready": score >= 80 and not has_insecure_feed,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_threat_intel_edl_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# NGFW External Dynamic Lists (EDL) & Threat-Intel Feed Audit (NIST SI-4 / SI-5 / CISA AIS)",
        "",
        f"- **Platform:** `{res['vendor']}`",
        f"- **EDL Security Score:** **{res['edl_security_score']} / 100 ({res['edl_security_grade']})**",
        f"- **CISA AIS / NIST SI-4 Ready:** `{'YES' if res['cisa_ais_edl_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/threat-intel-edl-security/audit")
async def api_threat_intel_edl_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_threat_intel_edl_feeds(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/threat-intel-edl-security/audit.md")
async def ui_threat_intel_edl_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_threat_intel_edl_feeds(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported NGFW Threat-Intel EDL Feed Audit ({res['edl_security_score']}/100)")
    return Response(
        render_threat_intel_edl_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-threat-intel-edl-audit.md"'},
    )
