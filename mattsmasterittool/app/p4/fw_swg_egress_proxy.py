"""Secure Web Gateway (SWG), Egress Proxy & CASB URL Filtering Auditor (NIST SC-7 / CISA TIC 3.0).

Audits enterprise web egress and Secure Web Gateway policies across Zscaler ZIA, Palo Alto
PAN-OS/Prisma Access, Cisco Umbrella/WSA, Netskope, FortiProxy, and Squid:
- Explicit or enforced proxy egress (blocking direct-to-internet bypass and open-proxy relay).
- High-risk URL category blocking (malware, phishing, C2, newly-registered domains, proxy-avoidance).
- TLS/SSL egress inspection policy (blocking untrusted/expired certs and weak TLS versions).
- Inline malware/sandbox scanning, executable download control, and DLP/CASB tenant restrictions.
- User/group authentication attribution (SAML/Kerberos/OIDC) and SIEM web-access logging.
- Evasion prevention (blocking unmanaged DoH/DoT and QUIC/HTTP3 bypass of URL inspection).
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

COLS_SWG_EGRESS_PROXY = (
    ("vendor", "Detected or specified SWG / proxy vendor"),
    ("swg_score", "CISA TIC 3.0 & NIST SC-7 SWG egress security score (0-100)", "int"),
    ("swg_grade", "SWG egress security letter grade (A-F)"),
    ("tic3_egress_ready", "Whether the SWG policy meets CISA TIC 3.0 / NIST SC-7 baseline", "bool"),
    ("checks", "Per-control SWG / egress proxy check outcomes", "list"),
    ("recommendations", "Prioritized SWG and egress proxy hardening actions", "list"),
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
    if any(k in low for k in ("zscaler", "zia", "pac_url", "cloud_app_control")):
        return "zscaler"
    if any(k in low for k in ("url-filtering", "prisma-access", "pan-os", "decryption-profile")):
        return "panos"
    if any(k in low for k in ("netskope", "casb-policy")):
        return "netskope"
    if any(k in low for k in ("umbrella", "ironport", "wsa")):
        return "cisco_wsa"
    if any(k in low for k in ("config webfilter", "fortiproxy", "fortigate")):
        return "fortiproxy"
    if any(k in low for k in ("http_access", "ssl_bump", "squid")):
        return "squid"
    return "generic"


def audit_swg_egress_proxy(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit SWG, egress proxy, and URL/CASB filtering policy against NIST SC-7 & CISA TIC 3.0."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty SWG / egress proxy / URL-filtering configuration text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    open_proxy = bool(re.search(r"\b(?:http_access\s+allow\s+all|proxy_relay\s+allow\s+any|allow\s+all\s+egress)\b", low))
    egress_enforced = (
        bool(
            re.search(
                r"\b(?:http_access\s+deny\s+all|default[-_ ]?action\s+(?:block|deny)|block[-_ ]?direct[-_ ]?egress|explicit[-_ ]?proxy|transparent[-_ ]?proxy|enforce[-_ ]?proxy)\b",
                low,
            )
        )
        and not open_proxy
    )

    url_cats_blocked = bool(
        re.search(
            r"\b(?:malware|phishing|command-and-control|c2|newly[-_ ]?registered|proxy[-_ ]?avoidance|anonymizer|botnet)\b",
            low,
        )
    ) and bool(re.search(r"\b(?:block|deny|drop|reset-both|action\s+block)\b", low))

    tls_inspect = bool(
        re.search(
            r"\b(?:ssl[-_ ]?inspect|ssl_bump|tls[-_ ]?decryption|decryption[-_ ]?profile|ssl-forward-proxy|block-expired-certificate|block-untrusted-issuer)\b",
            low,
        )
    )

    malware_dlp_casb = bool(
        re.search(
            r"\b(?:sandbox|wildfire|dlp|casb|tenant[-_ ]?restriction|file[-_ ]?blocking|block[-_ ]?exe|icap_enable\s+on|antivirus|inline[-_ ]?av)\b",
            low,
        )
    )

    auth_logging = bool(
        re.search(
            r"\b(?:saml|kerberos|oidc|auth_param|user-id|access_log|siem|syslog|nanolog|log[-_ ]?forwarding)\b",
            low,
        )
    )

    evasion_ctrl = bool(
        re.search(
            r"\b(?:block[-_ ]?quic|quic\s+(?:block|deny|drop)|doh\s+(?:block|deny|drop)|dns-over-https\s+(?:block|deny)|http3\s+(?:block|deny)|block[-_ ]?doh)\b",
            low,
        )
    )

    checks: list[dict[str, Any]] = [
        {
            "check": "default_deny_and_no_open_proxy",
            "status": "pass" if egress_enforced else "fail",
            "detail": (
                "Enforced egress proxy policy with default-deny and no open-proxy relay"
                if egress_enforced
                else "Open-proxy rule detected or default-deny egress enforcement missing"
            ),
        },
        {
            "check": "high_risk_url_categories_blocked",
            "status": "pass" if url_cats_blocked else "fail",
            "detail": (
                "High-risk URL categories (malware, phishing, C2, NRD, proxy-avoidance) blocked"
                if url_cats_blocked
                else "Blocking of high-risk URL categories (malware/phishing/C2/NRD) not detected"
            ),
        },
        {
            "check": "tls_egress_inspection_enabled",
            "status": "pass" if tls_inspect else "fail",
            "detail": (
                "TLS/SSL egress decryption & certificate validation policy enabled"
                if tls_inspect
                else "No TLS/SSL egress inspection or untrusted-certificate blocking detected"
            ),
        },
        {
            "check": "inline_sandbox_dlp_casb_controls",
            "status": "pass" if malware_dlp_casb else "warn",
            "detail": (
                "Inline malware/sandbox inspection, file-blocking, or DLP/CASB tenant restrictions active"
                if malware_dlp_casb
                else "Inline sandbox, file-blocking, or DLP/CASB tenant restriction controls not detected"
            ),
        },
        {
            "check": "user_auth_and_siem_web_logging",
            "status": "pass" if auth_logging else "warn",
            "detail": (
                "User authentication attribution (SAML/Kerberos/User-ID) and SIEM web logging enabled"
                if auth_logging
                else "User authentication attribution or SIEM web-access logging not detected"
            ),
        },
        {
            "check": "quic_and_doh_bypass_prevention",
            "status": "pass" if evasion_ctrl else "warn",
            "detail": (
                "QUIC/HTTP3 and unmanaged DNS-over-HTTPS (DoH) bypass prevention configured"
                if evasion_ctrl
                else "No QUIC/HTTP3 downgrade or unmanaged DoH blocking detected (browsers may bypass SWG)"
            ),
        },
    ]

    weights = {
        "default_deny_and_no_open_proxy": (25, "Remove any open-proxy allow-all rule and enforce default-deny egress through the SWG (NIST SC-7(5))."),
        "high_risk_url_categories_blocked": (20, "Block malware, phishing, C2, newly-registered domains (NRD), and proxy-avoidance URL categories."),
        "tls_egress_inspection_enabled": (20, "Enable TLS forward-proxy inspection with untrusted/expired certificate blocking (exempting regulated healthcare/finance only)."),
        "inline_sandbox_dlp_casb_controls": (15, "Enable inline AV/sandbox file inspection, executable download blocking, and CASB/DLP tenant restrictions."),
        "user_auth_and_siem_web_logging": (10, "Bind web egress sessions to SAML/Kerberos/User-ID identity and stream web access logs to SIEM."),
        "quic_and_doh_bypass_prevention": (10, "Block UDP/443 QUIC and unmanaged DoH resolvers at the perimeter so browsers fall back to inspected HTTPS."),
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
        "swg_score": score,
        "swg_grade": _grade(score),
        "tic3_egress_ready": egress_enforced and url_cats_blocked and tls_inspect and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_swg_egress_proxy_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Secure Web Gateway (SWG) & Egress Proxy Audit (NIST SC-7 / CISA TIC 3.0)",
        "",
        f"- **Vendor:** `{res['vendor']}` | **SWG Score:** **{res['swg_score']} / 100 ({res['swg_grade']})**",
        f"- **CISA TIC 3.0 Egress Ready:** `{'YES' if res['tic3_egress_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/swg-egress-proxy/audit")
async def api_network_swg_egress_proxy_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_swg_egress_proxy(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/swg-egress-proxy/audit.md")
async def ui_network_swg_egress_proxy_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_swg_egress_proxy(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported SWG egress proxy audit ({res['vendor']}, {res['swg_score']}/100)")
    return Response(
        render_swg_egress_proxy_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-swg-egress-proxy-audit.md"'},
    )
