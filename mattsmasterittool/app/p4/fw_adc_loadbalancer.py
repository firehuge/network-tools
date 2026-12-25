"""Load Balancer, ADC & Reverse-Proxy Security Auditor (NIST SP 800-52r2 / OWASP / PCI-DSS 4.0).

Audits ADC and load-balancer configurations across F5 BIG-IP LTM, Citrix NetScaler,
HAProxy, NGINX Plus, and AWS ALB/NLB:
- Modern TLS 1.2/1.3 ciphers only (no SSLv3, TLS 1.0/1.1, RC4, 3DES, or export suites).
- Secure persistence cookies (HttpOnly, Secure, SameSite, or cookie encryption).
- Active L4/L7 backend pool health monitors configured.
- End-to-end backend TLS re-encryption / mTLS (not cleartext backend pools).
- X-Forwarded-For proxy header hygiene & HSTS enforcement.
- Connection limits & slowloris / HTTP request timeout protections.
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

COLS_ADC_LB = (
    ("vendor", "Detected or specified ADC / load-balancer vendor"),
    ("adc_score", "NIST SP 800-52r2 & PCI-DSS 4.0 ADC/load-balancer security score (0-100)", "int"),
    ("adc_grade", "ADC security posture letter grade (A-F)"),
    ("adc_hardened_ready", "Whether the ADC meets TLS 1.2+/cookie/backend-TLS baseline", "bool"),
    ("checks", "Per-control ADC & load-balancer check outcomes", "list"),
    ("recommendations", "Prioritized ADC hardening actions", "list"),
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
    if any(k in low for k in ("ltm virtual", "ltm pool", "client-ssl", "serverssl", "big-ip")):
        return "f5_bigip"
    if any(k in low for k in ("add lb vserver", "set ssl vserver", "netscaler", "citrix")):
        return "netscaler"
    if any(k in low for k in ("frontend ", "backend ", "option httpchk", "haproxy")):
        return "haproxy"
    if any(k in low for k in ("upstream ", "proxy_pass", "ssl_protocols", "nginx")):
        return "nginx"
    if any(k in low for k in ("aws_lb_listener", "ssl_policy", "target_group", "elbs")):
        return "aws_alb"
    return "generic"


def audit_adc_loadbalancer(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit ADC / load-balancer configuration against NIST SP 800-52r2, OWASP, and PCI-DSS 4.0."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty ADC or load-balancer configuration text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    weak_tls = bool(
        re.search(
            r"(?<!no-)(?<!-)\b(?:sslv3|ssl3|tlsv1\.0|tlsv1\.1|tls1\.0|tls1\.1|rc4|3des|des-cbc3|export)\b",
            low,
        )
    ) and not bool(re.search(r"\b(?:no-sslv3|no-tlsv1|tls1\s+disabled|tls11\s+disabled)\b", low))
    modern_tls = (
        bool(
            re.search(
                r"\b(?:tlsv1\.2|tlsv1\.3|tls1\.2|tls1\.3|tls12|tls13|ecdhe|elbssecuritypolicy-tls13|ssl-min-ver\s+tlsv1\.2|no-tlsv11)\b",
                low,
            )
        )
        and not weak_tls
    )

    secure_cookies = bool(
        re.search(
            r"\b(?:httponly|cookie-encryption|encrypt-cookie-poolname|samesite|cookie\s+[^\n]{0,60}secure|persist\s+cookie[^\n]{0,60}secure)\b",
            low,
        )
    )

    health_mon = bool(
        re.search(
            r"\b(?:monitor\s+\S+|option\s+httpchk|health_check|healthcheck|check\s+inter|lb\s+monitor)\b",
            low,
        )
    )

    backend_tls = bool(
        re.search(
            r"\b(?:serverssl|server-ssl|ssl\s+verify\s+required|proxy_pass\s+https://|protocol\s*[:=]\s*[\"']?https|backend[^\n]{0,80}\bssl\b)\b",
            low,
        )
    )

    xff_hsts = bool(
        re.search(
            r"\b(?:insert-xforwarded-for|x-forwarded-for|option\s+forwardfor|strict-transport-security|hsts)\b",
            low,
        )
    )

    conn_limits = bool(
        re.search(
            r"\b(?:connection-limit|maxconn|timeout\s+http-request|client_header_timeout|client_body_timeout|eviction-policy|rate-limit|limit_conn)\b",
            low,
        )
    )

    checks: list[dict[str, Any]] = [
        {
            "check": "modern_tls_ciphers_only",
            "status": "pass" if modern_tls else "fail",
            "detail": (
                "Modern TLS 1.2/1.3 strong cipher profile enforced with legacy protocols disabled"
                if modern_tls
                else "Weak TLS/SSL protocols (SSLv3/TLS 1.0/1.1/RC4/3DES) detected or TLS 1.2+ not enforced"
            ),
        },
        {
            "check": "secure_persistence_cookies",
            "status": "pass" if secure_cookies else "fail",
            "detail": (
                "Persistence cookies hardened with HttpOnly/Secure/SameSite or encryption"
                if secure_cookies
                else "Persistence cookie security flags (HttpOnly/Secure/SameSite/encryption) not detected"
            ),
        },
        {
            "check": "active_health_monitors_configured",
            "status": "pass" if health_mon else "warn",
            "detail": (
                "Active L4/L7 backend pool health monitors configured"
                if health_mon
                else "Active backend pool health monitor not detected"
            ),
        },
        {
            "check": "backend_reencryption_or_mtls",
            "status": "pass" if backend_tls else "fail",
            "detail": (
                "End-to-end backend TLS re-encryption / certificate verification enabled"
                if backend_tls
                else "Backend pool TLS re-encryption (serverssl / HTTPS upstream) not detected"
            ),
        },
        {
            "check": "xff_header_hygiene_and_hsts",
            "status": "pass" if xff_hsts else "warn",
            "detail": (
                "X-Forwarded-For proxy header hygiene or HSTS header configured"
                if xff_hsts
                else "X-Forwarded-For insertion/scrubbing and HSTS headers not detected"
            ),
        },
        {
            "check": "connection_and_slowloris_limits",
            "status": "pass" if conn_limits else "warn",
            "detail": (
                "Connection caps and slowloris HTTP request timeouts enforced"
                if conn_limits
                else "No connection limits (maxconn/connection-limit) or slowloris timeouts detected"
            ),
        },
    ]

    weights = {
        "modern_tls_ciphers_only": (25, "Disable SSLv3, TLS 1.0, TLS 1.1, RC4, and 3DES; enforce TLS 1.2/1.3 with ECDHE forward secrecy (NIST SP 800-52r2)."),
        "secure_persistence_cookies": (20, "Set Secure, HttpOnly, SameSite, and cookie encryption on all ADC persistence cookies."),
        "active_health_monitors_configured": (15, "Attach active L4/L7 health monitors to every backend pool to prevent black-holing traffic."),
        "backend_reencryption_or_mtls": (15, "Enable end-to-end backend TLS re-encryption (e.g., F5 serverssl, HAProxy ssl verify required, HTTPS upstream)."),
        "xff_header_hygiene_and_hsts": (15, "Sanitize/insert X-Forwarded-For at the ADC edge and inject Strict-Transport-Security (HSTS)."),
        "connection_and_slowloris_limits": (10, "Configure maxconn/connection-limit caps and tight HTTP header/request timeouts to mitigate slowloris DoS."),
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
        "adc_score": score,
        "adc_grade": _grade(score),
        "adc_hardened_ready": modern_tls and secure_cookies and backend_tls and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_adc_loadbalancer_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Load Balancer, ADC & Reverse-Proxy Security Audit (NIST SP 800-52r2 / PCI-DSS 4.0)",
        "",
        f"- **Vendor:** `{res['vendor']}` | **ADC Security Score:** **{res['adc_score']} / 100 ({res['adc_grade']})**",
        f"- **ADC Hardened Baseline Ready:** `{'YES' if res['adc_hardened_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/adc-loadbalancer/audit")
async def api_network_adc_loadbalancer_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_adc_loadbalancer(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/adc-loadbalancer/audit.md")
async def ui_network_adc_loadbalancer_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_adc_loadbalancer(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported ADC/Load-Balancer security audit ({res['vendor']}, {res['adc_score']}/100)")
    return Response(
        render_adc_loadbalancer_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-adc-loadbalancer-audit.md"'},
    )
