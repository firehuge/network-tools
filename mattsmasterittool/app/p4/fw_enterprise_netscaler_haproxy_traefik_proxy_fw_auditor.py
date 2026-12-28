"""Firewall Enterprise Auditor FWV221B: Citrix NetScaler / HAProxy Enterprise / Traefik Enterprise L7 Proxy FW Auditor."""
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
    """Evaluate Citrix NetScaler / HAProxy Enterprise / Traefik Enterprise L7 Proxy FW Auditor firewall posture."""
    vendor = str(payload.get("vendor") or "citrix-netscaler").strip()
    zone = str(payload.get("zone") or "dmz-ingress").strip()
    findings: list[dict[str, Any]] = []
    score = 100

    if payload.get("nsip_admin_api_oob_isolated", True) is False:
        score -= 30
        findings.append({"id": "FWV221B-01", "severity": "high", "title": "NetScaler NSIP/NITRO or HAProxy/Traefik dashboard API is reachable from untrusted zones", "remediation": "Bind NSIP/NITRO and proxy admin APIs strictly to OOB management interfaces with ACLs."})
    if payload.get("http_request_smuggling_strict_parse", True) is False:
        score -= 25
        findings.append({"id": "FWV221B-02", "severity": "high", "title": "L7 reverse proxy does not enforce strict RFC 9112 HTTP parsing and header normalization", "remediation": "Enable strict HTTP/1.1 & HTTP/2 header validation to block CL.TE/TE.CL request smuggling."})
    if payload.get("upstream_tls_verify_enforced", True) is False:
        score -= 20
        findings.append({"id": "FWV221B-03", "severity": "high", "title": "Proxy-to-backend upstream connections skip TLS certificate verification", "remediation": "Require verified TLS 1.2+/1.3 to all backend origins with internal PKI CA validation."})
    if payload.get("rate_limit_and_bot_acl_active", True) is False:
        score -= 15
        findings.append({"id": "FWV221B-04", "severity": "medium", "title": "Public API/login routes lack L7 stick-table rate limiting and IP-reputation ACLs", "remediation": "Configure per-IP/per-route rate limits and deny-list feeds on external listeners."})
    if payload.get("cve_bleed_session_hardening_applied", True) is False:
        score -= 10
        findings.append({"id": "FWV221B-05", "severity": "low", "title": "Gateway session-cookie Secure/HttpOnly/SameSite and CVE firmware baselines unverified", "remediation": "Verify patched firmware baseline and enforce Secure/HttpOnly/SameSite on gateway cookies."})

    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "schema": "mmit.fw.netscaler_haproxy_traefik_proxy.v1",
        "vendor": vendor,
        "zone": zone,
        "score": score,
        "grade": grade,
        "finding_count": len(findings),
        "findings": findings,
    }


@router.post("/api/v1/network/fw-netscaler-haproxy-traefik-proxy/audit")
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


@router.get("/network/fw-netscaler-haproxy-traefik-proxy/report.md")
async def md_report():
    res = audit_posture({})
    lines = [
        "# Citrix NetScaler / HAProxy Enterprise / Traefik Enterprise L7 Proxy FW Auditor (FWV221B)",
        f"- Vendor: {res['vendor']} | Zone: {res['zone']}",
        f"- Score: {res['score']}/100 (Grade {res['grade']})",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
