"""Firewall Enterprise Auditor FWV217B: Imperva / Akamai Kona / F5 Distributed Cloud WAF Origin-Shield FW Auditor."""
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
    """Evaluate Imperva / Akamai Kona / F5 Distributed Cloud WAF Origin-Shield FW Auditor firewall posture."""
    vendor = str(payload.get("vendor") or "imperva-waf").strip()
    zone = str(payload.get("zone") or "perimeter-edge").strip()
    findings: list[dict[str, Any]] = []
    score = 100

    if payload.get("origin_locked_to_waf_cidrs", True) is False:
        score -= 30
        findings.append({"id": "FWV217B-01", "severity": "high", "title": "Origin web servers accept direct internet HTTPS bypassing Cloud WAF", "remediation": "Lock perimeter firewall rules on origin VIPs strictly to published Imperva/Akamai/F5 XC egress CIDRs."})
    if payload.get("origin_mtls_or_secret_header", True) is False:
        score -= 25
        findings.append({"id": "FWV217B-02", "severity": "high", "title": "WAF-to-origin channel lacks mTLS client-certificate verification", "remediation": "Enforce mTLS between Cloud WAF PoPs and origin reverse proxies to block IP-spoofed bypass."})
    if payload.get("waf_blocking_mode_enforced", True) is False:
        score -= 20
        findings.append({"id": "FWV217B-03", "severity": "high", "title": "Critical OWASP CRS / API-protection rules remain in alert-only mode", "remediation": "Promote validated SQLi/XSS/SSRF/RCE signatures from monitor to block mode."})
    if payload.get("tls12_13_strict_cipher_policy", True) is False:
        score -= 15
        findings.append({"id": "FWV217B-04", "severity": "medium", "title": "Cloud WAF edge accepts TLS 1.0/1.1 or weak CBC ciphers", "remediation": "Enforce TLS 1.2+ / TLS 1.3 AEAD-only cipher suites at the WAF edge."})
    if payload.get("waf_siem_log_stream_enabled", True) is False:
        score -= 10
        findings.append({"id": "FWV217B-05", "severity": "low", "title": "Cloud WAF attack logs are not streamed to enterprise SIEM", "remediation": "Enable real-time SIEM log streaming for WAF blocks and bot-mitigation events."})

    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "schema": "mmit.fw.cloud_waf_origin_shield.v1",
        "vendor": vendor,
        "zone": zone,
        "score": score,
        "grade": grade,
        "finding_count": len(findings),
        "findings": findings,
    }


@router.post("/api/v1/network/fw-imperva-akamai-kona-f5xc-waf/audit")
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


@router.get("/network/fw-imperva-akamai-kona-f5xc-waf/report.md")
async def md_report():
    res = audit_posture({})
    lines = [
        "# Imperva / Akamai Kona / F5 Distributed Cloud WAF Origin-Shield FW Auditor (FWV217B)",
        f"- Vendor: {res['vendor']} | Zone: {res['zone']}",
        f"- Score: {res['score']}/100 (Grade {res['grade']})",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
