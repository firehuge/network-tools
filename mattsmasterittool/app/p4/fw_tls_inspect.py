"""Multi-Vendor Firewall TLS/SSL Inspection & NIST SP 800-52r2 Cipher Compliance Auditor.

Audits TLS decryption / SSL inspection profiles across PAN-OS, FortiGate, Junos,
pfSense, Cisco IOS-XE/FTD, and F5 BIG-IP against NIST SP 800-52 Rev 2 & PCI-DSS 4.0:
- Enforces TLS 1.2 / 1.3 minimum protocol (flags SSLv3, TLS 1.0, TLS 1.1).
- Flags deprecated/weak ciphers (RC4, 3DES, DES, MD5, NULL, EXPORT).
- Checks for outbound SSL forward-proxy / deep packet inspection coverage.
- Checks untrusted-CA & expired-certificate blocking / OCSP validation.
- Checks privacy/regulated-sector no-decrypt bypass hygiene (health/finance).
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

COLS_TLS_INSPECT = (
    ("vendor", "Detected or specified firewall/ADC vendor"),
    ("tls_inspect_score", "NIST SP 800-52r2 TLS inspection & cipher score (0-100)", "int"),
    ("tls_inspect_grade", "TLS inspection compliance letter grade (A-F)"),
    ("nist_800_52_ready", "Whether the TLS inspection profile meets NIST SP 800-52r2 baseline", "bool"),
    ("checks", "Per-control TLS inspection & cipher check outcomes", "list"),
    ("recommendations", "Prioritized TLS/SSL inspection hardening actions", "list"),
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
    if "profiles decryption" in low or "ssl-forward-proxy" in low or "ssl-tls-service-profile" in low:
        return "panos"
    if "config firewall ssl-ssh-profile" in low or "deep-inspection" in low:
        return "fortigate"
    if "ssl-proxy" in low or "services ssl" in low:
        return "junos"
    if "client-ssl" in low or "ltm profile" in low:
        return "f5"
    if "ssl-decryption" in low or "tls-proxy" in low:
        return "iosxe"
    if "<haproxy>" in low or "ssl-bump" in low:
        return "pfsense"
    return "generic"


def audit_tls_inspect(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit firewall/ADC TLS decryption & cipher compliance against NIST SP 800-52r2."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty firewall/ADC configuration text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    legacy_proto = bool(re.search(r"\b(?:sslv2|sslv3|ssl-v3|tls1-0|tls1\.0|tls-1\.0|tls1-1|tls1\.1|tls-1\.1|min-version\s+tls1-0|min-version\s+tls1-1)\b", low))
    weak_cipher = bool(re.search(r"\b(?:rc4|3des|des-cbc|export|null-sha|md5|enc-algo-3des|enc-algo-rc4)\b", low))
    has_inspect = bool(re.search(r"\b(?:ssl-forward-proxy|deep-inspection|ssl-proxy|ssl-decryption|tls-proxy|client-ssl|ssl-bump|action\s+decrypt)\b", low))
    cert_strict = bool(re.search(r"\b(?:block-expired-certificate\s+yes|block-untrusted-issuer\s+yes|untrusted-cert\s+block|expired-cert\s+block|ocsp|cert-status-check|crl-check)\b", low))
    privacy_bypass = bool(re.search(r"\b(?:no-decrypt|exempt|bypass).*(?:health|medical|financial|banking|gov)|\b(?:health-and-medicine|financial-services).*(?:no-decrypt|exempt|bypass)\b", low, re.S))
    modern_tls = bool(re.search(r"\b(?:tls1-2|tls1\.2|tls1-3|tls1\.3|tls-1\.2|tls-1\.3|aes-256-gcm|ecdhe)\b", low))

    checks: list[dict[str, Any]] = [
        {"check": "no_legacy_ssl_tls_protocols", "status": "fail" if legacy_proto else "pass", "detail": "Deprecated SSLv3/TLS 1.0/TLS 1.1 protocol enabled (violates NIST SP 800-52r2)" if legacy_proto else "No deprecated SSLv3/TLS 1.0/1.1 protocols detected"},
        {"check": "no_weak_cipher_suites", "status": "fail" if weak_cipher else "pass", "detail": "Weak/deprecated cipher suite (RC4/3DES/DES/MD5/NULL/EXPORT) detected" if weak_cipher else "No weak/deprecated cipher suites detected"},
        {"check": "tls_inspection_configured", "status": "pass" if has_inspect else "fail", "detail": "TLS/SSL inspection or forward-proxy decryption profile configured" if has_inspect else "No TLS/SSL inspection or forward-proxy decryption profile detected"},
        {"check": "modern_tls12_13_ciphers", "status": "pass" if modern_tls else "warn", "detail": "Explicit TLS 1.2/1.3 or AEAD/ECDHE enforcement detected" if modern_tls else "Explicit TLS 1.2/1.3 minimum protocol or AEAD cipher pinning not detected"},
        {"check": "cert_validation_and_revocation", "status": "pass" if cert_strict else "warn", "detail": "Expired/untrusted certificate blocking or OCSP/CRL validation configured" if cert_strict else "Expired/untrusted certificate blocking or OCSP check not explicitly detected"},
        {"check": "regulated_privacy_bypass", "status": "pass" if privacy_bypass else "warn", "detail": "Privacy no-decrypt bypass rules detected for regulated categories (health/finance)" if privacy_bypass else "No explicit privacy no-decrypt bypass detected for healthcare/financial traffic"},
    ]

    penalty = 0
    recs: list[str] = []
    weights = {
        "no_legacy_ssl_tls_protocols": (30, "Disable SSLv3, TLS 1.0, and TLS 1.1 immediately; enforce TLS 1.2+ (NIST SP 800-52r2)."),
        "no_weak_cipher_suites": (25, "Remove RC4, 3DES, DES, MD5, NULL, and EXPORT ciphers; pin ECDHE + AES-GCM/ChaCha20."),
        "tls_inspection_configured": (20, "Deploy SSL forward-proxy / deep-inspection on outbound egress policies to inspect encrypted C2."),
        "modern_tls12_13_ciphers": (10, "Explicitly pin minimum TLS 1.2 / TLS 1.3 and AEAD cipher suites in the decryption profile."),
        "cert_validation_and_revocation": (10, "Enable block-expired-certificate, block-untrusted-issuer, and OCSP/CRL validation."),
        "regulated_privacy_bypass": (5, "Add explicit no-decrypt bypass rules for HIPAA healthcare and regulated financial categories."),
    }
    for chk in checks:
        if chk["status"] != "pass":
            pen, rec = weights[chk["check"]]
            penalty += pen
            recs.append(rec)

    score = max(0, 100 - min(100, penalty))
    return {
        "vendor": v_used,
        "tls_inspect_score": score,
        "tls_inspect_grade": _grade(score),
        "nist_800_52_ready": (not legacy_proto) and (not weak_cipher) and has_inspect and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_tls_inspect_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# NIST SP 800-52r2 Firewall TLS/SSL Inspection & Cipher Compliance Audit",
        "",
        f"- **Vendor:** `{res['vendor']}` | **TLS Inspection Score:** **{res['tls_inspect_score']} / 100 ({res['tls_inspect_grade']})**",
        f"- **NIST SP 800-52r2 Ready:** `{'YES' if res['nist_800_52_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/tls-inspect/audit")
async def api_network_tls_inspect_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_tls_inspect(str(body.get("config_text") or ""), vendor=str(body.get("vendor") or ""))
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/tls-inspect/audit.md")
async def ui_network_tls_inspect_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_tls_inspect(str(form.get("config_text") or ""), vendor=str(form.get("vendor") or ""))
    audit(u, f"Exported NIST SP 800-52r2 TLS inspection audit ({res['vendor']}, {res['tls_inspect_score']}/100)")
    return Response(
        render_tls_inspect_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-tls-inspect-audit.md"'},
    )
