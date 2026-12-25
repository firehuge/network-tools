"""Firewall & ADC TLS Certificate Revocation (OCSP Stapling, CRL & Pinning) Auditor.

Audits multi-vendor firewall, ADC, proxy, and VPN TLS profiles (PAN-OS Certificate/Decryption
Profiles, FortiOS SSL-SSH Inspection, F5 BIG-IP Client/Server SSL, Cisco ASA/FTD/IOS-XE PKI,
HAProxy/Envoy) against NIST SP 800-52r2, RFC 6960 (OCSP), RFC 6961 (OCSP Stapling),
and RFC 9162 (Certificate Transparency).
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

COLS_TLS_REVOCATION = (
    ("score", "0-100 TLS Revocation (OCSP Stapling / CRL / Pinning) posture score", "int"),
    ("grade", "Executive letter grade (A-F)"),
    ("revocation_hardened", "Whether TLS revocation meets NIST SP 800-52r2 & RFC 6960/6961", "bool"),
    ("vendor_detected", "Detected firewall / ADC / proxy vendor"),
    ("findings_count", "Total security findings detected", "int"),
    ("critical_count", "Count of critical severity findings", "int"),
    ("high_count", "Count of high severity findings", "int"),
)

_PENALTY = {"critical": 22, "high": 14, "medium": 8, "low": 4}

_VENDOR_PATTERNS = (
    ("paloalto_panos", re.compile(r"\b(certificate-profile|block-expired-certificate|block-untrusted-issuer|ocsp-exclude-nonce)\b", re.I)),
    ("fortinet_fortios", re.compile(r"\b(ssl-ssh-profile|untrusted-ssl-cert|revocation-check|config\s+vpn\s+certificate)\b", re.I)),
    ("f5_bigip", re.compile(r"\b(ltm\s+profile\s+client-ssl|ocsp-stapling|cert-status-stapling|crl-file)\b", re.I)),
    ("cisco_pki", re.compile(r"\b(crypto\s+pki\s+trustpoint|revocation-check\s+(crl|ocsp|none))\b", re.I)),
    ("haproxy_envoy", re.compile(r"\b(ocsp-update|crl-file|ssl-default-bind|verify\s+required)\b", re.I)),
)


def _detect_vendor(text: str) -> str:
    for name, pat in _VENDOR_PATTERNS:
        if pat.search(text):
            return name
    return "generic"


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


def audit_tls_revocation_ocsp_crl(config_text: str, *, vendor: str | None = None) -> dict[str, Any]:
    """Audit firewall/ADC/VPN TLS certificate revocation, OCSP stapling, and pinning controls."""
    text = config_text or ""
    detected = (vendor or "").strip().lower() or _detect_vendor(text)
    findings: list[dict[str, str]] = []

    def _add(fid: str, sev: str, title: str, control: str, remediation: str) -> None:
        findings.append({
            "id": fid,
            "severity": sev,
            "title": title,
            "control": control,
            "remediation": remediation,
        })

    # 1. Certificate revocation checking explicitly disabled
    if re.search(r"\b(revocation-check\s+none|ignore-revocation|no\s+ocsp|no\s+crl|skip-revocation|disable-crl)\b", text, re.I):
        _add(
            "OCSP-001",
            "critical",
            "TLS certificate revocation checking (OCSP/CRL) is explicitly disabled",
            "NIST SP 800-52r2 / SC-17",
            "Enable OCSP with CRL fallback on all TLS decryption, VPN, and mTLS certificate profiles.",
        )

    # 2. Missing OCSP or CRL revocation enforcement altogether
    has_rev = bool(re.search(r"\b(ocsp|crl-file|crl-url|revocation-check\s+(ocsp|crl)|use-ocsp|use-crl)\b", text, re.I))
    if not has_rev:
        _add(
            "OCSP-002",
            "high",
            "No OCSP responder or CRL distribution point verification configured in TLS profile",
            "RFC 6960 / NIST SC-17",
            "Configure primary OCSP checking with automated CRL fallback for all trusted CA chains.",
        )

    # 3. Soft-fail / allow-unknown / ignore-expired certificates permitted
    if re.search(r"\b(allow-unknown|fail-open|ignore-expired|allow-expired|untrusted-ssl-cert\s+allow|block-expired-certificate\s+no)\b", text, re.I):
        _add(
            "OCSP-003",
            "critical",
            "TLS profile permits expired, untrusted, or fail-open unknown-revocation certificates",
            "NIST SP 800-52r2 / IA-5",
            "Enforce fail-closed blocking for expired, untrusted, and unknown-status certificates on high-assurance profiles.",
        )

    # 4. Missing OCSP Stapling (RFC 6961) on server/VIP TLS profiles
    has_stapling = bool(re.search(r"\b(ocsp-stapling|cert-status-stapling|ocsp-update|must-staple|staple-ocsp)\b", text, re.I))
    if not has_stapling:
        _add(
            "OCSP-004",
            "medium",
            "OCSP Stapling (RFC 6961) not enabled on public-facing VIP or TLS listener",
            "RFC 6961 / NIST SC-8",
            "Enable OCSP stapling on ADCs, reverse proxies, and gateways to eliminate client-side OCSP privacy leaks and latency.",
        )

    # 5. Missing Certificate Transparency (CT/SCT) or CA pinning / trust-store scoping
    has_pin = bool(re.search(r"\b(cert-pin|ca-pin|sct-verify|certificate-transparency|pinned-ca|block-untrusted-issuer\s+yes|verify\s+required)\b", text, re.I))
    if not has_pin:
        _add(
            "OCSP-005",
            "medium",
            "TLS profile lacks CA pinning, strict untrusted-issuer blocking, or Certificate Transparency (SCT) validation",
            "RFC 9162 / NIST SC-17",
            "Restrict mTLS trust stores to explicitly pinned enterprise CAs and block untrusted issuers.",
        )

    # 6. Missing revocation failure & certificate expiry audit logging
    has_log = bool(re.search(r"\b(syslog|cert-log|revocation-log|audit-log|siem|log-revocation)\b", text, re.I))
    if not has_log:
        _add(
            "OCSP-006",
            "low",
            "TLS revocation failures and untrusted-certificate blocks lack centralized SIEM logging",
            "NIST AU-2 / SI-4",
            "Log all OCSP/CRL revocation hits, responder timeouts, and expired-certificate blocks to SIEM.",
        )

    penalty = sum(_PENALTY.get(f["severity"], 5) for f in findings)
    score = max(0, min(100, 100 - penalty))
    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")

    return {
        "score": score,
        "grade": _grade(score),
        "revocation_hardened": score >= 80 and crit == 0,
        "vendor_detected": detected,
        "findings_count": len(findings),
        "critical_count": crit,
        "high_count": high,
        "findings": findings,
        "evaluated_at": now(),
    }


def render_tls_revocation_markdown(result: dict[str, Any]) -> str:
    """Render TLS Certificate Revocation (OCSP Stapling, CRL & Pinning) audit as Markdown."""
    lines = [
        "# TLS Certificate Revocation (OCSP Stapling, CRL & Pinning) Audit",
        "",
        f"- **Score:** {result['score']}/100 (Grade **{result['grade']}**)",
        f"- **Revocation Hardened:** {'YES' if result['revocation_hardened'] else 'NO'}",
        f"- **Vendor Detected:** `{result['vendor_detected']}`",
        f"- **Findings:** {result['findings_count']} ({result['critical_count']} critical, {result['high_count']} high)",
        "",
        "## Findings",
        "",
    ]
    if not result["findings"]:
        lines.append("No TLS revocation findings detected. Configuration meets NIST SP 800-52r2 & RFC 6960/6961.")
    else:
        lines.append("| ID | Severity | Finding | Control | Remediation |")
        lines.append("| --- | --- | --- | --- | --- |")
        for f in result["findings"]:
            lines.append(
                f"| `{f['id']}` | {f['severity'].upper()} | {f['title']} | {f['control']} | {f['remediation']} |"
            )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/tls-revocation-ocsp-crl/audit")
async def api_tls_revocation_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    cfg = str(body.get("config_text") or "")
    if not cfg.strip():
        raise ApiError(400, "invalid_parameter", "config_text is required")
    res = audit_tls_revocation_ocsp_crl(cfg, vendor=body.get("vendor"))
    return JSONResponse(res)


@router.post("/network/tls-revocation-ocsp-crl/audit.md")
async def ui_tls_revocation_audit_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_tls_revocation_ocsp_crl(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported TLS Certificate Revocation (OCSP/CRL) Audit ({res['score']}/100)")
    return Response(
        render_tls_revocation_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-tls-revocation-ocsp-crl-audit.md"'},
    )
