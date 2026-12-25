"""Post-Quantum Cryptography (PQC) Hybrid TLS & IPsec Perimeter Readiness Auditor.

Audits TLS 1.3 edge proxies, NGFWs, and IPsec VPN gateways against NSA CNSA 2.0,
OMB M-23-02, NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and RFC 9370 (IKEv2 PPK/Hybrid):
- PQCR-001 (critical): Legacy quantum-vulnerable TLS 1.0/1.1 or non-PFS RSA key exchange enabled
- PQCR-002 (high): Missing hybrid post-quantum TLS 1.3 key exchange (X25519MLKEM768 / SecP384r1MLKEM1024)
- PQCR-003 (high): Missing IPsec IKEv2 quantum-resistant PPK (RFC 8784) or hybrid KEM (RFC 9370)
- PQCR-004 (medium): Missing CNSA 2.0 symmetric floor (AES-256-GCM / SHA-384+)
- PQCR-005 (medium): Missing cryptographic inventory / CBOM & crypto-agility cert rotation automation
- PQCR-006 (low): Missing PQC handshake negotiation telemetry in SIEM
"""
from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_PQC_PERIMETER = [
    ("vendor_detected", "Detected TLS/IPsec PQC edge platform", "text"),
    ("score", "PQC hybrid TLS & IPsec readiness score (0-100)", "int"),
    ("pqc_ready", "True when score >= 85 with zero critical/high findings", "bool"),
    ("findings_total", "Total PQC perimeter findings", "int"),
    ("critical_count", "Critical findings count", "int"),
    ("high_count", "High findings count", "int"),
]

_SEV_PENALTY = {"critical": 30, "high": 20, "medium": 10, "low": 5}


def _detect_vendor(text: str, vendor: str = "auto") -> str:
    if vendor and vendor != "auto":
        return vendor
    low = text.lower()
    if "strongswan" in low or "ikev2" in low:
        return "strongswan_ipsec"
    if "nginx" in low or "openssl" in low or "envoy" in low:
        return "tls_edge_proxy"
    if "pan-os" in low or "fortios" in low:
        return "ngfw_pqc_gateway"
    return "generic_pqc_perimeter"


def audit_pqc_hybrid_tls_ipsec_readiness(text: str, vendor: str = "auto") -> dict[str, Any]:
    v = _detect_vendor(text, vendor)
    low = text.lower()
    findings: list[dict[str, Any]] = []

    if re.search(r"tlsv1\.0|tlsv1\.1|rsa-key-exchange|no-pfs|dh-group\s*(?:1|2|5)\b", low):
        findings.append({
            "id": "PQCR-001",
            "severity": "critical",
            "title": "Legacy TLS 1.0/1.1 or non-PFS RSA/weak-DH key exchange enabled",
            "framework": "NSA CNSA 2.0 / OMB M-23-02",
            "remediation": "Disable TLS 1.0/1.1, static RSA key exchange, and legacy DH groups; enforce TLS 1.3 and IKEv2 PFS.",
        })

    if not re.search(r"mlkem768|mlkem1024|x25519mlkem768|kyber|fips-203|hybrid-kem", low):
        findings.append({
            "id": "PQCR-002",
            "severity": "high",
            "title": "Hybrid Post-Quantum TLS 1.3 key exchange (ML-KEM-768/1024) not enabled",
            "framework": "NIST FIPS 203 / NSA CNSA 2.0",
            "remediation": "Enable hybrid X25519MLKEM768 or SecP384r1MLKEM1024 key agreement on TLS 1.3 edge listeners to defeat harvest-now-decrypt-later.",
        })

    if not re.search(r"rfc8784|rfc9370|ikev2-ppk|ppk-required|postquantum-ppk|hybrid-ikev2", low):
        findings.append({
            "id": "PQCR-003",
            "severity": "high",
            "title": "IPsec IKEv2 quantum-resistant PPK (RFC 8784) or hybrid KEM (RFC 9370) missing",
            "framework": "RFC 8784 / RFC 9370 / CNSA 2.0",
            "remediation": "Configure RFC 8784 Post-Quantum Preshared Keys (PPK) or RFC 9370 multiple-key-exchange hybrid ML-KEM on IKEv2 VPN tunnels.",
        })

    if not re.search(r"aes-256-gcm|aes256gcm|sha384|sha512|cnsa-2\.0", low):
        findings.append({
            "id": "PQCR-004",
            "severity": "medium",
            "title": "CNSA 2.0 symmetric floor (AES-256-GCM / SHA-384+) not enforced",
            "framework": "NSA CNSA 2.0",
            "remediation": "Mandate AES-256-GCM and SHA-384/SHA-512 across all TLS and IPsec cipher suites.",
        })

    if not re.search(r"cbom|crypto-inventory|acme-auto-rotate|ml-dsa|fips-204", low):
        findings.append({
            "id": "PQCR-005",
            "severity": "medium",
            "title": "Cryptographic Bill of Materials (CBOM) or automated cert-agility rotation missing",
            "framework": "OMB M-23-02 / NIST FIPS 204",
            "remediation": "Maintain a live CBOM of perimeter certificates/ciphers and automate ACME/EST rotation for rapid ML-DSA migration.",
        })

    if not re.search(r"syslog|siem|tls-telemetry|cipher-log", low):
        findings.append({
            "id": "PQCR-006",
            "severity": "low",
            "title": "PQC TLS/IPsec handshake negotiation telemetry not forwarded to SIEM",
            "framework": "NIST AU-6 / OMB M-23-02",
            "remediation": "Log negotiated TLS/IKEv2 key-exchange groups and cipher suites to SIEM to track PQC adoption.",
        })

    score = max(0, 100 - sum(_SEV_PENALTY[f["severity"]] for f in findings))
    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    return {
        "vendor_detected": v,
        "score": score,
        "pqc_ready": score >= 85 and crit == 0 and high == 0,
        "findings_total": len(findings),
        "critical_count": crit,
        "high_count": high,
        "findings": findings,
    }


def render_pqc_perimeter_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Post-Quantum (PQC) Hybrid TLS & IPsec Perimeter Readiness Audit",
        f"- **Platform:** `{res['vendor_detected']}`",
        f"- **Score:** `{res['score']}/100` (PQC Ready: `{res['pqc_ready']}`)",
        f"- **Findings:** `{res['findings_total']}` (Critical: `{res['critical_count']}`, High: `{res['high_count']}`)",
        "",
    ]
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] {f['id']}** — {f['title']} (*{f['framework']}*): {f['remediation']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/pqc-hybrid-tls-ipsec-readiness/audit")
async def api_audit_pqc_perimeter(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_pqc_hybrid_tls_ipsec_readiness(str(body.get("config_text", "")), str(body.get("vendor", "auto")))
    return JSONResponse(res)


@router.post("/network/pqc-hybrid-tls-ipsec-readiness/audit.md")
async def ui_audit_pqc_perimeter_md(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_pqc_hybrid_tls_ipsec_readiness(str(body.get("config_text", "")), str(body.get("vendor", "auto")))
    return PlainTextResponse(render_pqc_perimeter_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
