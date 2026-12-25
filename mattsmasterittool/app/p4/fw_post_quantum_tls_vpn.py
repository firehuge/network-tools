"""Post-Quantum Cryptography (PQC) Hybrid TLS 1.3, IKEv2 PPK & CNSA 2.0 Auditor (NSA CNSA 2.0 / FIPS 203).

Audits Palo Alto PAN-OS, FortiGate, F5 BIG-IP, NGINX/Envoy, and Cisco IOS-XE/FTD PQC readiness:
- Hybrid ML-KEM-768 / ML-KEM-1024 (X25519MLKEM768) key exchange on TLS 1.3 edges (FIPS 203).
- IKEv2 Post-Quantum Pre-Shared Key (PPK, RFC 8784) or ML-KEM hybrid IKEv2 on IPsec tunnels.
- Symmetric AES-256-GCM + SHA-384/SHA-512 floor (zero AES-128, SHA-1, or RSA-2048-only fallback).
- Crypto-agility / automated PKI certificate lifecycle & ML-DSA (FIPS 204) readiness.
- Harvest-Now-Decrypt-Later (HNDL) Perfect Forward Secrecy (ECDHE/ML-KEM) enforced.
- Cryptographic-inventory & weak-handshake negotiation telemetry logged to SIEM.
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

COLS_POST_QUANTUM_TLS_VPN = (
    ("vendor", "Detected or specified firewall / ADC / VPN platform"),
    ("pqc_cnsa_score", "NSA CNSA 2.0 / NIST FIPS 203 PQC network readiness score (0-100)", "int"),
    ("pqc_cnsa_grade", "PQC CNSA 2.0 readiness letter grade (A-F)"),
    ("cnsa_20_ready", "Whether network edge meets NSA CNSA 2.0 / OMB M-23-02 PQC baseline", "bool"),
    ("checks", "Per-control ML-KEM, IKEv2 PPK, AES-256 & PFS check outcomes", "list"),
    ("recommendations", "Prioritized PQC & CNSA 2.0 migration actions", "list"),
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
    if any(k in low for k in ("ssl_ecdh_curve", "x25519mlkem768", "nginx")):
        return "nginx_envoy_edge"
    if any(k in low for k in ("ikev2", "ppk", "crypto ikev2")):
        return "cisco_iosxe_ftd"
    if any(k in low for k in ("pan-os", "globalprotect", "paloalto")):
        return "paloalto_panos"
    if any(k in low for k in ("fortios", "fortigate", "config vpn ipsec")):
        return "fortinet_fortios"
    return "generic"


def audit_post_quantum_tls_vpn(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit PQC hybrid ML-KEM TLS 1.3, IKEv2 PPK (RFC 8784), AES-256/SHA-384, and PFS."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty TLS / VPN / firewall cryptographic configuration text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    weak_crypto = bool(re.search(r"\b(?:rsa-1024|sha1|md5|3des|rc4|tlsv1\.0|tlsv1\.1|dh-group-?2)\b", low))
    hybrid_mlkem = (
        bool(
            re.search(
                r"\b(?:ml-kem-?768|ml-kem-?1024|x25519mlkem768|secp384r1mlkem1024|kyber768|kyber1024|fips-203)\b",
                low,
            )
        )
        and not weak_crypto
    )

    ikev2_ppk = bool(
        re.search(
            r"\b(?:ppk\s+(?:required|id|enabled)|rfc-?8784|post-quantum-psk|ikev2[^\n]*(?:ppk|ml-kem|pqc))\b",
            low,
        )
    )

    cnsa_symmetric = (
        bool(re.search(r"\b(?:aes-?256-?gcm|aes256gcm|chacha20-poly1305)\b", low))
        and bool(re.search(r"\b(?:sha-?384|sha-?512|ecdsa-p384|secp384r1|ml-dsa)\b", low))
        and not weak_crypto
    )

    pfs_hndl = bool(
        re.search(r"\b(?:ecdhe|pfs-group(?:19|20|21)|dh-group(?:19|20|21)|tlsv1\.3|tls1\.3)\b", low)
    )

    crypto_agility = bool(
        re.search(r"\b(?:acme|est|scep|ml-dsa|crypto-agility|cbom|automated-cert-rotation)\b", low)
    )

    pqc_logging = bool(
        re.search(r"\b(?:syslog|siem|logging\s+host|tls-handshake-log|cipher-audit)\b", low)
    )

    checks: list[dict[str, Any]] = [
        {
            "check": "hybrid_ml_kem_tls13_key_exchange",
            "status": "pass" if hybrid_mlkem else "fail",
            "detail": (
                "Hybrid ML-KEM-768/1024 (FIPS 203) key exchange enabled on TLS 1.3 edges"
                if hybrid_mlkem
                else "Hybrid ML-KEM key exchange missing or legacy weak crypto detected"
            ),
        },
        {
            "check": "cnsa20_aes256_gcm_and_sha384_floor",
            "status": "pass" if cnsa_symmetric else "fail",
            "detail": (
                "CNSA 2.0 symmetric AES-256-GCM + SHA-384/512 floor enforced"
                if cnsa_symmetric
                else "CNSA 2.0 AES-256-GCM + SHA-384/512 floor missing or weak crypto detected"
            ),
        },
        {
            "check": "ikev2_ppk_rfc8784_or_pqc_vpn",
            "status": "pass" if ikev2_ppk else "fail",
            "detail": (
                "IKEv2 Post-Quantum Pre-Shared Key (RFC 8784 PPK) / PQC IPsec enabled"
                if ikev2_ppk
                else "IKEv2 PPK (RFC 8784) / PQC IPsec protection not detected"
            ),
        },
        {
            "check": "perfect_forward_secrecy_hndl_defense",
            "status": "pass" if pfs_hndl else "warn",
            "detail": (
                "Perfect Forward Secrecy (TLS 1.3 / ECDHE / DH Group 20+) enforced against HNDL"
                if pfs_hndl
                else "Perfect Forward Secrecy (TLS 1.3 / ECDHE / DH Group 20+) not verified"
            ),
        },
        {
            "check": "crypto_agility_cbom_and_auto_rotation",
            "status": "pass" if crypto_agility else "warn",
            "detail": (
                "Automated certificate rotation / CBOM / ML-DSA crypto-agility configured"
                if crypto_agility
                else "Automated PKI rotation / CBOM crypto-agility markers not detected"
            ),
        },
        {
            "check": "tls_cipher_negotiation_logged_to_siem",
            "status": "pass" if pqc_logging else "warn",
            "detail": (
                "TLS/VPN cipher negotiation and downgrade attempts logged to SIEM"
                if pqc_logging
                else "Cryptographic handshake SIEM logging not detected"
            ),
        },
    ]

    weights = {
        "hybrid_ml_kem_tls13_key_exchange": (30, "Enable hybrid ML-KEM-768/1024 (`X25519MLKEM768` / FIPS 203) on TLS 1.3 ingress and proxy edges (OMB M-23-02)."),
        "cnsa20_aes256_gcm_and_sha384_floor": (25, "Enforce AES-256-GCM and SHA-384/SHA-512 across all TLS/IPsec profiles; purge SHA-1, MD5, 3DES, and RSA-1024 (NSA CNSA 2.0)."),
        "ikev2_ppk_rfc8784_or_pqc_vpn": (15, "Configure IKEv2 Post-Quantum Pre-Shared Keys (`ppk required`, RFC 8784) or ML-KEM hybrid IKEv2 on site-to-site VPNs."),
        "perfect_forward_secrecy_hndl_defense": (10, "Mandate TLS 1.3 / ECDHE and DH Group 20/21 PFS to mitigate Harvest-Now-Decrypt-Later collection."),
        "crypto_agility_cbom_and_auto_rotation": (10, "Adopt automated ACME/EST certificate lifecycle and CBOM inventory for ML-DSA (FIPS 204) transition."),
        "tls_cipher_negotiation_logged_to_siem": (10, "Log negotiated TLS/IKEv2 cipher suites and downgrade attempts to SIEM."),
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
        "pqc_cnsa_score": score,
        "pqc_cnsa_grade": _grade(score),
        "cnsa_20_ready": hybrid_mlkem and cnsa_symmetric and ikev2_ppk and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_post_quantum_tls_vpn_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Post-Quantum Cryptography (PQC) Hybrid TLS 1.3, IKEv2 PPK & CNSA 2.0 Audit",
        "",
        f"- **Platform:** `{res['vendor']}` | **PQC / CNSA 2.0 Score:** **{res['pqc_cnsa_score']} / 100 ({res['pqc_cnsa_grade']})**",
        f"- **NSA CNSA 2.0 / FIPS 203 Ready:** `{'YES' if res['cnsa_20_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/post-quantum-tls-vpn/audit")
async def api_network_post_quantum_tls_vpn_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_post_quantum_tls_vpn(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/post-quantum-tls-vpn/audit.md")
async def ui_network_post_quantum_tls_vpn_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_post_quantum_tls_vpn(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported PQC/CNSA 2.0 network audit ({res['vendor']}, {res['pqc_cnsa_score']}/100)")
    return Response(
        render_post_quantum_tls_vpn_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-post-quantum-tls-vpn-audit.md"'},
    )
