"""Network PKI, TLS Certificate Lifecycle, ACME/EST Automation & PQC Readiness Auditor (NIST 800-52r2 / CNSA 2.0).

Audits firewall, ADC, and network-device certificate & PKI lifecycle configurations across
Palo Alto PAN-OS, FortiGate, F5 BIG-IP, Cisco IOS-XE, pfSense, and NGINX/HAProxy:
- Automated certificate enrollment/renewal (ACME, EST RFC 7030, SCEP-with-challenge, or CMPv2) for short-lived certs.
- Strong asymmetric key & signature algorithms (ECDSA P-256/P-384 or RSA >= 2048/3072/4096 + SHA-256/384; flags RSA-1024/SHA-1/MD5).
- Active revocation checking (OCSP stapling / CRL distribution point validation).
- Trusted enterprise/public CA chain (flagging self-signed default/factory management certificates).
- Short-lived certificate validity / expiry alerting (< 90d / 47d CA/B Forum readiness).
- Post-Quantum Cryptography (PQC) hybrid key-exchange / CNSA 2.0 readiness (ML-KEM / X25519MLKEM768 / TLS 1.3).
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

COLS_PKI_CERT_LIFECYCLE = (
    ("vendor", "Detected or specified network device / PKI vendor"),
    ("pki_score", "NIST SP 800-52r2 & CNSA 2.0 network PKI lifecycle score (0-100)", "int"),
    ("pki_grade", "Network PKI readiness letter grade (A-F)"),
    ("cert_automation_ready", "Whether PKI config meets NIST 800-52r2 & automated cert-lifecycle baseline", "bool"),
    ("checks", "Per-control PKI & certificate lifecycle check outcomes", "list"),
    ("recommendations", "Prioritized PKI, ACME/EST & PQC hardening actions", "list"),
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
    if any(k in low for k in ("crypto pki trustpoint", "enrollment mode", "ios-xe", "cisco")):
        return "cisco"
    if any(k in low for k in ("certificate-profile", "ssl-tls-service-profile", "pan-os")):
        return "panos"
    if any(k in low for k in ("config vpn certificate", "acme-domain", "fortigate")):
        return "fortigate"
    if any(k in low for k in ("ltm profile client-ssl", "big-ip", "f5")):
        return "f5_bigip"
    if any(k in low for k in ("pfsense", "acme-client")):
        return "pfsense"
    if any(k in low for k in ("ssl_stapling", "nginx", "haproxy")):
        return "nginx_haproxy"
    return "generic"


def audit_pki_cert_lifecycle(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit network PKI, TLS cert lifecycle, ACME/EST automation & PQC readiness."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty network PKI / certificate configuration text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    auto_enroll = bool(
        re.search(
            r"\b(?:acme|lets[-_ ]?encrypt|est\b|rfc\s*7030|cmpv2|scep|auto[-_ ]?renew|certbot|vault[-_ ]?pki|adcs[-_ ]?auto)\b",
            low,
        )
    )

    weak_crypto = bool(
        re.search(r"\b(?:rsa[-_ ]?1024|key[-_ ]?size\s+1024|sha[-_ ]?1\b|md5\b|dsa[-_ ]?1024)\b", low)
    )
    strong_crypto = (
        bool(
            re.search(
                r"\b(?:ecdsa|secp256r1|secp384r1|p-256|p-384|rsa[-_ ]?(?:2048|3072|4096)|key[-_ ]?size\s+(?:2048|3072|4096)|sha[-_ ]?(?:256|384|512))\b",
                low,
            )
        )
        and not weak_crypto
    )

    revocation_ok = bool(
        re.search(
            r"\b(?:ocsp[-_ ]?stapling|ssl_stapling\s+on|revocation-check\s+(?:ocsp|crl)|use-ocsp|crl-receive-timeout|ocsp-responder)\b",
            low,
        )
    )

    self_signed_only = bool(
        re.search(r"\b(?:self[-_ ]?signed|default[-_ ]?cert|factory[-_ ]?cert|snakeoil)\b", low)
    ) and not bool(re.search(r"\b(?:ca[-_ ]?chain|trusted[-_ ]?ca|root[-_ ]?ca|intermediate[-_ ]?ca|trustpoint)\b", low))
    trusted_ca = (
        bool(
            re.search(
                r"\b(?:ca[-_ ]?chain|trusted[-_ ]?ca|root[-_ ]?ca|intermediate[-_ ]?ca|trustpoint|enterprise[-_ ]?ca|letsencrypt|digicert|sectigo)\b",
                low,
            )
        )
        and not self_signed_only
    )

    short_lived_alert = bool(
        re.search(
            r"\b(?:expiry[-_ ]?alert|renew[-_ ]?before|validity[-_ ]?(?:47|60|90)|short[-_ ]?lived|cert[-_ ]?expiry[-_ ]?monitor|30\s*days)\b",
            low,
        )
    )

    pqc_tls13 = bool(
        re.search(
            r"\b(?:ml-kem|mlkem|x25519mlkem768|kyber|dilithium|ml-dsa|cnsa\s*2\.0|pqc[-_ ]?hybrid|tlsv1\.3|tls\s*1\.3)\b",
            low,
        )
    )

    checks: list[dict[str, Any]] = [
        {
            "check": "automated_cert_enrollment_acme_est",
            "status": "pass" if auto_enroll else "fail",
            "detail": (
                "Automated certificate lifecycle (ACME/EST/CMPv2/SCEP/ADCS auto-renew) configured"
                if auto_enroll
                else "No automated certificate enrollment/renewal (ACME/EST/CMPv2) detected"
            ),
        },
        {
            "check": "strong_key_and_signature_algorithms",
            "status": "pass" if strong_crypto else "fail",
            "detail": (
                "Strong asymmetric keys (ECDSA P-256/P-384 or RSA >= 2048) and SHA-256/384 signatures enforced"
                if strong_crypto
                else "Weak key/hash (RSA-1024/SHA-1/MD5) detected or strong ECDSA/RSA+SHA-256+ policy missing"
            ),
        },
        {
            "check": "ocsp_stapling_or_crl_revocation_check",
            "status": "pass" if revocation_ok else "warn",
            "detail": (
                "Active certificate revocation checking (OCSP stapling or CRL validation) enabled"
                if revocation_ok
                else "No OCSP stapling or CRL revocation verification detected"
            ),
        },
        {
            "check": "trusted_ca_chain_no_factory_selfsigned",
            "status": "pass" if trusted_ca else "fail",
            "detail": (
                "Trusted enterprise/public CA certificate chain configured (no factory self-signed cert)"
                if trusted_ca
                else "Factory/self-signed certificate detected or trusted CA chain missing"
            ),
        },
        {
            "check": "short_lived_validity_and_expiry_alerting",
            "status": "pass" if short_lived_alert else "warn",
            "detail": (
                "Short-lived certificate lifecycle / proactive expiry monitoring configured"
                if short_lived_alert
                else "No short-lived cert renewal threshold or expiry monitoring policy detected"
            ),
        },
        {
            "check": "tls13_and_pqc_cnsa2_readiness",
            "status": "pass" if pqc_tls13 else "warn",
            "detail": (
                "TLS 1.3 and/or Post-Quantum hybrid key exchange (ML-KEM / CNSA 2.0) enabled"
                if pqc_tls13
                else "TLS 1.3 / PQC hybrid (X25519MLKEM768 / ML-KEM) readiness not detected"
            ),
        },
    ]

    weights = {
        "automated_cert_enrollment_acme_est": (25, "Enable ACME, EST (RFC 7030), or automated ADCS/PKI renewal to prepare for 47-day CA/B Forum cert lifetimes."),
        "strong_key_and_signature_algorithms": (20, "Enforce ECDSA P-256/P-384 or RSA >= 3072 with SHA-256/384; eliminate RSA-1024 and SHA-1 certificates (NIST SP 800-52r2)."),
        "trusted_ca_chain_no_factory_selfsigned": (20, "Replace factory/self-signed management and VIP certificates with trusted enterprise or public CA-signed chains."),
        "ocsp_stapling_or_crl_revocation_check": (15, "Enable OCSP stapling and CRL revocation checks on TLS profiles and peer-certificate validation."),
        "short_lived_validity_and_expiry_alerting": (10, "Configure proactive 30-day renewal thresholds and expiry alerting to prevent surprise TLS outages."),
        "tls13_and_pqc_cnsa2_readiness": (10, "Enable TLS 1.3 and hybrid ML-KEM (X25519MLKEM768) key exchange for CNSA 2.0 post-quantum readiness."),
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
        "pki_score": score,
        "pki_grade": _grade(score),
        "cert_automation_ready": auto_enroll and strong_crypto and trusted_ca and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_pki_cert_lifecycle_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Network PKI, Certificate Lifecycle & PQC Readiness Audit (NIST SP 800-52r2 / CNSA 2.0)",
        "",
        f"- **Vendor:** `{res['vendor']}` | **PKI Score:** **{res['pki_score']} / 100 ({res['pki_grade']})**",
        f"- **Automated Cert-Lifecycle Ready:** `{'YES' if res['cert_automation_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/pki-cert-lifecycle/audit")
async def api_network_pki_cert_lifecycle_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_pki_cert_lifecycle(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/pki-cert-lifecycle/audit.md")
async def ui_network_pki_cert_lifecycle_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_pki_cert_lifecycle(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported network PKI & cert-lifecycle audit ({res['vendor']}, {res['pki_score']}/100)")
    return Response(
        render_pki_cert_lifecycle_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-pki-cert-lifecycle-audit.md"'},
    )
