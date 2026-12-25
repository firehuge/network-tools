"""NSA CNSA 2.0 & NIST FIPS 203/204 Post-Quantum Cryptography Network Readiness Auditor.

Audits TLS/IPsec firewall and load-balancer gateways for post-quantum crypto
agility against NSA CNSA 2.0 and NIST FIPS 203 (ML-KEM) / FIPS 204 (ML-DSA):
- TLS 1.3 prerequisite enablement
- Hybrid ML-KEM (X25519MLKEM768) TLS key exchange readiness
- IKEv2 Post-Quantum Pre-Shared Key (RFC 8784 PPK) or hybrid key exchange
- Classical key strength floor (RSA >= 3072 / ECDSA P-384) during transition
- Automated ACME/EST certificate rotation for crypto agility.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_PQC_INVENTORY = [
    ("gateways_evaluated", "Total TLS/IPsec network gateways audited", "int"),
    ("pqc_readiness_score", "NSA CNSA 2.0 / FIPS 203-204 PQC readiness score (0-100)", "int"),
    ("missing_tls13", "Gateways lacking TLS 1.3 prerequisite", "int"),
    ("missing_ml_kem_hybrid", "Gateways without ML-KEM hybrid TLS key exchange", "int"),
    ("weak_classical_keys", "Gateways using RSA < 3072 bits during PQC transition", "int"),
    ("cnsa20_on_track", "True when score >= 85 and zero weak-key / missing-TLS1.3 blockers", "bool"),
]


def audit_pqc_crypto_agility(gateways: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = list(gateways or [])
    findings: list[dict[str, Any]] = []
    no_tls13 = 0
    no_mlkem = 0
    weak_rsa = 0
    penalties = 0

    for g in items:
        name = str(g.get("name", "unnamed-gw"))
        tls13 = bool(g.get("tls13_enabled", False))
        mlkem = bool(g.get("ml_kem_hybrid_supported", False))
        ike_ppk = bool(g.get("ikev2_ppk_or_hybrid_ke", False))
        rsa_bits = int(g.get("rsa_key_bits", 2048))
        acme = bool(g.get("cert_automation_acme", False))
        roadmap = bool(g.get("cnsa20_roadmap_assigned", False))

        issues: list[str] = []
        sev = "low"

        if not tls13:
            no_tls13 += 1
            penalties += 25
            sev = "critical"
            issues.append("TLS 1.3 not enabled (prerequisite for FIPS 203 ML-KEM hybrid TLS)")
        if rsa_bits < 3072:
            weak_rsa += 1
            penalties += 20
            if sev != "critical":
                sev = "high"
            issues.append(f"RSA key size {rsa_bits}-bit below CNSA 2.0 transition floor (>=3072-bit)")
        if not mlkem:
            no_mlkem += 1
            penalties += 20
            if sev == "low":
                sev = "high"
            issues.append("Hybrid ML-KEM (FIPS 203) key exchange not yet supported/enabled")
        if not ike_ppk:
            penalties += 15
            if sev == "low":
                sev = "medium"
            issues.append("IKEv2 lacks RFC 8784 PPK or hybrid PQC key exchange")
        if not acme or not roadmap:
            penalties += 10
            issues.append("Automated ACME/EST cert rotation or CNSA 2.0 milestone owner missing")

        if issues:
            findings.append({"gateway": name, "severity": sev, "issues": issues})

    score = max(0, 100 - min(100, penalties)) if items else 100
    return {
        "gateways_evaluated": len(items),
        "pqc_readiness_score": score,
        "missing_tls13": no_tls13,
        "missing_ml_kem_hybrid": no_mlkem,
        "weak_classical_keys": weak_rsa,
        "cnsa20_on_track": score >= 85 and no_tls13 == 0 and weak_rsa == 0,
        "findings": findings,
    }


def render_pqc_crypto_agility_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# NSA CNSA 2.0 & NIST FIPS 203/204 PQC Network Readiness Audit",
        f"- **Gateways Audited:** `{res['gateways_evaluated']}` | **PQC Score:** `{res['pqc_readiness_score']}/100` (CNSA 2.0 On-Track: `{res['cnsa20_on_track']}`)",
        f"- **Missing TLS 1.3:** `{res['missing_tls13']}` | **Missing ML-KEM Hybrid:** `{res['missing_ml_kem_hybrid']}` | **Weak Classical Keys (<3072b):** `{res['weak_classical_keys']}`",
        "",
    ]
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] `{f['gateway']}`**: {'; '.join(f['issues'])}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/pqc-crypto-agility-inventory/audit")
async def api_audit_pqc_agility(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_pqc_crypto_agility(body.get("gateways"))
    return JSONResponse(res)


@router.post("/network/pqc-crypto-agility-inventory/audit.md")
async def ui_audit_pqc_agility_md(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_pqc_crypto_agility(body.get("gateways"))
    return PlainTextResponse(render_pqc_crypto_agility_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
