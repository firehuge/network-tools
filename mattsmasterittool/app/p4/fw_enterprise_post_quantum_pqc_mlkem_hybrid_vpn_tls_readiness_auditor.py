"""Enterprise Post-Quantum (PQC) ML-KEM-768/1024 Hybrid TLS 1.3 & IKEv2 VPN Auditor.

Evaluates TLS gateways, ADCs & IPsec VPN concentrators for NIST FIPS 203
ML-KEM-768/1024 (X25519MLKEM768) hybrid key-exchange on external TLS 1.3 edges,
RFC 9370 IKEv2 PPK/hybrid PQC protection against Harvest-Now-Decrypt-Later
(HNDL) threats, full CBOM cryptographic inventory, zero TLS 1.0/1.1 or DH-1024
fallbacks, and SIEM PQC-downgrade alerting.
Aligned with NIST FIPS 203/204, CNSA 2.0 & OMB M-23-02 Quantum Readiness.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_PQC_HYBRID = [
    ("pqc_gateway_domain", "Enterprise TLS edge gateway, ADC or IPsec VPN concentrator PQC domain", "text"),
    ("pqc_crypto_stack", "PQC Stack (Cloudflare/F5/PAN-OS/FortiOS X25519MLKEM768 + RFC 9370 IKEv2 PPK)", "text"),
    ("tls13_mlkem_hybrid_kex_active", "External TLS 1.3 edges negotiate NIST FIPS 203 X25519MLKEM768 hybrid key exchange", "bool"),
    ("ikev2_rfc9370_ppk_hndl_guard", "Site-to-site IKEv2 IPsec tunnels enforce RFC 9370 PPK / hybrid PQC against HNDL", "bool"),
    ("cbom_crypto_inventory_tracked", "Complete Cryptographic Bill of Materials (CBOM) tracks all RSA/ECC keys & PQC readiness", "bool"),
    ("zero_legacy_tls10_dh1024_fallbk", "Legacy TLS 1.0/1.1, SHA-1 and weak DH-1024/1536 cipher fallbacks strictly disabled", "bool"),
    ("pqc_downgrade_handshake_siem", "TLS/IKEv2 PQC downgrade attempts and weak-cipher handshakes alert SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified Post-Quantum Cryptography (PQC) hybrid TLS & VPN readiness findings", "text"),
]

_DEMO_PQC = [
    {
        "pqc_gateway_domain": "prod-edge-mlkem768-ikev2-rfc9370",
        "pqc_crypto_stack": "F5 BIG-IP + PAN-OS 11.2 (X25519MLKEM768 TLS 1.3 + RFC 9370 IKEv2 PPK + Full CBOM)",
        "tls13_mlkem_hybrid_kex_active": True,
        "ikev2_rfc9370_ppk_hndl_guard": True,
        "cbom_crypto_inventory_tracked": True,
        "zero_legacy_tls10_dh1024_fallbk": True,
        "pqc_downgrade_handshake_siem": True,
    },
    {
        "pqc_gateway_domain": "legacy-vpn-rsa2048-ikev1-no-cbom",
        "pqc_crypto_stack": "Legacy Concentrator (No ML-KEM / IKEv1 DH-1024 / TLS 1.0 Fallback / No CBOM)",
        "tls13_mlkem_hybrid_kex_active": False,
        "ikev2_rfc9370_ppk_hndl_guard": False,
        "cbom_crypto_inventory_tracked": False,
        "zero_legacy_tls10_dh1024_fallbk": False,
        "pqc_downgrade_handshake_siem": False,
    },
]


def _grade(score: int) -> str:
    if score <= 10:
        return "A"
    if score <= 25:
        return "B"
    if score <= 45:
        return "C"
    if score <= 70:
        return "D"
    return "F"


def audit_pqc_mlkem_hybrid_vpn_tls(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_PQC
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("tls13_mlkem_hybrid_kex_active", False):
            risk += 25
            notes.append("External TLS edges lack FIPS 203 ML-KEM hybrid KEX, exposing long-lived traffic to HNDL")
        if not item.get("ikev2_rfc9370_ppk_hndl_guard", False):
            risk += 25
            notes.append("WAN IPsec tunnels lack RFC 9370 PPK/hybrid PQC protection against quantum harvest-and-decrypt")
        if not item.get("zero_legacy_tls10_dh1024_fallbk", False):
            risk += 25
            notes.append("Enabled TLS 1.0/1.1 or DH-1024 fallbacks permit active protocol-downgrade interception today")
        if not item.get("cbom_crypto_inventory_tracked", False):
            risk += 15
            notes.append("Missing CBOM cryptographic inventory blocks OMB M-23-02 / CNSA 2.0 quantum migration planning")
        if not item.get("pqc_downgrade_handshake_siem", False):
            risk += 10
            notes.append("Cipher-downgrade and legacy handshake anomalies not alerted in SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "pqc_gateway_domain": str(item.get("pqc_gateway_domain", "unknown")),
            "pqc_crypto_stack": str(item.get("pqc_crypto_stack", "unknown")),
            "tls13_mlkem_hybrid_kex_active": bool(item.get("tls13_mlkem_hybrid_kex_active", False)),
            "ikev2_rfc9370_ppk_hndl_guard": bool(item.get("ikev2_rfc9370_ppk_hndl_guard", False)),
            "cbom_crypto_inventory_tracked": bool(item.get("cbom_crypto_inventory_tracked", False)),
            "zero_legacy_tls10_dh1024_fallbk": bool(item.get("zero_legacy_tls10_dh1024_fallbk", False)),
            "pqc_downgrade_handshake_siem": bool(item.get("pqc_downgrade_handshake_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_post_quantum_pqc_mlkem_hybrid_vpn_tls_readiness_auditor",
        "standards": ["NIST FIPS 203/204", "NSA CNSA 2.0", "OMB M-23-02 Quantum Readiness"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Post-Quantum (PQC) ML-KEM-768/1024 Hybrid TLS 1.3 & IKEv2 VPN Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **PQC Domains Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| PQC Domain | Stack | ML-KEM TLS | RFC 9370 VPN | CBOM | No Legacy | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['pqc_gateway_domain']} | {r['pqc_crypto_stack']} | "
            f"{'Yes' if r['tls13_mlkem_hybrid_kex_active'] else 'No'} | "
            f"{'Yes' if r['ikev2_rfc9370_ppk_hndl_guard'] else 'No'} | "
            f"{'Yes' if r['cbom_crypto_inventory_tracked'] else 'No'} | "
            f"{'Yes' if r['zero_legacy_tls10_dh1024_fallbk'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/pqc-mlkem-hybrid-vpn-tls-sec/audit")
async def api_audit_pqc_hybrid(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_pqc_mlkem_hybrid_vpn_tls(body.get("items"))


@router.post("/network/pqc-mlkem-hybrid-vpn-tls-sec.md", response_class=PlainTextResponse)
async def md_audit_pqc_hybrid(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_pqc_mlkem_hybrid_vpn_tls(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
