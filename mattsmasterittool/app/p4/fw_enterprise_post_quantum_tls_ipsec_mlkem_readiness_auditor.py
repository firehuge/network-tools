"""Enterprise Post-Quantum Cryptography (ML-KEM / Hybrid TLS 1.3 & IKEv2 PQC) Auditor.

Evaluates ADCs, NGFWs, and IPsec VPN gateways for NIST FIPS 203 / CNSA 2.0
hybrid X25519MLKEM768 TLS 1.3 key-share readiness, RFC 9370 IKEv2 PQC hybrid
key exchange, cryptographic bill of materials (CBOM) tracking, MTU/fragmentation
readiness for larger PQC handshakes, and SIEM downgrade telemetry.
Aligned with NIST FIPS 203/204, NSA CNSA 2.0, and OMB M-23-02.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_PQC_NET = [
    ("crypto_perimeter", "Edge ADC, VPN gateway or WAN encryption domain", "text"),
    ("crypto_platform", "Platform (Cloudflare PQC, F5 BIG-IP, Palo Alto PAN-OS, FortiGate 7.4+)", "text"),
    ("hybrid_mlkem768_tls13", "Public TLS 1.3 endpoints negotiate hybrid X25519MLKEM768 (FIPS 203)", "bool"),
    ("ikev2_pqc_rfc9370_ready", "Site-to-site IPsec tunnels enforce RFC 9370 / PPK quantum-resistant IKEv2", "bool"),
    ("cbom_rsa_ecc_inventoried", "Live network CBOM inventories all RSA/ECC certs, ciphers and endpoints", "bool"),
    ("pqc_handshake_mtu_validated", "Edge firewalls validated for multi-packet PQC ClientHello/IKE MTU handling", "bool"),
    ("pqc_downgrade_alerts_siem", "TLS/IKE cipher downgrade attempts and weak-group negotiations alerted in SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified Post-Quantum Cryptography network readiness findings", "text"),
]

_DEMO_PQC = [
    {
        "crypto_perimeter": "prod-edge-tls13-mlkem-ipsec",
        "crypto_platform": "Cloudflare Edge + PAN-OS 11.1 IKEv2 PPK",
        "hybrid_mlkem768_tls13": True,
        "ikev2_pqc_rfc9370_ready": True,
        "cbom_rsa_ecc_inventoried": True,
        "pqc_handshake_mtu_validated": True,
        "pqc_downgrade_alerts_siem": True,
    },
    {
        "crypto_perimeter": "legacy-wan-rsa2048-ikev1",
        "crypto_platform": "Legacy IKEv1 / Classical RSA-2048 Only",
        "hybrid_mlkem768_tls13": False,
        "ikev2_pqc_rfc9370_ready": False,
        "cbom_rsa_ecc_inventoried": False,
        "pqc_handshake_mtu_validated": False,
        "pqc_downgrade_alerts_siem": False,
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


def audit_pqc_mlkem_network_readiness(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_PQC
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("hybrid_mlkem768_tls13", False):
            risk += 25
            notes.append("TLS 1.3 edge lacks hybrid ML-KEM-768 (harvest-now-decrypt-later exposure)")
        if not item.get("ikev2_pqc_rfc9370_ready", False):
            risk += 25
            notes.append("Site-to-site IPsec lacks RFC 9370 hybrid PQC or PPK protection")
        if not item.get("cbom_rsa_ecc_inventoried", False):
            risk += 20
            notes.append("No live network CBOM tracking RSA/ECC dependencies per OMB M-23-02")
        if not item.get("pqc_handshake_mtu_validated", False):
            risk += 15
            notes.append("Edge middleboxes untested for larger multi-packet PQC TLS/IKE handshakes")
        if not item.get("pqc_downgrade_alerts_siem", False):
            risk += 15
            notes.append("Classical cipher downgrade negotiations not alerted in SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "crypto_perimeter": str(item.get("crypto_perimeter", "unknown")),
            "crypto_platform": str(item.get("crypto_platform", "unknown")),
            "hybrid_mlkem768_tls13": bool(item.get("hybrid_mlkem768_tls13", False)),
            "ikev2_pqc_rfc9370_ready": bool(item.get("ikev2_pqc_rfc9370_ready", False)),
            "cbom_rsa_ecc_inventoried": bool(item.get("cbom_rsa_ecc_inventoried", False)),
            "pqc_handshake_mtu_validated": bool(item.get("pqc_handshake_mtu_validated", False)),
            "pqc_downgrade_alerts_siem": bool(item.get("pqc_downgrade_alerts_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_post_quantum_tls_ipsec_mlkem_readiness_auditor",
        "standards": ["NIST FIPS 203/204", "NSA CNSA 2.0", "OMB M-23-02"],
        "total_perimeters": len(results),
        "critical_perimeters": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Post-Quantum Cryptography (ML-KEM / Hybrid TLS 1.3 & IKEv2 PQC) Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Crypto Perimeters Audited:** {report['total_perimeters']} ({report['critical_perimeters']} critical)",
        "",
        "| Perimeter | Platform | ML-KEM TLS | IKEv2 PQC | CBOM | MTU Valid | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['crypto_perimeter']} | {r['crypto_platform']} | "
            f"{'Yes' if r['hybrid_mlkem768_tls13'] else 'No'} | "
            f"{'Yes' if r['ikev2_pqc_rfc9370_ready'] else 'No'} | "
            f"{'Yes' if r['cbom_rsa_ecc_inventoried'] else 'No'} | "
            f"{'Yes' if r['pqc_handshake_mtu_validated'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/pqc-mlkem-hybrid-tls-ipsec-readiness/audit")
async def api_audit_pqc_net(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_pqc_mlkem_network_readiness(body.get("items"))


@router.post("/network/pqc-mlkem-hybrid-tls-ipsec-readiness.md", response_class=PlainTextResponse)
async def md_audit_pqc_net(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_pqc_mlkem_network_readiness(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
