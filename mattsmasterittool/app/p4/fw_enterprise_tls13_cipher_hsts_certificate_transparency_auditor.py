"""Enterprise External TLS 1.3 Cipher Suite, HSTS Preload & CT Log Monitor Auditor.

Evaluates public-facing load balancers, reverse proxies and API edges for strict
TLS 1.2/1.3 enforcement (zero SSLv3/TLS 1.0/1.1), AEAD forward-secret ciphers,
HSTS preload headers, automated Certificate Transparency (CT) rogue-issuance
monitoring, and SIEM TLS-downgrade telemetry.
Aligned with NIST SP 800-52 Rev 2, CISA BOD 18-01, and PCI-DSS v4.0.1 Req 4.2.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_TLS13_CT = [
    ("public_endpoint", "Public-facing HTTPS endpoint, VIP or reverse-proxy domain", "text"),
    ("edge_terminator", "Terminator (F5 BIG-IP, Cloudflare Edge, AWS ALB, NGINX Plus)", "text"),
    ("tls12_13_only_no_legacy", "Strictly enforces TLS 1.2 & TLS 1.3 (SSLv3, TLS 1.0 and TLS 1.1 disabled)", "bool"),
    ("aead_pfs_ciphers_only", "Only ECDHE + AES-GCM / ChaCha20-Poly1305 AEAD forward-secret ciphers enabled", "bool"),
    ("hsts_preload_header_set", "Strict-Transport-Security max-age>=31536000 with includeSubDomains & preload", "bool"),
    ("ct_log_rogue_cert_monitor", "Automated Certificate Transparency (CT) log monitor alerts on rogue issuance", "bool"),
    ("tls_handshake_errors_siem", "TLS downgrade attempts, expired-cert alerts and CT events streamed to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified external TLS 1.3, HSTS & CT monitoring findings", "text"),
]

_DEMO_TLS = [
    {
        "public_endpoint": "api.example.com-tls13-vip",
        "edge_terminator": "F5 BIG-IP TMOS 17.5 + Cloudflare Edge",
        "tls12_13_only_no_legacy": True,
        "aead_pfs_ciphers_only": True,
        "hsts_preload_header_set": True,
        "ct_log_rogue_cert_monitor": True,
        "tls_handshake_errors_siem": True,
    },
    {
        "public_endpoint": "legacy.example.net-tls10-cbc",
        "edge_terminator": "Unpatched Reverse Proxy (TLS 1.0 + RSA-CBC)",
        "tls12_13_only_no_legacy": False,
        "aead_pfs_ciphers_only": False,
        "hsts_preload_header_set": False,
        "ct_log_rogue_cert_monitor": False,
        "tls_handshake_errors_siem": False,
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


def audit_external_tls13_hsts_ct(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_TLS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("tls12_13_only_no_legacy", False):
            risk += 30
            notes.append("Endpoint still accepts deprecated TLS 1.0/1.1 or SSLv3 (violates BOD 18-01 & PCI 4.0)")
        if not item.get("aead_pfs_ciphers_only", False):
            risk += 25
            notes.append("Non-PFS RSA key exchange or CBC/3DES ciphers remain enabled")
        if not item.get("hsts_preload_header_set", False):
            risk += 15
            notes.append("Missing HSTS max-age>=1yr + includeSubDomains + preload header")
        if not item.get("ct_log_rogue_cert_monitor", False):
            risk += 15
            notes.append("No Certificate Transparency log monitoring for unauthorized domain certs")
        if not item.get("tls_handshake_errors_siem", False):
            risk += 15
            notes.append("TLS handshake failures and CT alerts not streamed to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "public_endpoint": str(item.get("public_endpoint", "unknown")),
            "edge_terminator": str(item.get("edge_terminator", "unknown")),
            "tls12_13_only_no_legacy": bool(item.get("tls12_13_only_no_legacy", False)),
            "aead_pfs_ciphers_only": bool(item.get("aead_pfs_ciphers_only", False)),
            "hsts_preload_header_set": bool(item.get("hsts_preload_header_set", False)),
            "ct_log_rogue_cert_monitor": bool(item.get("ct_log_rogue_cert_monitor", False)),
            "tls_handshake_errors_siem": bool(item.get("tls_handshake_errors_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_tls13_cipher_hsts_certificate_transparency_auditor",
        "standards": ["NIST SP 800-52 Rev 2", "CISA BOD 18-01", "PCI-DSS v4.0.1 Req 4.2"],
        "total_endpoints": len(results),
        "critical_endpoints": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise External TLS 1.3 Cipher Suite, HSTS Preload & CT Monitor Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Endpoints Audited:** {report['total_endpoints']} ({report['critical_endpoints']} critical)",
        "",
        "| Endpoint | Terminator | TLS 1.2/1.3 | AEAD PFS | HSTS Preload | CT Monitor | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['public_endpoint']} | {r['edge_terminator']} | "
            f"{'Yes' if r['tls12_13_only_no_legacy'] else 'No'} | "
            f"{'Yes' if r['aead_pfs_ciphers_only'] else 'No'} | "
            f"{'Yes' if r['hsts_preload_header_set'] else 'No'} | "
            f"{'Yes' if r['ct_log_rogue_cert_monitor'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/external-tls13-hsts-ct-monitor-audit/audit")
async def api_audit_tls13_ct(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_external_tls13_hsts_ct(body.get("items"))


@router.post("/network/external-tls13-hsts-ct-monitor-audit.md", response_class=PlainTextResponse)
async def md_audit_tls13_ct(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_external_tls13_hsts_ct(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
