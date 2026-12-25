"""Enterprise Site-to-Site IPsec / IKEv2 Crypto Profile, PFS & DPD Auditor.

Evaluates multi-vendor IPsec VPN fleets (PAN-OS, FortiGate, Cisco IOS-XE, VyOS,
pfSense) for IKEv2-only enforcement, AES-256-GCM + SHA-384/512 + DH Group 19/20/21
PFS, X.509 certificate authentication, strict Phase-2 proxy-ID scoping (zero
0.0.0.0/0 leaks), and SIEM tunnel-flap/rekey alerting.
Aligned with NIST SP 800-77 Rev 1, RFC 8221, and FIPS 140-3.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_IPSEC_IKEV2 = [
    ("tunnel_name", "Site-to-site IPsec VPN tunnel or crypto-profile name", "text"),
    ("vpn_platform", "Platform (Palo Alto PAN-OS, FortiGate, Cisco IOS-XE, VyOS, pfSense)", "text"),
    ("ikev2_only_no_ikev1", "Strictly enforces IKEv2 (zero legacy IKEv1 Main or Aggressive Mode)", "bool"),
    ("aes256_gcm_dh19_pfs", "Phase 1 & 2 enforce AES-256-GCM + SHA-384/512 + DH Group 19/20/21 PFS", "bool"),
    ("x509_cert_peer_auth", "Peers authenticate with managed X.509 certificates instead of static PSKs", "bool"),
    ("strict_phase2_proxy_ids", "Phase-2 selectors scoped to exact CIDR pairs with firewall ACLs (no any/any)", "bool"),
    ("ipsec_dpd_rekey_siem", "IKE auth failures, DPD teardowns and SA rekey errors streamed to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified site-to-site IPsec / IKEv2 crypto findings", "text"),
]

_DEMO_IPSEC = [
    {
        "tunnel_name": "s2s-hq-to-aws-tgw-ikev2-gcm",
        "vpn_platform": "Palo Alto PA-440 <-> AWS Site-to-Site VPN",
        "ikev2_only_no_ikev1": True,
        "aes256_gcm_dh19_pfs": True,
        "x509_cert_peer_auth": True,
        "strict_phase2_proxy_ids": True,
        "ipsec_dpd_rekey_siem": True,
    },
    {
        "tunnel_name": "legacy-partner-ikev1-3des-psk",
        "vpn_platform": "Legacy IKEv1 Aggressive Mode + Static PSK",
        "ikev2_only_no_ikev1": False,
        "aes256_gcm_dh19_pfs": False,
        "x509_cert_peer_auth": False,
        "strict_phase2_proxy_ids": False,
        "ipsec_dpd_rekey_siem": False,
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


def audit_ipsec_ikev2_crypto_pfs(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_IPSEC
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("ikev2_only_no_ikev1", False):
            risk += 25
            notes.append("Tunnel still negotiates deprecated IKEv1 (Main/Aggressive Mode hash risk)")
        if not item.get("aes256_gcm_dh19_pfs", False):
            risk += 25
            notes.append("Weak Phase-1/2 ciphers (3DES/SHA1/DH2-5) or Perfect Forward Secrecy disabled")
        if not item.get("x509_cert_peer_auth", False):
            risk += 20
            notes.append("Site-to-site VPN relies on static shared PSK instead of X.509 certificates")
        if not item.get("strict_phase2_proxy_ids", False):
            risk += 15
            notes.append("Overbroad 0.0.0.0/0 Phase-2 proxy-IDs expose internal subnets to B2B peer")
        if not item.get("ipsec_dpd_rekey_siem", False):
            risk += 15
            notes.append("IPsec IKE auth failures and DPD drops not streamed to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "tunnel_name": str(item.get("tunnel_name", "unknown")),
            "vpn_platform": str(item.get("vpn_platform", "unknown")),
            "ikev2_only_no_ikev1": bool(item.get("ikev2_only_no_ikev1", False)),
            "aes256_gcm_dh19_pfs": bool(item.get("aes256_gcm_dh19_pfs", False)),
            "x509_cert_peer_auth": bool(item.get("x509_cert_peer_auth", False)),
            "strict_phase2_proxy_ids": bool(item.get("strict_phase2_proxy_ids", False)),
            "ipsec_dpd_rekey_siem": bool(item.get("ipsec_dpd_rekey_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_wan_ipsec_ikev2_crypto_profile_pfs_auditor",
        "standards": ["NIST SP 800-77 Rev 1", "RFC 8221", "FIPS 140-3"],
        "total_tunnels": len(results),
        "critical_tunnels": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Site-to-Site IPsec / IKEv2 Crypto Profile, PFS & DPD Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **IPsec Tunnels Audited:** {report['total_tunnels']} ({report['critical_tunnels']} critical)",
        "",
        "| Tunnel | Platform | IKEv2 | GCM+PFS | X.509 | Scoped P2 | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['tunnel_name']} | {r['vpn_platform']} | "
            f"{'Yes' if r['ikev2_only_no_ikev1'] else 'No'} | "
            f"{'Yes' if r['aes256_gcm_dh19_pfs'] else 'No'} | "
            f"{'Yes' if r['x509_cert_peer_auth'] else 'No'} | "
            f"{'Yes' if r['strict_phase2_proxy_ids'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ipsec-ikev2-crypto-pfs-dpd-audit/audit")
async def api_audit_ipsec_ikev2(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_ipsec_ikev2_crypto_pfs(body.get("items"))


@router.post("/network/ipsec-ikev2-crypto-pfs-dpd-audit.md", response_class=PlainTextResponse)
async def md_audit_ipsec_ikev2(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_ipsec_ikev2_crypto_pfs(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
