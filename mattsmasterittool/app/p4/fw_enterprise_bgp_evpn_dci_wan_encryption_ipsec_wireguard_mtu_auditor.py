"""Enterprise Inter-Site WAN / Direct-Connect IPsec & WireGuard Crypto Auditor.

Evaluates site-to-site WAN, AWS Direct Connect, Azure ExpressRoute & cloud
overlay tunnels for IKEv2 AES-256-GCM / ChaCha20-Poly1305 with PFS DH19/20/21
(zero IKEv1/3DES/SHA1/DH2), X.509 certificate peer auth replacing static PSKs,
anti-replay + Dead Peer Detection (DPD) with sub-5s dual-ISP ECMP failover,
TCP MSS clamping preventing PMTU blackholes, and SIEM IKE-fail/tunnel alerts.
Aligned with NIST SP 800-77 Rev 1 IPsec VPNs & CNSA 2.0 / FIPS 140-3.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_WAN_CRYPTO = [
    ("wan_tunnel_corridor", "Enterprise inter-site WAN / Direct-Connect / Cloud IPsec corridor", "text"),
    ("wan_vpn_stack", "WAN Crypto Stack (PAN-OS/FortiOS/IOS-XE IKEv2 AES-256-GCM, WireGuard, AWS Site-to-Site)", "text"),
    ("ikev2_aes256gcm_pfs_dh19", "IKEv2 AES-256-GCM / ChaCha20 with PFS DH19+ enforced (IKEv1, 3DES, SHA1, DH2 disabled)", "bool"),
    ("x509_cert_auth_no_static_psk", "Automated X.509 PKI certificate authentication replaces shared static pre-shared keys", "bool"),
    ("anti_replay_dpd_ecmp_failover", "ESP anti-replay window + Dead Peer Detection (DPD) with <5s dual-ISP ECMP failover", "bool"),
    ("tcp_mss_clamping_no_pmtu_hole", "Explicit TCP MSS clamping (<=1360) prevents silent fragmentation & PMTU blackholing", "bool"),
    ("ike_auth_fail_tunnel_siem", "IKEv2 peer-auth failures, replay drops & tunnel state flaps stream to SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified WAN / Direct-Connect IPsec & WireGuard crypto findings", "text"),
]

_DEMO_WAN_CRYPTO = [
    {
        "wan_tunnel_corridor": "prod-hq-to-aws-dx-ikev2-gcm-cert",
        "wan_vpn_stack": "PAN-OS/IOS-XE IKEv2 AES-256-GCM + DH20 PFS + X.509 Certs + Dual-ISP ECMP/DPD",
        "ikev2_aes256gcm_pfs_dh19": True,
        "x509_cert_auth_no_static_psk": True,
        "anti_replay_dpd_ecmp_failover": True,
        "tcp_mss_clamping_no_pmtu_hole": True,
        "ike_auth_fail_tunnel_siem": True,
    },
    {
        "wan_tunnel_corridor": "legacy-ikev1-3des-shared-psk-single",
        "wan_vpn_stack": "Legacy IKEv1 Aggressive Mode (3DES/SHA1/DH2 / Static PSK / Single ISP / No MSS Clamp)",
        "ikev2_aes256gcm_pfs_dh19": False,
        "x509_cert_auth_no_static_psk": False,
        "anti_replay_dpd_ecmp_failover": False,
        "tcp_mss_clamping_no_pmtu_hole": False,
        "ike_auth_fail_tunnel_siem": False,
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


def audit_wan_dci_ipsec_wireguard_crypto(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_WAN_CRYPTO
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("ikev2_aes256gcm_pfs_dh19", False):
            risk += 30
            notes.append("Legacy IKEv1/3DES/SHA1/DH2 tunnels fail FIPS 140-3 and are vulnerable to Sweet32 & aggressive-mode cracking")
        if not item.get("x509_cert_auth_no_static_psk", False):
            risk += 25
            notes.append("Static reused PSKs across branches cannot be revoked cleanly and risk wholesale WAN compromise")
        if not item.get("anti_replay_dpd_ecmp_failover", False):
            risk += 20
            notes.append("Missing ESP anti-replay and DPD failover leaves branches blackholed during ISP brownouts")
        if not item.get("tcp_mss_clamping_no_pmtu_hole", False):
            risk += 15
            notes.append("Missing TCP MSS clamping causes intermittent TLS/SMB stalls across encapsulated WAN links")
        if not item.get("ike_auth_fail_tunnel_siem", False):
            risk += 10
            notes.append("IKE peer-auth failures and ESP replay-drop anomalies not forwarded to SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "wan_tunnel_corridor": str(item.get("wan_tunnel_corridor", "unknown")),
            "wan_vpn_stack": str(item.get("wan_vpn_stack", "unknown")),
            "ikev2_aes256gcm_pfs_dh19": bool(item.get("ikev2_aes256gcm_pfs_dh19", False)),
            "x509_cert_auth_no_static_psk": bool(item.get("x509_cert_auth_no_static_psk", False)),
            "anti_replay_dpd_ecmp_failover": bool(item.get("anti_replay_dpd_ecmp_failover", False)),
            "tcp_mss_clamping_no_pmtu_hole": bool(item.get("tcp_mss_clamping_no_pmtu_hole", False)),
            "ike_auth_fail_tunnel_siem": bool(item.get("ike_auth_fail_tunnel_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_bgp_evpn_dci_wan_encryption_ipsec_wireguard_mtu_auditor",
        "standards": ["NIST SP 800-77 Rev 1 IPsec VPNs", "CNSA 2.0 / FIPS 140-3"],
        "total_corridors": len(results),
        "critical_corridors": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Inter-Site WAN / Direct-Connect IPsec & WireGuard Crypto Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **WAN Corridors Audited:** {report['total_corridors']} ({report['critical_corridors']} critical)",
        "",
        "| WAN Corridor | Stack | IKEv2 GCM | X.509 Cert | DPD/ECMP | MSS Clamp | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['wan_tunnel_corridor']} | {r['wan_vpn_stack']} | "
            f"{'Yes' if r['ikev2_aes256gcm_pfs_dh19'] else 'No'} | "
            f"{'Yes' if r['x509_cert_auth_no_static_psk'] else 'No'} | "
            f"{'Yes' if r['anti_replay_dpd_ecmp_failover'] else 'No'} | "
            f"{'Yes' if r['tcp_mss_clamping_no_pmtu_hole'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/wan-dci-ipsec-wireguard-crypto-sec/audit")
async def api_audit_wan_crypto(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_wan_dci_ipsec_wireguard_crypto(body.get("items"))


@router.post("/network/wan-dci-ipsec-wireguard-crypto-sec.md", response_class=PlainTextResponse)
async def md_audit_wan_crypto(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_wan_dci_ipsec_wireguard_crypto(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
