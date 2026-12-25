"""Enterprise Software-Defined Perimeter (SDP) & Single-Packet Authorization Auditor.

Evaluates CSA SDP 2.0 dark-cloud gateways (Appgate SDP, OpenZiti, fwknop SPA)
for zero exposed listening TCP ports prior to cryptographic SPA knock, replay-
protected HMAC-SHA256 / Ed25519 single-packet authorization, mutually
authenticated TLS 1.3 per-application micro-tunnels, continuous endpoint
posture attestation, and SIEM alerting on invalid SPA knocks or replay probes.
Aligned with CSA SDP Specification v2.0 & NIST SP 800-207.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_SDP_SPA = [
    ("sdp_gateway_domain", "Enterprise Software-Defined Perimeter (SDP / SPA) dark-cloud domain", "text"),
    ("sdp_platform_stack", "SDP Stack (Appgate SDP, OpenZiti, CSA SDP 2.0 Gateway)", "text"),
    ("dark_cloud_zero_open_ports", "Default-drop edge gateways expose zero open TCP ports to unauthenticated scanners", "bool"),
    ("spa_replay_window_hmac_ed25519", "Cryptographic SPA knock (HMAC-SHA256/Ed25519) enforces strict nonce & replay window", "bool"),
    ("per_app_mtls13_entitlements", "Least-privilege per-application mTLS 1.3 micro-tunnels replace flat subnet VPNs", "bool"),
    ("continuous_endpoint_attestation", "Continuous device-certificate & EDR posture attestation revokes compromised sessions", "bool"),
    ("spa_invalid_knock_siem_alerts", "Invalid SPA knocks, replay attempts & controller policy denials alert SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified Software-Defined Perimeter (SDP / SPA) findings", "text"),
]

_DEMO_SDP = [
    {
        "sdp_gateway_domain": "prod-appgate-sdp-darkcloud-edge",
        "sdp_platform_stack": "Appgate SDP 2.0 (Default-Drop Edge + Ed25519 SPA + Per-App mTLS 1.3)",
        "dark_cloud_zero_open_ports": True,
        "spa_replay_window_hmac_ed25519": True,
        "per_app_mtls13_entitlements": True,
        "continuous_endpoint_attestation": True,
        "spa_invalid_knock_siem_alerts": True,
    },
    {
        "sdp_gateway_domain": "legacy-exposed-vpn-concentrator",
        "sdp_platform_stack": "Public TCP/443 Portal (No SPA Dark-Cloud / Flat Subnet Tunnel / Static Creds)",
        "dark_cloud_zero_open_ports": False,
        "spa_replay_window_hmac_ed25519": False,
        "per_app_mtls13_entitlements": False,
        "continuous_endpoint_attestation": False,
        "spa_invalid_knock_siem_alerts": False,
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


def audit_sdp_spa_dark_cloud(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_SDP
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("dark_cloud_zero_open_ports", False):
            risk += 30
            notes.append("Edge gateway exposes listening TCP ports to internet scanners, inviting zero-day pre-auth exploits")
        if not item.get("spa_replay_window_hmac_ed25519", False):
            risk += 25
            notes.append("Missing cryptographic SPA knock or replay-window check permits captured packet replay")
        if not item.get("per_app_mtls13_entitlements", False):
            risk += 20
            notes.append("Broad subnet VPN access instead of per-app mTLS 1.3 entitlements enables post-auth lateral movement")
        if not item.get("continuous_endpoint_attestation", False):
            risk += 15
            notes.append("Lack of continuous endpoint posture attestation leaves degraded or stolen hosts connected")
        if not item.get("spa_invalid_knock_siem_alerts", False):
            risk += 10
            notes.append("Invalid SPA knocks and replay probes are not correlated in SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "sdp_gateway_domain": str(item.get("sdp_gateway_domain", "unknown")),
            "sdp_platform_stack": str(item.get("sdp_platform_stack", "unknown")),
            "dark_cloud_zero_open_ports": bool(item.get("dark_cloud_zero_open_ports", False)),
            "spa_replay_window_hmac_ed25519": bool(item.get("spa_replay_window_hmac_ed25519", False)),
            "per_app_mtls13_entitlements": bool(item.get("per_app_mtls13_entitlements", False)),
            "continuous_endpoint_attestation": bool(item.get("continuous_endpoint_attestation", False)),
            "spa_invalid_knock_siem_alerts": bool(item.get("spa_invalid_knock_siem_alerts", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_sdp_single_packet_authorization_spa_dark_cloud_auditor",
        "standards": ["CSA SDP Specification v2.0", "NIST SP 800-207 Zero Trust"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Software-Defined Perimeter (SDP) & Single-Packet Authorization Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **SDP Domains Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| SDP Domain | Platform Stack | Zero Open Ports | SPA Replay Guard | Per-App mTLS | Posture | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['sdp_gateway_domain']} | {r['sdp_platform_stack']} | "
            f"{'Yes' if r['dark_cloud_zero_open_ports'] else 'No'} | "
            f"{'Yes' if r['spa_replay_window_hmac_ed25519'] else 'No'} | "
            f"{'Yes' if r['per_app_mtls13_entitlements'] else 'No'} | "
            f"{'Yes' if r['continuous_endpoint_attestation'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/sdp-spa-appgate-openziti-darkcloud-sec/audit")
async def api_audit_sdp_spa(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_sdp_spa_dark_cloud(body.get("items"))


@router.post("/network/sdp-spa-appgate-openziti-darkcloud-sec.md", response_class=PlainTextResponse)
async def md_audit_sdp_spa(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_sdp_spa_dark_cloud(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
