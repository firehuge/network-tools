"""Enterprise WireGuard Mesh Overlay, Ephemeral Key Rotation & Peer-ACL Auditor.

Evaluates WireGuard enterprise overlays (Tailscale Enterprise, NetBird,
Headscale, VyOS/MikroTik WireGuard) for automated node-key expiry (<=90d),
default-deny identity/tag peer ACLs, post-quantum PresharedKey layer on
site-to-site peers, instant IdP revocation, and SIEM flow/peer logging.
Aligned with NIST SP 800-207 (Zero Trust) and NSA Overlay VPN Guidance.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_WG_MESH = [
    ("wg_tailnet", "Enterprise WireGuard mesh tailnet or site-to-site overlay name", "text"),
    ("wg_platform", "Overlay Platform (Tailscale Enterprise, NetBird, VyOS WireGuard, MikroTik)", "text"),
    ("key_expiry_rotation_90d", "Node keys enforce automated expiry & rotation <=90 days (no immortal static keys)", "bool"),
    ("default_deny_identity_peer_acl", "Overlay enforces default-deny tag/identity peer ACLs (no flat full-mesh allow)", "bool"),
    ("pqc_preshared_key_s2s_enabled", "Site-to-site WireGuard tunnels configure PresharedKey for post-quantum defense", "bool"),
    ("idp_scim_instant_revocation", "Deprovisioned users/devices revoked instantly via IdP SCIM / control-plane sync", "bool"),
    ("wg_flow_peer_logs_siem", "Overlay network flow logs and peer key-enrollment events streamed to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified WireGuard mesh overlay key-rotation & peer-ACL findings", "text"),
]

_DEMO_WG = [
    {
        "wg_tailnet": "prod-eng-tailscale-enterprise",
        "wg_platform": "Tailscale Enterprise (Okta SCIM + 30d Key Expiry + Tag ACLs)",
        "key_expiry_rotation_90d": True,
        "default_deny_identity_peer_acl": True,
        "pqc_preshared_key_s2s_enabled": True,
        "idp_scim_instant_revocation": True,
        "wg_flow_peer_logs_siem": True,
    },
    {
        "wg_tailnet": "static-manual-wg-flat-mesh",
        "wg_platform": "Manual WireGuard Mesh (Never-Expiring Keys / Any-to-Any AllowedIPs)",
        "key_expiry_rotation_90d": False,
        "default_deny_identity_peer_acl": False,
        "pqc_preshared_key_s2s_enabled": False,
        "idp_scim_instant_revocation": False,
        "wg_flow_peer_logs_siem": False,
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


def audit_wireguard_mesh_key_acl(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_WG
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("default_deny_identity_peer_acl", False):
            risk += 30
            notes.append("Flat any-to-any WireGuard mesh lacks least-privilege identity/tag peer ACLs")
        if not item.get("idp_scim_instant_revocation", False):
            risk += 25
            notes.append("No IdP SCIM revocation leaves departed staff with persistent overlay access")
        if not item.get("key_expiry_rotation_90d", False):
            risk += 20
            notes.append("Static WireGuard peer keys never expire or rotate within 90 days")
        if not item.get("pqc_preshared_key_s2s_enabled", False):
            risk += 15
            notes.append("Site-to-site WireGuard peers omit PresharedKey post-quantum defense layer")
        if not item.get("wg_flow_peer_logs_siem", False):
            risk += 10
            notes.append("WireGuard peer enrollments and overlay flow logs not streamed to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "wg_tailnet": str(item.get("wg_tailnet", "unknown")),
            "wg_platform": str(item.get("wg_platform", "unknown")),
            "key_expiry_rotation_90d": bool(item.get("key_expiry_rotation_90d", False)),
            "default_deny_identity_peer_acl": bool(item.get("default_deny_identity_peer_acl", False)),
            "pqc_preshared_key_s2s_enabled": bool(item.get("pqc_preshared_key_s2s_enabled", False)),
            "idp_scim_instant_revocation": bool(item.get("idp_scim_instant_revocation", False)),
            "wg_flow_peer_logs_siem": bool(item.get("wg_flow_peer_logs_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_wireguard_mesh_overlay_key_rotation_peer_acl_auditor",
        "standards": ["NIST SP 800-207 (Zero Trust)", "NSA Overlay VPN Guidance"],
        "total_overlays": len(results),
        "critical_overlays": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise WireGuard Mesh Overlay, Ephemeral Key Rotation & Peer-ACL Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **WireGuard Overlays Audited:** {report['total_overlays']} ({report['critical_overlays']} critical)",
        "",
        "| Overlay | Platform | <=90d Keys | Peer ACL | PQC PSK | IdP Revoke | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['wg_tailnet']} | {r['wg_platform']} | "
            f"{'Yes' if r['key_expiry_rotation_90d'] else 'No'} | "
            f"{'Yes' if r['default_deny_identity_peer_acl'] else 'No'} | "
            f"{'Yes' if r['pqc_preshared_key_s2s_enabled'] else 'No'} | "
            f"{'Yes' if r['idp_scim_instant_revocation'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/wireguard-mesh-key-rot-acl/audit")
async def api_audit_wg_mesh(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_wireguard_mesh_key_acl(body.get("items"))


@router.post("/network/wireguard-mesh-key-rot-acl.md", response_class=PlainTextResponse)
async def md_audit_wg_mesh(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_wireguard_mesh_key_acl(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
