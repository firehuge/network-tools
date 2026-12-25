"""Overlay Mesh VPN (WireGuard / Tailscale / NetBird) ACL & Key-Expiry Auditor.

Evaluates enterprise peer-to-peer mesh VPN overlays for SSO-backed short-lived
node key expiry, least-privilege tag ACLs (no wildcard *:*), approved-only
exit-node routing, locked relay/DERP governance, and SIEM audit streaming.
Aligned with NIST SP 800-207 (Zero Trust) and CISA ZTMM 2.0.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_MESH_VPN = [
    ("mesh_tailnet", "Overlay mesh VPN tailnet or cluster name", "text"),
    ("mesh_platform", "Platform (Tailscale Enterprise, NetBird, WireGuard + Headscale, ZeroTier)", "text"),
    ("sso_short_key_expiry", "Nodes enforce IdP SSO authentication with <=90d key expiry", "bool"),
    ("least_priv_tag_acls", "Tag-based ACLs enforce least-privilege; zero wildcard *:* rules", "bool"),
    ("exit_nodes_approved_only", "Subnet routers and exit nodes require admin approval + posture check", "bool"),
    ("relay_derp_governed", "Custom/regional DERP relays governed; unauthorized NAT relays blocked", "bool"),
    ("mesh_audit_logs_siem", "Mesh ACL changes, node joins and flow logs streamed to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified overlay mesh VPN security findings", "text"),
]

_DEMO_MESH = [
    {
        "mesh_tailnet": "corp-prod-tailscale-ztna",
        "mesh_platform": "Tailscale Enterprise + Okta SSO",
        "sso_short_key_expiry": True,
        "least_priv_tag_acls": True,
        "exit_nodes_approved_only": True,
        "relay_derp_governed": True,
        "mesh_audit_logs_siem": True,
    },
    {
        "mesh_tailnet": "dev-unmanaged-wireguard-mesh",
        "mesh_platform": "Static WireGuard Keys (No ACLs)",
        "sso_short_key_expiry": False,
        "least_priv_tag_acls": False,
        "exit_nodes_approved_only": False,
        "relay_derp_governed": False,
        "mesh_audit_logs_siem": False,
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


def audit_mesh_vpn_acl(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_MESH
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("sso_short_key_expiry", False):
            risk += 25
            notes.append("Mesh nodes use non-expiring static keys without IdP SSO re-auth")
        if not item.get("least_priv_tag_acls", False):
            risk += 25
            notes.append("Overlay mesh permits flat wildcard *:* peer-to-peer connectivity")
        if not item.get("exit_nodes_approved_only", False):
            risk += 20
            notes.append("Unapproved subnet routers or rogue exit nodes can advertise routes")
        if not item.get("relay_derp_governed", False):
            risk += 15
            notes.append("Mesh relay/DERP endpoints are ungoverned or unmonitored")
        if not item.get("mesh_audit_logs_siem", False):
            risk += 15
            notes.append("Mesh VPN node-join and flow audit logs not forwarded to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "mesh_tailnet": str(item.get("mesh_tailnet", "unknown")),
            "mesh_platform": str(item.get("mesh_platform", "unknown")),
            "sso_short_key_expiry": bool(item.get("sso_short_key_expiry", False)),
            "least_priv_tag_acls": bool(item.get("least_priv_tag_acls", False)),
            "exit_nodes_approved_only": bool(item.get("exit_nodes_approved_only", False)),
            "relay_derp_governed": bool(item.get("relay_derp_governed", False)),
            "mesh_audit_logs_siem": bool(item.get("mesh_audit_logs_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_wireguard_tailscale_mesh_vpn_acl_auditor",
        "standards": ["NIST SP 800-207", "CISA ZTMM 2.0"],
        "total_meshes": len(results),
        "critical_meshes": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Overlay Mesh VPN (WireGuard / Tailscale / NetBird) ACL & Key-Expiry Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Mesh Overlays Audited:** {report['total_meshes']} ({report['critical_meshes']} critical)",
        "",
        "| Tailnet | Platform | SSO KeyExp | Tag ACLs | Exit Lock | SIEM | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['mesh_tailnet']} | {r['mesh_platform']} | "
            f"{'Yes' if r['sso_short_key_expiry'] else 'No'} | "
            f"{'Yes' if r['least_priv_tag_acls'] else 'No'} | "
            f"{'Yes' if r['exit_nodes_approved_only'] else 'No'} | "
            f"{'Yes' if r['mesh_audit_logs_siem'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/mesh-vpn-wireguard-tailscale-acl/audit")
async def api_audit_mesh_vpn(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_mesh_vpn_acl(body.get("items"))


@router.post("/network/mesh-vpn-wireguard-tailscale-acl.md", response_class=PlainTextResponse)
async def md_audit_mesh_vpn(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_mesh_vpn_acl(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
