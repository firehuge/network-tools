"""WireGuard & Overlay Mesh VPN Security Auditor (NIST SP 800-77r1 / CISA ZTMM).

Audits WireGuard (`wg0.conf`), Tailscale ACL/HuJSON, NetBird, Nebula, and VyOS/MikroTik/pfSense WireGuard configs:
- Per-peer PresharedKey (PSK) enabled for post-quantum symmetric resistance on every WireGuard tunnel.
- Least-privilege `AllowedIPs` / ACL peer rules (flags wildcard `0.0.0.0/0` or `::/0` unrestricted mesh routes).
- Ephemeral / short-lived node key rotation & MFA re-authentication policies (no permanent static keys).
- Egress kill-switch & firewall zone isolation (no uninspected split-tunnel bridging into restricted VLANs).
- FIPS 140-3 boundary separation awareness (flags regulated/FIPS enclave workloads requiring CNSA/FIPS IPsec wrapper).
- Handshake, peer-connect & ACL-deny audit telemetry streamed to SIEM.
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

COLS_WIREGUARD_MESH_VPN = (
    ("vendor", "Detected or specified WireGuard / overlay mesh platform"),
    ("mesh_vpn_score", "WireGuard & Overlay Mesh VPN security score (0-100)", "int"),
    ("mesh_vpn_grade", "Overlay Mesh VPN letter grade (A-F)"),
    ("ztmm_mesh_ready", "Whether overlay mesh meets CISA ZTMM & least-privilege baseline", "bool"),
    ("checks", "Per-control PSK, AllowedIPs, key-rotation & isolation check outcomes", "list"),
    ("recommendations", "Prioritized WireGuard / mesh VPN hardening actions", "list"),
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
    if any(k in low for k in ("tailscale", "tagowners", "autogroup:", "acls")):
        return "tailscale_mesh"
    if any(k in low for k in ("netbird", "nebula", "headscale")):
        return "overlay_mesh_ctrl"
    if any(k in low for k in ("set interfaces wireguard", "vyos")):
        return "vyos_wireguard"
    if any(k in low for k in ("/interface wireguard", "mikrotik")):
        return "mikrotik_wireguard"
    if "[interface]" in low and "[peer]" in low:
        return "wireguard_native"
    return "multi_vendor_mesh_vpn"


def audit_wireguard_mesh_vpn(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit WireGuard / overlay mesh VPN configuration against CISA ZTMM & NIST SP 800-77r1."""
    txt = (config_text or "").strip()
    if not txt:
        raise ValueError("Provide non-empty config_text")

    low = txt.lower()
    plat = _detect_vendor(txt, vendor)
    checks: list[dict[str, Any]] = []
    recs: list[str] = []
    score = 100

    # 1. Per-peer PresharedKey (post-quantum symmetric defense)
    has_psk = bool(
        re.search(r"presharedkey\s*=|preshared-key|quantum-resistant|pq-psk|mullvad-pq", low)
    )
    if has_psk:
        checks.append({"control": "peer_preshared_key", "status": "pass", "detail": "Per-peer PresharedKey / PQ symmetric layer configured"})
    else:
        score -= 20
        checks.append({"control": "peer_preshared_key", "status": "fail", "detail": "No per-peer PresharedKey detected on WireGuard peers"})
        recs.append("Configure unique 256-bit `PresharedKey` per peer to add post-quantum symmetric protection over Curve25519 handshakes.")

    # 2. Least-privilege AllowedIPs / ACL scope (no wildcard 0.0.0.0/0 or *:* mesh allow)
    has_wildcard = bool(
        re.search(r"allowedips\s*=\s*[^\n]*(0\.0\.0\.0/0|::/0)|\"dst\"\s*:\s*\[\s*\"\*:\*\"\s*\]", low)
    )
    has_scoped = bool(
        re.search(r"allowedips\s*=\s*\d+\.\d+\.\d+\.\d+/(?:[1-9]|[12]\d|3[0-2])|\"action\"\s*:\s*\"accept\"|tag:", low)
    )
    if has_scoped and not has_wildcard:
        checks.append({"control": "least_privilege_allowed_ips", "status": "pass", "detail": "Scoped AllowedIPs / tag-based ACLs with zero wildcard routes"})
    else:
        score -= 25
        checks.append({"control": "least_privilege_allowed_ips", "status": "fail", "detail": "Wildcard 0.0.0.0/0 or *:* mesh route detected or missing scoped AllowedIPs"})
        recs.append("Restrict peer `AllowedIPs` and mesh ACLs to exact host/subnet CIDRs and ports; eliminate wildcard `0.0.0.0/0` or `*:*` rules.")

    # 3. Key Rotation / Ephemeral Node Expiry & MFA Re-Auth
    has_rotation = bool(
        re.search(r"key-?expiry|key_rotation|reauth|ephemeral|max-key-age|mfa-required|oidc|sso", low)
    )
    if has_rotation:
        checks.append({"control": "key_rotation_and_mfa", "status": "pass", "detail": "Short-lived node key expiry / OIDC MFA re-authentication enforced"})
    else:
        score -= 15
        checks.append({"control": "key_rotation_and_mfa", "status": "fail", "detail": "No key expiry, rotation policy, or OIDC/MFA re-auth detected"})
        recs.append("Enforce periodic WireGuard key rotation (<= 90 days) and IdP/MFA re-authentication for interactive mesh peers.")

    # 4. Egress Kill-Switch & Firewall Zone Isolation
    has_killswitch = bool(
        re.search(r"postup|nftables|iptables|kill-?switch|firewall-zone|default-deny|drop", low)
    )
    if has_killswitch:
        checks.append({"control": "kill_switch_and_zone_isolation", "status": "pass", "detail": "Firewall zone isolation / egress kill-switch controls present"})
    else:
        score -= 15
        checks.append({"control": "kill_switch_and_zone_isolation", "status": "fail", "detail": "No firewall zone isolation or kill-switch rules detected"})
        recs.append("Bind mesh interfaces to dedicated default-deny firewall zones with egress kill-switch rules preventing uninspected split-tunneling.")

    # 5. FIPS 140-3 Boundary Awareness
    has_fips_guard = bool(
        re.search(r"fips-boundary|non-fips-isolated|ipsec-outer|cnsa|enclave-isolation|regulated-deny", low)
    )
    if has_fips_guard:
        checks.append({"control": "fips_boundary_separation", "status": "pass", "detail": "FIPS 140-3 boundary separation / outer-IPsec policy documented"})
    else:
        score -= 15
        checks.append({"control": "fips_boundary_separation", "status": "fail", "detail": "No FIPS 140-3 enclave separation control declared for WireGuard overlay"})
        recs.append("Document FIPS 140-3 boundary isolation (WireGuard uses ChaCha20-Poly1305/BLAKE2s; wrap or isolate from FIPS-mandated enclaves).")

    # 6. Peer Handshake & Flow Telemetry to SIEM
    has_telemetry = bool(
        re.search(r"flow-?log|audit-?log|siem|syslog|handshake-log|network-flow-logs", low)
    )
    if has_telemetry:
        checks.append({"control": "mesh_siem_telemetry", "status": "pass", "detail": "Peer handshake and overlay flow telemetry forwarded to SIEM"})
    else:
        score -= 10
        checks.append({"control": "mesh_siem_telemetry", "status": "fail", "detail": "No peer handshake or overlay flow logging detected"})
        recs.append("Stream WireGuard handshake timestamps, peer identity bindings, and overlay flow logs to central SIEM.")

    score = max(0, min(100, score))
    return {
        "vendor": plat,
        "mesh_vpn_score": score,
        "mesh_vpn_grade": _grade(score),
        "ztmm_mesh_ready": score >= 80 and not has_wildcard,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_wireguard_mesh_vpn_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# WireGuard & Overlay Mesh VPN Security Audit (NIST SP 800-77r1 / CISA ZTMM)",
        "",
        f"- **Platform:** `{res['vendor']}`",
        f"- **Overlay Mesh Score:** **{res['mesh_vpn_score']} / 100 ({res['mesh_vpn_grade']})**",
        f"- **CISA ZTMM Ready:** `{'YES' if res['ztmm_mesh_ready'] else 'NO'}`",
        "",
        "| Control | Status | Detail |",
        "| --- | :---: | --- |",
    ]
    for c in res.get("checks") or []:
        lines.append(f"| `{c['control']}` | {c['status'].upper()} | {c['detail']} |")
    if res.get("recommendations"):
        lines.extend(["", "## Hardening Recommendations", ""])
        for r in res["recommendations"]:
            lines.append(f"- {r}")
    lines.append("")
    return "\n".join(lines)


@router.post("/api/v1/network/wireguard-mesh-vpn/audit")
async def api_wireguard_mesh_vpn_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_wireguard_mesh_vpn(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/wireguard-mesh-vpn/audit.md")
async def ui_wireguard_mesh_vpn_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_wireguard_mesh_vpn(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported WireGuard & Overlay Mesh VPN Audit ({res['mesh_vpn_score']}/100)")
    return Response(
        render_wireguard_mesh_vpn_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-wireguard-mesh-vpn-audit.md"'},
    )
