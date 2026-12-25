"""Multi-Site IPsec/WireGuard VPN Mesh & HA Failover Resilience Auditor.

Audits enterprise site-to-site VPN tunnel fleets and HA firewall pairs against
NIST SP 800-77r1, NIST CP-10, and FedRAMP SC-8 for:
- Single-point-of-failure (SPOF) non-redundant tunnels
- Missing DPD (Dead-Peer Detection) or BFD sub-second failover
- Legacy IKEv1 or weak DH/PFS groups (< group 14 / 19 / 20)
- Untested failover (> 90 days since last DR failover drill)
- Down or degraded tunnel health.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_VPN_HA_RESILIENCE = [
    ("tunnels_evaluated", "Total site-to-site VPN tunnels evaluated", "int"),
    ("resilience_score", "VPN mesh & HA failover resilience score (0-100)", "int"),
    ("spof_tunnels", "Single-point-of-failure tunnels lacking dual-ISP/HA peer redundancy", "int"),
    ("legacy_crypto_tunnels", "Tunnels using IKEv1 or weak PFS/DH groups", "int"),
    ("untested_failover_tunnels", "Tunnels with >90 days since last failover test", "int"),
    ("mesh_resilient", "True when resilience_score >= 85 and zero down/SPOF criticals", "bool"),
]


def audit_vpn_mesh_ha_failover(tunnels: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = list(tunnels or [])
    findings: list[dict[str, Any]] = []
    spof = 0
    legacy = 0
    untested = 0
    down_count = 0
    penalties = 0

    for t in items:
        name = str(t.get("name", "unnamed-tunnel"))
        peer = str(t.get("peer", "192.0.2.1"))
        redundancy = str(t.get("redundancy_mode", "single")).lower()
        ike_ver = str(t.get("ike_version", "ikev2")).lower()
        dpd = bool(t.get("dpd_enabled", False))
        pfs = int(t.get("pfs_group", 20))
        failover_days = int(t.get("failover_tested_days", 180))
        status = str(t.get("status", "up")).lower()

        issues: list[str] = []
        sev = "low"

        if status not in ("up", "active", "established"):
            down_count += 1
            penalties += 30
            sev = "critical"
            issues.append(f"Tunnel state is '{status}' (not established)")

        if redundancy in ("single", "none", "standalone"):
            spof += 1
            penalties += 20
            if sev != "critical":
                sev = "high"
            issues.append("Single-point-of-failure (no active/standby or dual-ISP BGP ECMP peer)")

        if "1" in ike_ver and "2" not in ike_ver:
            legacy += 1
            penalties += 25
            sev = "critical"
            issues.append("Legacy IKEv1 configured (migrate to IKEv2 / RFC 7296)")
        elif pfs < 14:
            legacy += 1
            penalties += 15
            if sev == "low":
                sev = "high"
            issues.append(f"Weak PFS DH group {pfs} (require group 19/20/21)")

        if not dpd:
            penalties += 10
            if sev == "low":
                sev = "medium"
            issues.append("DPD/BFD dead-peer detection disabled")

        if failover_days > 90:
            untested += 1
            penalties += 10
            if sev == "low":
                sev = "medium"
            issues.append(f"Failover drill stale ({failover_days}d since last test, >90d SLA)")

        if issues:
            findings.append({
                "tunnel": name,
                "peer": peer,
                "severity": sev,
                "issues": issues,
            })

    score = max(0, 100 - min(100, penalties)) if items else 100
    return {
        "tunnels_evaluated": len(items),
        "resilience_score": score,
        "spof_tunnels": spof,
        "legacy_crypto_tunnels": legacy,
        "untested_failover_tunnels": untested,
        "down_tunnels": down_count,
        "mesh_resilient": score >= 85 and down_count == 0 and spof == 0,
        "findings": findings,
    }


def render_vpn_ha_resilience_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Multi-Site VPN Mesh & HA Failover Resilience Audit",
        f"- **Tunnels Evaluated:** `{res['tunnels_evaluated']}` | **Resilience Score:** `{res['resilience_score']}/100` (Resilient: `{res['mesh_resilient']}`)",
        f"- **SPOF Tunnels:** `{res['spof_tunnels']}` | **Legacy Crypto:** `{res['legacy_crypto_tunnels']}` | **Untested >90d:** `{res['untested_failover_tunnels']}`",
        "",
    ]
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] `{f['tunnel']}`** (peer `{f['peer']}`): {'; '.join(f['issues'])}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/vpn-mesh-ha-failover/audit")
async def api_audit_vpn_ha(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_vpn_mesh_ha_failover(body.get("tunnels"))
    return JSONResponse(res)


@router.post("/network/vpn-mesh-ha-failover/audit.md")
async def ui_audit_vpn_ha_md(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_vpn_mesh_ha_failover(body.get("tunnels"))
    return PlainTextResponse(render_vpn_ha_resilience_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
