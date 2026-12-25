"""Enterprise DDI (DHCP / DNS / IPAM) Scope Exhaustion, Failover HA & Rogue-Lease Auditor.

Evaluates DDI platforms (Infoblox NIOS, BlueCat, Windows DHCP HA, Men&Mice) for
active-active/hot-standby DHCP failover, scope utilization <80%, authenticated
Secure Dynamic DNS (TSIG/GSS-TSIG) updates only, automated IPAM conflict/rogue-
MAC sync to CMDB/NAC, and SIEM scope-exhaustion/rogue-DHCP alerting.
Aligned with NIST SP 800-53 CP-10 / CM-8 & Enterprise DDI Best Practices.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_DDI_IPAM = [
    ("ddi_grid_cluster", "Enterprise DDI (DHCP/DNS/IPAM) grid or regional scope cluster", "text"),
    ("ddi_platform", "DDI Stack (Infoblox NIOS Grid, BlueCat Integrity, Windows DHCP HA)", "text"),
    ("dhcp_failover_ha_active", "All campus and branch DHCP scopes protected by redundant failover HA pairs", "bool"),
    ("all_scopes_under_80pct_util", "Zero active DHCP scopes exceed 80% lease utilization (preventing exhaustion outages)", "bool"),
    ("secure_ddns_tsig_only", "Dynamic DNS updates strictly authenticated via TSIG/GSS-TSIG (zero unsecured DDNS)", "bool"),
    ("ipam_rogue_mac_conflict_synced", "IPAM tracks IP conflicts and unmanaged MAC leases with automated CMDB/NAC sync", "bool"),
    ("exhaustion_rogue_dhcp_siem", "DHCP scope exhaustion (>80%), failover breaks and rogue-DHCP servers alert SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified DDI (DHCP/DNS/IPAM) failover, exhaustion & rogue-lease findings", "text"),
]

_DEMO_DDI = [
    {
        "ddi_grid_cluster": "prod-infoblox-ddi-ha-grid-01",
        "ddi_platform": "Infoblox NIOS Grid HA (GSS-TSIG DDNS + Max 62% Scope Util + NAC Sync)",
        "dhcp_failover_ha_active": True,
        "all_scopes_under_80pct_util": True,
        "secure_ddns_tsig_only": True,
        "ipam_rogue_mac_conflict_synced": True,
        "exhaustion_rogue_dhcp_siem": True,
    },
    {
        "ddi_grid_cluster": "branch-single-dhcp-94pct-open-ddns",
        "ddi_platform": "Single Standalone DHCP (94% Exhausted / Unsecured DDNS / Spreadsheet IPAM)",
        "dhcp_failover_ha_active": False,
        "all_scopes_under_80pct_util": False,
        "secure_ddns_tsig_only": False,
        "ipam_rogue_mac_conflict_synced": False,
        "exhaustion_rogue_dhcp_siem": False,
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


def audit_ddi_dhcp_ipam_failover(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_DDI
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("secure_ddns_tsig_only", False):
            risk += 30
            notes.append("Unauthenticated Dynamic DNS allows any LAN host to hijack internal DNS records")
        if not item.get("all_scopes_under_80pct_util", False):
            risk += 25
            notes.append("DHCP scopes >80% utilization risk imminent Wi-Fi/campus IP-exhaustion outages")
        if not item.get("dhcp_failover_ha_active", False):
            risk += 20
            notes.append("Single non-redundant DHCP server creates single point of failure for client onboarding")
        if not item.get("ipam_rogue_mac_conflict_synced", False):
            risk += 15
            notes.append("Manual spreadsheet IPAM misses rogue devices and causes duplicate-IP outages")
        if not item.get("exhaustion_rogue_dhcp_siem", False):
            risk += 10
            notes.append("DHCP exhaustion and rogue-server alerts not forwarded to NOC/SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "ddi_grid_cluster": str(item.get("ddi_grid_cluster", "unknown")),
            "ddi_platform": str(item.get("ddi_platform", "unknown")),
            "dhcp_failover_ha_active": bool(item.get("dhcp_failover_ha_active", False)),
            "all_scopes_under_80pct_util": bool(item.get("all_scopes_under_80pct_util", False)),
            "secure_ddns_tsig_only": bool(item.get("secure_ddns_tsig_only", False)),
            "ipam_rogue_mac_conflict_synced": bool(item.get("ipam_rogue_mac_conflict_synced", False)),
            "exhaustion_rogue_dhcp_siem": bool(item.get("exhaustion_rogue_dhcp_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_network_dhcp_ipam_dns_ddi_rogue_lease_exhaustion_auditor",
        "standards": ["NIST SP 800-53 CP-10/CM-8", "Enterprise DDI Security Best Practices"],
        "total_clusters": len(results),
        "critical_clusters": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise DDI (DHCP / DNS / IPAM) Scope Exhaustion, Failover HA & Rogue-Lease Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **DDI Clusters Audited:** {report['total_clusters']} ({report['critical_clusters']} critical)",
        "",
        "| DDI Cluster | Platform | DHCP HA | <80% Scope | TSIG DDNS | IPAM Sync | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['ddi_grid_cluster']} | {r['ddi_platform']} | "
            f"{'Yes' if r['dhcp_failover_ha_active'] else 'No'} | "
            f"{'Yes' if r['all_scopes_under_80pct_util'] else 'No'} | "
            f"{'Yes' if r['secure_ddns_tsig_only'] else 'No'} | "
            f"{'Yes' if r['ipam_rogue_mac_conflict_synced'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ddi-dhcp-ipam-failover-rogue-lease/audit")
async def api_audit_ddi_ipam(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_ddi_dhcp_ipam_failover(body.get("items"))


@router.post("/network/ddi-dhcp-ipam-failover-rogue-lease.md", response_class=PlainTextResponse)
async def md_audit_ddi_ipam(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_ddi_dhcp_ipam_failover(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
