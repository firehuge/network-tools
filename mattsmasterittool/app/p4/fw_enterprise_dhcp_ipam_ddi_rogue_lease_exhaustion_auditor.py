"""Enterprise DDI / IPAM & DHCP Failover, Rogue-Lease & Scope-Exhaustion Auditor.

Evaluates enterprise DDI/IPAM fleets (Infoblox NIOS, BlueCat, EfficientIP,
Windows DHCP Failover) for active-active HA with >=20% scope headroom, DHCP
starvation/MAC-spoof rate-limiting, authoritative IPAM-to-DNS-to-CMDB sync,
rogue-DHCP detection, and SIEM DDI alerting.
Aligned with NIST SP 800-53 CM-8 / SC-5 and CIS Controls v8 (1.1 / 12.2).
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_DDI_IPAM = [
    ("ddi_grid", "Enterprise DDI / IPAM / DHCP grid or site cluster name", "text"),
    ("ddi_platform", "Platform (Infoblox NIOS Grid, BlueCat, EfficientIP, Windows DHCP HA)", "text"),
    ("dhcp_ha_20pct_headroom", "Active-active DHCP failover healthy with >=20% free lease headroom per scope", "bool"),
    ("starvation_mac_rate_limited", "DHCP lease-starvation & rapid MAC-spoof discovery floods rate-limited", "bool"),
    ("ipam_dns_cmdb_synced", "Authoritative IPAM subnets, DNS PTR/A records and CMDB owners auto-synced", "bool"),
    ("rogue_dhcp_alerts_active", "Rogue-DHCP server offers detected via switch snooping / NAC probes", "bool"),
    ("ddi_leases_exhaust_siem", "DHCP lease attribution (IP-to-MAC-to-host) & >80% scope alerts sent to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified DDI / IPAM & DHCP resilience/security findings", "text"),
]

_DEMO_DDI = [
    {
        "ddi_grid": "corp-global-infoblox-nios-grid",
        "ddi_platform": "Infoblox NIOS HA Grid + NetBox CMDB Sync",
        "dhcp_ha_20pct_headroom": True,
        "starvation_mac_rate_limited": True,
        "ipam_dns_cmdb_synced": True,
        "rogue_dhcp_alerts_active": True,
        "ddi_leases_exhaust_siem": True,
    },
    {
        "ddi_grid": "branch-single-dhcp-97pct-full",
        "ddi_platform": "Single Standalone DHCP Server + Spreadsheet IPAM",
        "dhcp_ha_20pct_headroom": False,
        "starvation_mac_rate_limited": False,
        "ipam_dns_cmdb_synced": False,
        "rogue_dhcp_alerts_active": False,
        "ddi_leases_exhaust_siem": False,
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


def audit_ddi_ipam_dhcp_resilience(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_DDI
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("dhcp_ha_20pct_headroom", False):
            risk += 25
            notes.append("Single-node DHCP or scope >80% full risks site-wide IP exhaustion outage")
        if not item.get("rogue_dhcp_alerts_active", False):
            risk += 25
            notes.append("No rogue-DHCP detection (attacker can hand out malicious default gateway/DNS)")
        if not item.get("starvation_mac_rate_limited", False):
            risk += 20
            notes.append("Missing DHCP starvation / MAC-flood rate limiting on access ports/servers")
        if not item.get("ipam_dns_cmdb_synced", False):
            risk += 15
            notes.append("IPAM/DNS/CMDB out of sync (shadow subnets and unattributed hosts)")
        if not item.get("ddi_leases_exhaust_siem", False):
            risk += 15
            notes.append("DHCP IP-to-MAC lease attribution not streamed to SIEM for IR forensics")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "ddi_grid": str(item.get("ddi_grid", "unknown")),
            "ddi_platform": str(item.get("ddi_platform", "unknown")),
            "dhcp_ha_20pct_headroom": bool(item.get("dhcp_ha_20pct_headroom", False)),
            "starvation_mac_rate_limited": bool(item.get("starvation_mac_rate_limited", False)),
            "ipam_dns_cmdb_synced": bool(item.get("ipam_dns_cmdb_synced", False)),
            "rogue_dhcp_alerts_active": bool(item.get("rogue_dhcp_alerts_active", False)),
            "ddi_leases_exhaust_siem": bool(item.get("ddi_leases_exhaust_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_dhcp_ipam_ddi_rogue_lease_exhaustion_auditor",
        "standards": ["NIST SP 800-53 CM-8/SC-5", "CIS Controls v8 (1.1, 12.2)"],
        "total_grids": len(results),
        "critical_grids": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise DDI / IPAM & DHCP Failover, Rogue-Lease & Exhaustion Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **DDI Grids Audited:** {report['total_grids']} ({report['critical_grids']} critical)",
        "",
        "| DDI Grid | Platform | HA >=20% | Starve Guard | IPAM Sync | Rogue Guard | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['ddi_grid']} | {r['ddi_platform']} | "
            f"{'Yes' if r['dhcp_ha_20pct_headroom'] else 'No'} | "
            f"{'Yes' if r['starvation_mac_rate_limited'] else 'No'} | "
            f"{'Yes' if r['ipam_dns_cmdb_synced'] else 'No'} | "
            f"{'Yes' if r['rogue_dhcp_alerts_active'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ddi-ipam-dhcp-failover-rogue-guard/audit")
async def api_audit_ddi_ipam(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_ddi_ipam_dhcp_resilience(body.get("items"))


@router.post("/network/ddi-ipam-dhcp-failover-rogue-guard.md", response_class=PlainTextResponse)
async def md_audit_ddi_ipam(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_ddi_ipam_dhcp_resilience(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
