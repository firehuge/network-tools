"""Enterprise DDI (Infoblox / BlueCat / EfficientIP) Grid HA & Split-Horizon Auditor.

Evaluates core enterprise DDI grids for encrypted Grid-Master HA replication
with tested GM-candidate promotion, strict split-horizon internal/external DNS
isolation preventing private AD/RFC1918 zone leakage, DHCP failover peering +
rogue-lease detection, RBAC + TSIG-authenticated zone updates, and SIEM
AXFR-attempt/DHCP-exhaustion alerting.
Aligned with NIST SP 800-81-2 Secure DNS & DISA DNS/DHCP STIG.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_DDI_GRID = [
    ("ddi_grid_domain", "Enterprise DDI (DNS / DHCP / IPAM) core infrastructure grid", "text"),
    ("ddi_platform_stack", "DDI Stack (Infoblox NIOS Grid, BlueCat Integrity, EfficientIP SOLIDserver)", "text"),
    ("grid_master_ha_encrypted_tested", "Encrypted Grid-Master HA pair & geo-redundant GM-candidate promotion verified", "bool"),
    ("split_horizon_no_internal_leak", "Strict split-horizon DNS isolates internal AD/RFC1918 zones from public resolvers", "bool"),
    ("dhcp_failover_rogue_lease_guard", "DHCP HA failover pairs active with >20% scope headroom & rogue-DHCP detection", "bool"),
    ("tsig_auth_axfr_rbac_approval", "AXFR/IXFR restricted to TSIG-authenticated secondaries; DNS edits require RBAC ticket", "bool"),
    ("axfr_dhcp_exhaustion_siem", "Unauthorized AXFR attempts, DHCP pool exhaustion & zone-edit audits alert SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified enterprise DDI Grid HA, split-horizon & DHCP integrity findings", "text"),
]

_DEMO_DDI = [
    {
        "ddi_grid_domain": "prod-infoblox-nios-gm-ha-split-horizon",
        "ddi_platform_stack": "Infoblox NIOS HA + Geo GM-Candidate (Split-Horizon + TSIG AXFR + DHCP Failover)",
        "grid_master_ha_encrypted_tested": True,
        "split_horizon_no_internal_leak": True,
        "dhcp_failover_rogue_lease_guard": True,
        "tsig_auth_axfr_rbac_approval": True,
        "axfr_dhcp_exhaustion_siem": True,
    },
    {
        "ddi_grid_domain": "legacy-single-dns-open-axfr-leaking",
        "ddi_platform_stack": "Standalone BIND/DHCP (Open AXFR / Internal Zones Public / Single Server / No TSIG)",
        "grid_master_ha_encrypted_tested": False,
        "split_horizon_no_internal_leak": False,
        "dhcp_failover_rogue_lease_guard": False,
        "tsig_auth_axfr_rbac_approval": False,
        "axfr_dhcp_exhaustion_siem": False,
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


def audit_ddi_infoblox_bluecat_grid_ha(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_DDI
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("tsig_auth_axfr_rbac_approval", False):
            risk += 30
            notes.append("Open or unauthenticated AXFR zone transfers leak the entire enterprise hostname & IP blueprint")
        if not item.get("split_horizon_no_internal_leak", False):
            risk += 25
            notes.append("Missing split-horizon exposes internal Active Directory SRV records & private topology publicly")
        if not item.get("grid_master_ha_encrypted_tested", False):
            risk += 20
            notes.append("Single-node DDI master without tested failover risks company-wide DNS/DHCP collapse on failure")
        if not item.get("dhcp_failover_rogue_lease_guard", False):
            risk += 15
            notes.append("Unmonitored DHCP scopes without failover risk lease-starvation DoS & rogue gateway injection")
        if not item.get("axfr_dhcp_exhaustion_siem", False):
            risk += 10
            notes.append("Unauthorized AXFR probes and DHCP pool exhaustion alerts not forwarded to SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "ddi_grid_domain": str(item.get("ddi_grid_domain", "unknown")),
            "ddi_platform_stack": str(item.get("ddi_platform_stack", "unknown")),
            "grid_master_ha_encrypted_tested": bool(item.get("grid_master_ha_encrypted_tested", False)),
            "split_horizon_no_internal_leak": bool(item.get("split_horizon_no_internal_leak", False)),
            "dhcp_failover_rogue_lease_guard": bool(item.get("dhcp_failover_rogue_lease_guard", False)),
            "tsig_auth_axfr_rbac_approval": bool(item.get("tsig_auth_axfr_rbac_approval", False)),
            "axfr_dhcp_exhaustion_siem": bool(item.get("axfr_dhcp_exhaustion_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_dns_dhcp_ipam_ddi_infoblox_bluecat_ha_integrity_auditor",
        "standards": ["NIST SP 800-81-2 Secure DNS", "DISA DNS/DHCP STIG"],
        "total_grids": len(results),
        "critical_grids": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise DDI (Infoblox / BlueCat / EfficientIP) Grid HA & Split-Horizon Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **DDI Grids Audited:** {report['total_grids']} ({report['critical_grids']} critical)",
        "",
        "| DDI Grid | Stack | GM HA | Split-Hz | DHCP HA | TSIG/AXFR | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['ddi_grid_domain']} | {r['ddi_platform_stack']} | "
            f"{'Yes' if r['grid_master_ha_encrypted_tested'] else 'No'} | "
            f"{'Yes' if r['split_horizon_no_internal_leak'] else 'No'} | "
            f"{'Yes' if r['dhcp_failover_rogue_lease_guard'] else 'No'} | "
            f"{'Yes' if r['tsig_auth_axfr_rbac_approval'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ddi-infoblox-bluecat-grid-ha-sec/audit")
async def api_audit_ddi_grid(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_ddi_infoblox_bluecat_grid_ha(body.get("items"))


@router.post("/network/ddi-infoblox-bluecat-grid-ha-sec.md", response_class=PlainTextResponse)
async def md_audit_ddi_grid(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_ddi_infoblox_bluecat_grid_ha(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
