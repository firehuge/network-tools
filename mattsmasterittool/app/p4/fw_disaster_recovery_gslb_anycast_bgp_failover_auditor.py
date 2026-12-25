"""Enterprise DR Failover (GSLB, Anycast DNS & Multi-Region BGP) Auditor.

Evaluates network disaster-recovery architectures for multi-provider GSLB
sub-60s failover probes, RPKI-signed DR BGP prefix readiness, primary-to-DR
firewall policy parity, zero single-DC NAT dependencies, and quarterly
automated failover drill evidence.
Aligned with ISO 22301, NIST SP 800-53 CP-10, and FFIEC BCM.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_DR_GSLB = [
    ("dr_site_pair", "Primary-to-DR network site pair name", "text"),
    ("failover_plane", "Plane (F5 GTM/DNS, Route53/Cloudflare GSLB, Anycast BGP)", "text"),
    ("gslb_sub60s_health_probes", "Multi-region GSLB health probes with <=60s TTL failover active", "bool"),
    ("dr_bgp_rpki_ready", "DR site BGP prefixes RPKI-signed and verified with transit ISPs", "bool"),
    ("fw_policy_parity_synced", "Primary and DR firewall/NAT policies automatically synced", "bool"),
    ("zero_single_dc_nat_spof", "Zero hard-coded single-DC public NAT/egress IP SPOFs", "bool"),
    ("quarterly_failover_tested", "Live or automated network failover drill verified within 90 days", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Resilience grade (A-F)", "text"),
    ("findings", "Identified DR GSLB/BGP failover findings", "text"),
]

_DEMO_DR_GSLB = [
    {
        "dr_site_pair": "dc-west-to-dc-east-active-active",
        "failover_plane": "F5 BIG-IP DNS + Anycast BGP",
        "gslb_sub60s_health_probes": True,
        "dr_bgp_rpki_ready": True,
        "fw_policy_parity_synced": True,
        "zero_single_dc_nat_spof": True,
        "quarterly_failover_tested": True,
    },
    {
        "dr_site_pair": "legacy-cold-standby-manual-dns",
        "failover_plane": "Manual DNS A-Record Cutover",
        "gslb_sub60s_health_probes": False,
        "dr_bgp_rpki_ready": False,
        "fw_policy_parity_synced": False,
        "zero_single_dc_nat_spof": False,
        "quarterly_failover_tested": False,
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


def audit_dr_gslb_bgp_failover(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_DR_GSLB
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("gslb_sub60s_health_probes", False):
            risk += 25
            notes.append("Missing automated GSLB health probes or TTL > 60s delays failover")
        if not item.get("dr_bgp_rpki_ready", False):
            risk += 20
            notes.append("DR BGP prefixes lack valid RPKI ROAs or upstream transit verification")
        if not item.get("fw_policy_parity_synced", False):
            risk += 20
            notes.append("DR firewall ruleset drifted from primary production site")
        if not item.get("zero_single_dc_nat_spof", False):
            risk += 15
            notes.append("Partner allowlists tied to single-DC NAT egress IP SPOF")
        if not item.get("quarterly_failover_tested", False):
            risk += 20
            notes.append("No verified network DR failover test recorded within 90 days")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "dr_site_pair": str(item.get("dr_site_pair", "unknown")),
            "failover_plane": str(item.get("failover_plane", "unknown")),
            "gslb_sub60s_health_probes": bool(item.get("gslb_sub60s_health_probes", False)),
            "dr_bgp_rpki_ready": bool(item.get("dr_bgp_rpki_ready", False)),
            "fw_policy_parity_synced": bool(item.get("fw_policy_parity_synced", False)),
            "zero_single_dc_nat_spof": bool(item.get("zero_single_dc_nat_spof", False)),
            "quarterly_failover_tested": bool(item.get("quarterly_failover_tested", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_disaster_recovery_gslb_anycast_bgp_failover_auditor",
        "standards": ["ISO 22301", "NIST SP 800-53 CP-10", "FFIEC BCM"],
        "total_pairs": len(results),
        "critical_pairs": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise DR Failover (GSLB, Anycast DNS & BGP) Resilience Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **DR Site Pairs Audited:** {report['total_pairs']} ({report['critical_pairs']} critical)",
        "",
        "| Site Pair | Plane | GSLB <=60s | RPKI BGP | FW Sync | 90d Drill | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['dr_site_pair']} | {r['failover_plane']} | "
            f"{'Yes' if r['gslb_sub60s_health_probes'] else 'No'} | "
            f"{'Yes' if r['dr_bgp_rpki_ready'] else 'No'} | "
            f"{'Yes' if r['fw_policy_parity_synced'] else 'No'} | "
            f"{'Yes' if r['quarterly_failover_tested'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/dr-gslb-anycast-bgp-failover/audit")
async def api_audit_dr_gslb(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_dr_gslb_bgp_failover(body.get("items"))


@router.post("/network/dr-gslb-anycast-bgp-failover.md", response_class=PlainTextResponse)
async def md_audit_dr_gslb(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_dr_gslb_bgp_failover(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
