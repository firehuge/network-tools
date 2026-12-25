"""Enterprise Network Deception, Honeypot Canary & Lateral-Movement Trap Auditor.

Evaluates deception fabrics (Thinkst Canary, Zscaler Deception, SentinelOne
Singularity Identity, Illusive) for decoy subnet/host coverage across DC/DMZ/OT,
strict firewall containment blocking decoy-to-prod pivoting, high-fidelity SOAR
auto-quarantine hooks, decoy service realism, and P1 SIEM canary-trip alerts.
Aligned with MITRE Engage, MITRE D3FEND Deception, and NIST SP 800-53 SC-26.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_DECEPTION = [
    ("deception_zone", "Enterprise deception fabric zone or decoy subnet cohort", "text"),
    ("deception_platform", "Deception Stack (Thinkst Canary, Zscaler Deception, SentinelOne, OpenCanary)", "text"),
    ("decoy_coverage_dc_dmz_ot", "High-interaction decoy canaries deployed across prod DC, DMZ & OT VLANs", "bool"),
    ("strict_decoy_egress_containment", "Firewall strictly blocks outbound connections from decoys into prod subnets", "bool"),
    ("soar_auto_quarantine_wired", "Canary trip events trigger automated EDR/NAC host-containment playbooks", "bool"),
    ("decoy_personas_refreshed_90d", "Decoy OS banners, SMB/SSH/AD lures & canary tokens refreshed within 90 days", "bool"),
    ("p1_canary_trips_siem_paged", "Every canary port-scan, credential lure or SMB trip pages SOC P1 via SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified network deception & honeypot canary findings", "text"),
]

_DEMO_DECEPTION = [
    {
        "deception_zone": "prod-dc-dmz-thinkst-canary-mesh",
        "deception_platform": "Thinkst Canary Fleet (DC/DMZ/OT Decoys + SOAR Auto-Quarantine)",
        "decoy_coverage_dc_dmz_ot": True,
        "strict_decoy_egress_containment": True,
        "soar_auto_quarantine_wired": True,
        "decoy_personas_refreshed_90d": True,
        "p1_canary_trips_siem_paged": True,
    },
    {
        "deception_zone": "uncontained-lab-honeypot-no-alerts",
        "deception_platform": "Self-Hosted Honeypot (Outbound Prod Allowed / Unmonitored Logs)",
        "decoy_coverage_dc_dmz_ot": False,
        "strict_decoy_egress_containment": False,
        "soar_auto_quarantine_wired": False,
        "decoy_personas_refreshed_90d": False,
        "p1_canary_trips_siem_paged": False,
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


def audit_deception_honeypot_canaries(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_DECEPTION
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("strict_decoy_egress_containment", False):
            risk += 30
            notes.append("Uncontained honeypot/decoy can be abused as an attacker pivot into production")
        if not item.get("decoy_coverage_dc_dmz_ot", False):
            risk += 25
            notes.append("Critical DC, DMZ or OT subnets lack lateral-movement canary traps")
        if not item.get("p1_canary_trips_siem_paged", False):
            risk += 20
            notes.append("Canary intrusion trips do not page SOC P1 via SIEM (wasted early warning)")
        if not item.get("soar_auto_quarantine_wired", False):
            risk += 15
            notes.append("No SOAR/NAC automated containment playbook linked to high-fidelity canary trips")
        if not item.get("decoy_personas_refreshed_90d", False):
            risk += 10
            notes.append("Stale decoy personas make honeypots easily fingerprinted by red teams")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "deception_zone": str(item.get("deception_zone", "unknown")),
            "deception_platform": str(item.get("deception_platform", "unknown")),
            "decoy_coverage_dc_dmz_ot": bool(item.get("decoy_coverage_dc_dmz_ot", False)),
            "strict_decoy_egress_containment": bool(item.get("strict_decoy_egress_containment", False)),
            "soar_auto_quarantine_wired": bool(item.get("soar_auto_quarantine_wired", False)),
            "decoy_personas_refreshed_90d": bool(item.get("decoy_personas_refreshed_90d", False)),
            "p1_canary_trips_siem_paged": bool(item.get("p1_canary_trips_siem_paged", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_network_honeypot_deception_canary_lateral_trap_auditor",
        "standards": ["MITRE Engage / D3FEND Deception", "NIST SP 800-53 SC-26"],
        "total_zones": len(results),
        "critical_zones": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Network Deception, Honeypot Canary & Lateral-Movement Trap Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Deception Zones Audited:** {report['total_zones']} ({report['critical_zones']} critical)",
        "",
        "| Deception Zone | Platform | DC/DMZ/OT | Contained | SOAR Hook | P1 SIEM | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['deception_zone']} | {r['deception_platform']} | "
            f"{'Yes' if r['decoy_coverage_dc_dmz_ot'] else 'No'} | "
            f"{'Yes' if r['strict_decoy_egress_containment'] else 'No'} | "
            f"{'Yes' if r['soar_auto_quarantine_wired'] else 'No'} | "
            f"{'Yes' if r['p1_canary_trips_siem_paged'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/deception-honeypot-canary-traps/audit")
async def api_audit_deception(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_deception_honeypot_canaries(body.get("items"))


@router.post("/network/deception-honeypot-canary-traps.md", response_class=PlainTextResponse)
async def md_audit_deception(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_deception_honeypot_canaries(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
