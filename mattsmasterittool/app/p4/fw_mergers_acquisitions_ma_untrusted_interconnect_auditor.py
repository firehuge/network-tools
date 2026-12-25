"""M&A / Divestiture Untrusted Network Interconnect & Quarantine DMZ Auditor.

Evaluates merger, acquisition, and divestiture network bridges for dedicated
quarantine VRF/DMZ termination, zero transitive AD/RFC 1918 flat routing,
full NAT+IPS+DLP inspection on bridged apps, time-boxed rule sunset TTLs,
and continuous NDR monitoring.
Aligned with NIST SP 800-53 SC-7 and CISA M&A Cybersecurity Guidance.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_MNA_QUAR = [
    ("interconnect_name", "M&A or divestiture network interconnect name", "text"),
    ("entity_stage", "Stage (Day-1 Quarantine, Integration Bridge, Divestiture TSA)", "text"),
    ("quarantine_vrf_dmz", "Acquired WAN/VPN terminates in dedicated M&A Quarantine VRF/DMZ", "bool"),
    ("zero_flat_ad_rfc1918", "Zero transitive AD trust or flat RFC 1918 routing into parent LAN", "bool"),
    ("nat_ips_dlp_inspected", "Every bridged app flow enforces NAT, IPS, AV and DLP inspection", "bool"),
    ("sunset_ttl_tagged", "Temporary interconnect firewall rules carry strict expiration TTLs", "bool"),
    ("ndr_bridge_monitored", "Dedicated NDR/SIEM sensor monitors all M&A bridge traffic", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified M&A interconnect quarantine findings", "text"),
]

_DEMO_MNA = [
    {
        "interconnect_name": "mna-subco-alpha-quarantine-dmz",
        "entity_stage": "Day-1 Quarantine DMZ",
        "quarantine_vrf_dmz": True,
        "zero_flat_ad_rfc1918": True,
        "nat_ips_dlp_inspected": True,
        "sunset_ttl_tagged": True,
        "ndr_bridge_monitored": True,
    },
    {
        "interconnect_name": "mna-legacy-flat-ipsec-bridge",
        "entity_stage": "Unfiltered Site-to-Site VPN",
        "quarantine_vrf_dmz": False,
        "zero_flat_ad_rfc1918": False,
        "nat_ips_dlp_inspected": False,
        "sunset_ttl_tagged": False,
        "ndr_bridge_monitored": False,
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


def audit_ma_interconnect_quarantine(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_MNA
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("quarantine_vrf_dmz", False):
            risk += 25
            notes.append("Acquired network terminates directly into parent WAN without Quarantine VRF")
        if not item.get("zero_flat_ad_rfc1918", False):
            risk += 25
            notes.append("Flat RFC 1918 routing or transitive AD trust exposes parent network")
        if not item.get("nat_ips_dlp_inspected", False):
            risk += 20
            notes.append("Bridged M&A flows bypass IPS/AV/DLP threat inspection")
        if not item.get("sunset_ttl_tagged", False):
            risk += 15
            notes.append("Temporary M&A/TSA firewall rules lack mandatory expiration TTL")
        if not item.get("ndr_bridge_monitored", False):
            risk += 15
            notes.append("M&A interconnect lacks dedicated NDR/SIEM traffic monitoring")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "interconnect_name": str(item.get("interconnect_name", "unknown")),
            "entity_stage": str(item.get("entity_stage", "unknown")),
            "quarantine_vrf_dmz": bool(item.get("quarantine_vrf_dmz", False)),
            "zero_flat_ad_rfc1918": bool(item.get("zero_flat_ad_rfc1918", False)),
            "nat_ips_dlp_inspected": bool(item.get("nat_ips_dlp_inspected", False)),
            "sunset_ttl_tagged": bool(item.get("sunset_ttl_tagged", False)),
            "ndr_bridge_monitored": bool(item.get("ndr_bridge_monitored", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_mergers_acquisitions_ma_untrusted_interconnect_auditor",
        "standards": ["NIST SP 800-53 SC-7", "CISA M&A Cybersecurity Guidance"],
        "total_interconnects": len(results),
        "critical_interconnects": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# M&A / Divestiture Untrusted Network Interconnect & Quarantine Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Interconnects Audited:** {report['total_interconnects']} ({report['critical_interconnects']} critical)",
        "",
        "| Interconnect | Stage | Quar VRF | No Flat AD | IPS/DLP | TTL Tag | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['interconnect_name']} | {r['entity_stage']} | "
            f"{'Yes' if r['quarantine_vrf_dmz'] else 'No'} | "
            f"{'Yes' if r['zero_flat_ad_rfc1918'] else 'No'} | "
            f"{'Yes' if r['nat_ips_dlp_inspected'] else 'No'} | "
            f"{'Yes' if r['sunset_ttl_tagged'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ma-untrusted-interconnect-quarantine/audit")
async def api_audit_mna_quar(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_ma_interconnect_quarantine(body.get("items"))


@router.post("/network/ma-untrusted-interconnect-quarantine.md", response_class=PlainTextResponse)
async def md_audit_mna_quar(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_ma_interconnect_quarantine(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
