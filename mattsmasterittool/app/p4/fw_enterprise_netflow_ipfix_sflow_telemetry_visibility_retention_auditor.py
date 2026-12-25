"""Enterprise NetFlow v9 / IPFIX / sFlow / VPC Flow-Log Visibility & Retention Auditor.

Evaluates flow-telemetry fabrics (Kentik, Cisco SNA, Plixer, Elastiflow, AWS/
Azure/GCP VPC Flow Logs) for 100% north-south + east-west core/cloud/WAN
coverage, authenticated/isolated collector transport, >=90-day forensic retention,
automated C2-beacon & lateral-scan baselines, and SIEM collector-drop alerts.
Aligned with NIST SP 800-53 AU-12 / SI-4 & CISA OMB M-21-31 Logging Maturity.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_FLOW_VIS = [
    ("flow_telemetry_domain", "Enterprise NetFlow / IPFIX / VPC Flow-Log telemetry domain", "text"),
    ("collector_platform", "Flow Collector Stack (Kentik, Cisco SNA, Plixer Scrutinizer, VPC Flow Logs)", "text"),
    ("full_ns_ew_cloud_coverage", "100% of perimeter firewalls, DC cores, WAN edges & cloud VPCs export flow records", "bool"),
    ("isolated_auth_collector_transport", "Flow export traverses dedicated telemetry VLAN/TLS collector (no untrusted spoofing)", "bool"),
    ("forensic_retention_90d_plus", "Flow records retained >=90 days in immutable/searchable storage for IR reconstruction", "bool"),
    ("beacon_lateral_scan_baselines", "Automated behavioral baselines detect C2 beaconing, port-scans & exfil spikes", "bool"),
    ("collector_drops_alerted_siem", "Exporter silence, UDP buffer drops and collector outages alert NOC/SOC via SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified NetFlow / IPFIX / VPC Flow-Log visibility & retention findings", "text"),
]

_DEMO_FLOW = [
    {
        "flow_telemetry_domain": "prod-dc-aws-ipfix-kentik-fabric",
        "collector_platform": "Kentik + AWS VPC Flow Logs (100% Coverage + 180d Retention + C2 Baselines)",
        "full_ns_ew_cloud_coverage": True,
        "isolated_auth_collector_transport": True,
        "forensic_retention_90d_plus": True,
        "beacon_lateral_scan_baselines": True,
        "collector_drops_alerted_siem": True,
    },
    {
        "flow_telemetry_domain": "branch-cloud-blind-7d-netflow",
        "collector_platform": "Partial Perimeter-Only NetFlow (No East-West / No VPC Flows / 7d Retention)",
        "full_ns_ew_cloud_coverage": False,
        "isolated_auth_collector_transport": False,
        "forensic_retention_90d_plus": False,
        "beacon_lateral_scan_baselines": False,
        "collector_drops_alerted_siem": False,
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


def audit_netflow_ipfix_vpc_flow(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_FLOW
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("full_ns_ew_cloud_coverage", False):
            risk += 30
            notes.append("Blind east-west DC or cloud VPC segments prevent lateral-movement detection")
        if not item.get("forensic_retention_90d_plus", False):
            risk += 25
            notes.append("Flow retention under 90 days erases dwell-time evidence before breach discovery")
        if not item.get("beacon_lateral_scan_baselines", False):
            risk += 20
            notes.append("Collected flows lack automated C2-beaconing and exfiltration anomaly analytics")
        if not item.get("isolated_auth_collector_transport", False):
            risk += 15
            notes.append("Unauthenticated flow collectors on shared VLANs risk spoofed telemetry injection")
        if not item.get("collector_drops_alerted_siem", False):
            risk += 10
            notes.append("Silent flow exporter outages and packet drops not monitored in SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "flow_telemetry_domain": str(item.get("flow_telemetry_domain", "unknown")),
            "collector_platform": str(item.get("collector_platform", "unknown")),
            "full_ns_ew_cloud_coverage": bool(item.get("full_ns_ew_cloud_coverage", False)),
            "isolated_auth_collector_transport": bool(item.get("isolated_auth_collector_transport", False)),
            "forensic_retention_90d_plus": bool(item.get("forensic_retention_90d_plus", False)),
            "beacon_lateral_scan_baselines": bool(item.get("beacon_lateral_scan_baselines", False)),
            "collector_drops_alerted_siem": bool(item.get("collector_drops_alerted_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_netflow_ipfix_sflow_telemetry_visibility_retention_auditor",
        "standards": ["NIST SP 800-53 AU-12/SI-4", "OMB M-21-31 Logging Maturity"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise NetFlow v9 / IPFIX / sFlow / VPC Flow-Log Visibility & Retention Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Telemetry Domains Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| Telemetry Domain | Collector | 100% NS/EW | Isolated | >=90d Ret | Baselines | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['flow_telemetry_domain']} | {r['collector_platform']} | "
            f"{'Yes' if r['full_ns_ew_cloud_coverage'] else 'No'} | "
            f"{'Yes' if r['isolated_auth_collector_transport'] else 'No'} | "
            f"{'Yes' if r['forensic_retention_90d_plus'] else 'No'} | "
            f"{'Yes' if r['beacon_lateral_scan_baselines'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/netflow-ipfix-vpc-flow-visibility/audit")
async def api_audit_flow_vis(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_netflow_ipfix_vpc_flow(body.get("items"))


@router.post("/network/netflow-ipfix-vpc-flow-visibility.md", response_class=PlainTextResponse)
async def md_audit_flow_vis(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_netflow_ipfix_vpc_flow(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
