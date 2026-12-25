"""Enterprise NetFlow v9 / IPFIX / sFlow Collector & East-West Telemetry Auditor.

Evaluates network flow telemetry across core routers, DC leaf-spine fabrics,
perimeter firewalls, and cloud VPC Flow Logs for full north-south + east-west
coverage, forensic sampling fidelity, encrypted/isolated export transport,
90+ day retention, and SIEM/NDR behavioral ingestion.
Aligned with OMB M-21-31 (EL3 Logging) and NIST SP 800-92.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_NETFLOW_IPFIX = [
    ("fabric_domain", "Network fabric, core router group or cloud VPC flow domain", "text"),
    ("flow_protocol", "Protocol (IPFIX over TLS, NetFlow v9, sFlow v5, VPC Flow Logs v5)", "text"),
    ("full_ns_ew_export_active", "Flow export enabled across 100% of perimeter N-S and DC E-W uplinks", "bool"),
    ("forensic_sampling_fidelity", "Unsampled (1:1) on firewalls or <=1:100 sampling on high-speed core links", "bool"),
    ("encrypted_or_isolated_export", "IPFIX uses TLS/DTLS or traverses isolated out-of-band management VRF", "bool"),
    ("retention_90d_queryable", "At least 90 days of hot/warm queryable flow records retained for IR hunts", "bool"),
    ("ndr_siem_behavioral_ingest", "Flow telemetry ingested by NDR/SIEM for C2 beacon & exfil anomaly alerts", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified NetFlow / IPFIX / sFlow telemetry findings", "text"),
]

_DEMO_FLOW = [
    {
        "fabric_domain": "dc1-leaf-spine-ipfix-fabric",
        "flow_protocol": "IPFIX (RFC 7011) over Isolated Mgmt VRF + VPC Flow v5",
        "full_ns_ew_export_active": True,
        "forensic_sampling_fidelity": True,
        "encrypted_or_isolated_export": True,
        "retention_90d_queryable": True,
        "ndr_siem_behavioral_ingest": True,
    },
    {
        "fabric_domain": "branch-wan-no-flow-export",
        "flow_protocol": "Unconfigured / 1:10000 Legacy NetFlow v5 UDP",
        "full_ns_ew_export_active": False,
        "forensic_sampling_fidelity": False,
        "encrypted_or_isolated_export": False,
        "retention_90d_queryable": False,
        "ndr_siem_behavioral_ingest": False,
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


def audit_netflow_ipfix_telemetry(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_FLOW
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("full_ns_ew_export_active", False):
            risk += 30
            notes.append("Blind spots in north-south or data-center east-west flow export coverage")
        if not item.get("forensic_sampling_fidelity", False):
            risk += 20
            notes.append("Coarse flow sampling misses short-lived C2 beacons and lateral scans")
        if not item.get("encrypted_or_isolated_export", False):
            risk += 15
            notes.append("Cleartext UDP flow records traverse production LAN without VRF isolation")
        if not item.get("retention_90d_queryable", False):
            risk += 20
            notes.append("Flow retention below 90-day incident-response & OMB M-21-31 baseline")
        if not item.get("ndr_siem_behavioral_ingest", False):
            risk += 15
            notes.append("Flow collector not wired into SIEM/NDR for automated exfiltration alerting")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "fabric_domain": str(item.get("fabric_domain", "unknown")),
            "flow_protocol": str(item.get("flow_protocol", "unknown")),
            "full_ns_ew_export_active": bool(item.get("full_ns_ew_export_active", False)),
            "forensic_sampling_fidelity": bool(item.get("forensic_sampling_fidelity", False)),
            "encrypted_or_isolated_export": bool(item.get("encrypted_or_isolated_export", False)),
            "retention_90d_queryable": bool(item.get("retention_90d_queryable", False)),
            "ndr_siem_behavioral_ingest": bool(item.get("ndr_siem_behavioral_ingest", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_netflow_ipfix_sflow_east_west_collector_auditor",
        "standards": ["OMB M-21-31 (EL3)", "NIST SP 800-92", "RFC 7011 (IPFIX)"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise NetFlow v9 / IPFIX / sFlow Collector & East-West Telemetry Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Fabric Domains Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| Domain | Protocol | Full N-S/E-W | Sampling | Isolated | 90d Ret | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['fabric_domain']} | {r['flow_protocol']} | "
            f"{'Yes' if r['full_ns_ew_export_active'] else 'No'} | "
            f"{'Yes' if r['forensic_sampling_fidelity'] else 'No'} | "
            f"{'Yes' if r['encrypted_or_isolated_export'] else 'No'} | "
            f"{'Yes' if r['retention_90d_queryable'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/netflow-ipfix-sflow-telemetry-audit/audit")
async def api_audit_netflow_ipfix(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_netflow_ipfix_telemetry(body.get("items"))


@router.post("/network/netflow-ipfix-sflow-telemetry-audit.md", response_class=PlainTextResponse)
async def md_audit_netflow_ipfix(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_netflow_ipfix_telemetry(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
