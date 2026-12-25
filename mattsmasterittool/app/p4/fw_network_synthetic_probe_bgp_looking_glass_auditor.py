"""Network Synthetic Monitoring, Path-Visibility & SLA Probe Auditor.

Evaluates external and internal synthetic network probes (ThousandEyes, Kentik,
Catchpoint) for multi-region DNS/HTTP/BGP path coverage, <=90d API token rotation,
<=5m NOC/PagerDuty alerting MTTD, private agent TLS pinning, and SLA breach tracking.
Aligned with NIST SP 800-53 AU-6, SI-4, and ISO 27001 A.12.1.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_SYNTH_PROBE = [
    ("probe_suite", "Synthetic monitoring probe suite name", "text"),
    ("platform", "Synthetic telemetry platform", "text"),
    ("multi_region_bgp_dns", "Covers multi-region BGP, DNS, and HTTPS path visibility", "bool"),
    ("api_token_age_days", "Age of probe API/webhook token in days (<=90d)", "int"),
    ("noc_alert_mttd_min", "Mean time to detect & alert NOC/PagerDuty in minutes (<=5m)", "int"),
    ("private_agent_tls_pinned", "Internal enterprise agents use pinned TLS + least privilege", "bool"),
    ("isp_sla_breach_tracked", "Automated ISP/transit packet-loss SLA breach evidence enabled", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified synthetic visibility findings", "text"),
]

_DEMO_PROBES = [
    {
        "probe_suite": "global-saas-bgp-dns-mesh",
        "platform": "ThousandEyes Enterprise",
        "multi_region_bgp_dns": True,
        "api_token_age_days": 28,
        "noc_alert_mttd_min": 2,
        "private_agent_tls_pinned": True,
        "isp_sla_breach_tracked": True,
    },
    {
        "probe_suite": "branch-legacy-ping-poller",
        "platform": "Legacy ICMP Poller",
        "multi_region_bgp_dns": False,
        "api_token_age_days": 340,
        "noc_alert_mttd_min": 35,
        "private_agent_tls_pinned": False,
        "isp_sla_breach_tracked": False,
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


def audit_synthetic_probe_visibility(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_PROBES
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("multi_region_bgp_dns", False):
            risk += 25
            notes.append("Single-region or ICMP-only probes miss BGP/DNS path blackholes")
        age = int(item.get("api_token_age_days", 999))
        if age > 90:
            risk += 20
            notes.append(f"Probe API token stale ({age}d > 90d)")
        mttd = int(item.get("noc_alert_mttd_min", 999))
        if mttd > 5:
            risk += 20
            notes.append(f"NOC alert MTTD {mttd}m exceeds 5m target")
        if not item.get("private_agent_tls_pinned", False):
            risk += 20
            notes.append("Private probe agent lacks TLS pinning or least-privilege isolation")
        if not item.get("isp_sla_breach_tracked", False):
            risk += 15
            notes.append("No automated ISP/transit SLA breach evidence tracking")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "probe_suite": str(item.get("probe_suite", "unknown")),
            "platform": str(item.get("platform", "unknown")),
            "multi_region_bgp_dns": bool(item.get("multi_region_bgp_dns", False)),
            "api_token_age_days": age,
            "noc_alert_mttd_min": mttd,
            "private_agent_tls_pinned": bool(item.get("private_agent_tls_pinned", False)),
            "isp_sla_breach_tracked": bool(item.get("isp_sla_breach_tracked", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_network_synthetic_probe_bgp_looking_glass_auditor",
        "standards": ["NIST SP 800-53 AU-6", "NIST SI-4", "ISO 27001 A.12.1"],
        "total_suites": len(results),
        "critical_suites": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Network Synthetic Monitoring & BGP/SLA Path-Visibility Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Probe Suites Audited:** {report['total_suites']} ({report['critical_suites']} critical)",
        "",
        "| Probe Suite | Platform | BGP/DNS | Token Age (d) | MTTD (m) | TLS Pin | Grade | Findings |",
        "| --- | --- | :---: | ---: | ---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['probe_suite']} | {r['platform']} | "
            f"{'Yes' if r['multi_region_bgp_dns'] else 'No'} | {r['api_token_age_days']} | "
            f"{r['noc_alert_mttd_min']} | {'Yes' if r['private_agent_tls_pinned'] else 'No'} | "
            f"{r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/synthetic-probe-sla-visibility/audit")
async def api_audit_synth_probe(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_synthetic_probe_visibility(body.get("items"))


@router.post("/network/synthetic-probe-sla-visibility.md", response_class=PlainTextResponse)
async def md_audit_synth_probe(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_synthetic_probe_visibility(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
