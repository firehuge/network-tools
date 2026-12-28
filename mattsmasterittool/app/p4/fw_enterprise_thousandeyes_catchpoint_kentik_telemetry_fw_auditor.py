"""Enterprise ThousandEyes / Catchpoint / Kentik Synthetic-Probe & NetFlow Firewall Auditor (FWV223C).

Audits firewall segmentation and transport security for network intelligence probes and
flow collectors (Cisco ThousandEyes Enterprise Agent, Catchpoint Enterprise Node, Kentik kproxy):
- Outbound-only HTTPS/TLS pinning to vendor SaaS collectors
- NetFlow/IPFIX/sFlow collector UDP/2055, 4739, 6343 source-router allowlisting
- Probe-enclave isolation preventing synthetic-test agents from pivoting into prod VLANs
- Encrypted telemetry export and synthetic-credential vault isolation
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("platform", "Telemetry platform (thousandeyes, catchpoint, kentik)", "text"),
    ("agent_egress_pinned", "Whether enterprise-agent egress is pinned to SaaS collector IPs", "bool"),
    ("flow_collector_allowlisted", "Whether NetFlow/IPFIX/sFlow UDP ports allow only known routers", "bool"),
    ("probe_vlan_isolated", "Whether synthetic probe agents are isolated from prod workloads", "bool"),
    ("tls_export_enforced", "Whether flow/telemetry export uses TLS 1.2+", "bool"),
    ("finding_count", "Total findings detected", "int"),
    ("risk_score", "Composite risk score (0-100)", "int"),
    ("posture_grade", "A-F posture grade", "text"),
]


def _evaluate_telemetry_probes(payload: dict[str, Any]) -> dict[str, Any]:
    platform = str(payload.get("platform") or "thousandeyes").strip().lower()
    agent_egress_pinned = bool(payload.get("agent_egress_pinned", False))
    flow_collector_allowlisted = bool(payload.get("flow_collector_allowlisted", False))
    probe_vlan_isolated = bool(payload.get("probe_vlan_isolated", False))
    tls_export_enforced = bool(payload.get("tls_export_enforced", False))
    synth_creds_vaulted = bool(payload.get("synth_creds_vaulted", False))

    findings: list[dict[str, Any]] = []
    if not agent_egress_pinned:
        findings.append({
            "id": "FWV223C-001",
            "severity": "medium",
            "title": "Synthetic probe agent egress not pinned to vendor collector CIDRs",
            "detail": f"Pin {platform} control-plane egress strictly to documented collector FQDNs/IPs.",
        })
    if not flow_collector_allowlisted:
        findings.append({
            "id": "FWV223C-002",
            "severity": "high",
            "title": "NetFlow/IPFIX/sFlow UDP collector open to spoofed sources",
            "detail": "Restrict UDP/2055, 4739, and 6343 strictly to authorized router/firewall loopback IPs.",
        })
    if not probe_vlan_isolated:
        findings.append({
            "id": "FWV223C-003",
            "severity": "high",
            "title": "Synthetic-probe agents share production or management VLANs",
            "detail": "Place probe agents in a dedicated telemetry VLAN with explicit target-only firewall rules.",
        })
    if not tls_export_enforced:
        findings.append({
            "id": "FWV223C-004",
            "severity": "high",
            "title": "Cleartext flow telemetry exported across WAN or untrusted zones",
            "detail": "Wrap NetFlow/IPFIX export in TLS/IPSec or local kproxy encrypted relay before WAN transit.",
        })
    if not synth_creds_vaulted:
        findings.append({
            "id": "FWV223C-005",
            "severity": "medium",
            "title": "Synthetic transaction credentials not isolated from probe host disk",
            "detail": "Use ephemeral/vaulted test accounts with read-only scope for browser/API synthetic monitors.",
        })

    sev_weight = {"critical": 35, "high": 25, "medium": 12, "low": 5}
    risk_score = min(100, sum(sev_weight.get(f["severity"], 10) for f in findings))
    grade = "A" if risk_score == 0 else ("B" if risk_score <= 20 else ("C" if risk_score <= 45 else ("D" if risk_score <= 70 else "F")))

    return {
        "schema": "mmit.fw.thousandeyes_catchpoint_kentik_telemetry.v1",
        "platform": platform,
        "agent_egress_pinned": agent_egress_pinned,
        "flow_collector_allowlisted": flow_collector_allowlisted,
        "probe_vlan_isolated": probe_vlan_isolated,
        "tls_export_enforced": tls_export_enforced,
        "findings": findings,
        "finding_count": len(findings),
        "risk_score": risk_score,
        "posture_grade": grade,
    }


@router.post("/api/v1/network/thousandeyes-catchpoint-kentik-telemetry/audit")
async def api_audit_telemetry_probes(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(_evaluate_telemetry_probes(payload))


@router.get("/network/thousandeyes-catchpoint-kentik-telemetry/report.md")
async def md_report_telemetry_probes(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    res = _evaluate_telemetry_probes({"platform": "thousandeyes", "agent_egress_pinned": True, "flow_collector_allowlisted": True, "probe_vlan_isolated": True, "tls_export_enforced": True, "synth_creds_vaulted": True})
    lines = [
        "# Synthetic-Probe & NetFlow Telemetry Firewall Audit Report",
        f"- Platform: `{res['platform']}`",
        f"- Posture Grade: **{res['posture_grade']}** (Risk {res['risk_score']}/100)",
        f"- Findings: {res['finding_count']}",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
