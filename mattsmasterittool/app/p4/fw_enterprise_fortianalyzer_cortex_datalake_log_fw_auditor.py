"""Enterprise FortiAnalyzer / Cortex Data Lake / Cisco Secure Analytics Log-Collector FW Auditor (FWV226B).

Audits firewall segmentation and transport encryption for firewall log collectors
(Fortinet FortiAnalyzer, Palo Alto Cortex Data Lake, Cisco Secure Analytics):
- Encrypted OFTP/Syslog-TLS (TCP/514 or TCP/6514) vs cleartext UDP/514
- Collector OOB management-plane isolation from general user VLANs
- SIEM forwarding mTLS certificate pinning
- Zero unrestricted internet egress from on-prem log collector & PAW-only admin access
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("collector", "Log collector (fortianalyzer, cortex_data_lake, cisco_secure_analytics)", "text"),
    ("encrypted_ingest_only", "Whether cleartext UDP/514 is blocked in favor of TLS/OFTP", "bool"),
    ("oob_mgmt_isolated", "Whether collector admin GUI/API is isolated to OOB VLAN", "bool"),
    ("siem_forward_mtls", "Whether outbound SIEM log forwarding enforces mTLS", "bool"),
    ("egress_restricted", "Whether collector internet egress is blocked or strictly pinned", "bool"),
    ("finding_count", "Total findings detected", "int"),
    ("risk_score", "Composite risk score (0-100)", "int"),
    ("posture_grade", "A-F posture grade", "text"),
]


def _evaluate_log_collector(payload: dict[str, Any]) -> dict[str, Any]:
    collector = str(payload.get("collector") or "fortianalyzer").strip().lower()
    encrypted_ingest_only = bool(payload.get("encrypted_ingest_only", False))
    oob_mgmt_isolated = bool(payload.get("oob_mgmt_isolated", False))
    siem_forward_mtls = bool(payload.get("siem_forward_mtls", False))
    egress_restricted = bool(payload.get("egress_restricted", False))
    source_fw_allowlisted = bool(payload.get("source_fw_allowlisted", False))

    findings: list[dict[str, Any]] = []
    if not encrypted_ingest_only:
        findings.append({
            "id": "FWV226B-001",
            "severity": "high",
            "title": "Firewall log collector accepts cleartext UDP/514 syslog",
            "detail": f"Enforce TLS 1.3 OFTP/Syslog-TLS (TCP/6514) on {collector} and block cleartext UDP/514.",
        })
    if not oob_mgmt_isolated:
        findings.append({
            "id": "FWV226B-002",
            "severity": "critical",
            "title": "Firewall log collector admin GUI/API reachable from user VLANs",
            "detail": f"Restrict {collector} management plane strictly to security-ops PAW/OOB VLAN.",
        })
    if not siem_forward_mtls:
        findings.append({
            "id": "FWV226B-003",
            "severity": "medium",
            "title": "Upstream SIEM log forwarding lacks mTLS authentication",
            "detail": "Pin client/server certificates on log-forwarder links to prevent log injection or eavesdropping.",
        })
    if not egress_restricted:
        findings.append({
            "id": "FWV226B-004",
            "severity": "high",
            "title": "Log collector permits broad outbound internet egress",
            "detail": "Block internet egress from on-prem collectors or pin strictly to Cortex/vendor regional CIDRs.",
        })
    if not source_fw_allowlisted:
        findings.append({
            "id": "FWV226B-005",
            "severity": "medium",
            "title": "Log-ingest firewall rule lacks explicit firewall-source allowlist",
            "detail": "Restrict ingest ports strictly to authorized firewall management IPs to prevent log flooding.",
        })

    sev_weight = {"critical": 35, "high": 25, "medium": 12, "low": 5}
    risk_score = min(100, sum(sev_weight.get(f["severity"], 10) for f in findings))
    grade = "A" if risk_score == 0 else ("B" if risk_score <= 20 else ("C" if risk_score <= 45 else ("D" if risk_score <= 70 else "F")))

    return {
        "schema": "mmit.fw.fortianalyzer_cortex_datalake_log.v1",
        "collector": collector,
        "encrypted_ingest_only": encrypted_ingest_only,
        "oob_mgmt_isolated": oob_mgmt_isolated,
        "siem_forward_mtls": siem_forward_mtls,
        "egress_restricted": egress_restricted,
        "findings": findings,
        "finding_count": len(findings),
        "risk_score": risk_score,
        "posture_grade": grade,
    }


@router.post("/api/v1/network/fortianalyzer-cortex-datalake-log/audit")
async def api_audit_log_collector(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(_evaluate_log_collector(payload))


@router.get("/network/fortianalyzer-cortex-datalake-log/report.md")
async def md_report_log_collector(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    res = _evaluate_log_collector({"collector": "fortianalyzer", "encrypted_ingest_only": True, "oob_mgmt_isolated": True, "siem_forward_mtls": True, "egress_restricted": True, "source_fw_allowlisted": True})
    lines = [
        "# Firewall Log-Collector Audit Report",
        f"- Collector: `{res['collector']}`",
        f"- Posture Grade: **{res['posture_grade']}** (Risk {res['risk_score']}/100)",
        f"- Findings: {res['finding_count']}",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
