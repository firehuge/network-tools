"""Splunk Forwarder, IBM QRadar, ArcSight and LogRhythm SIEM-Ingest Firewall Auditor (FWV213D)."""
from __future__ import annotations

import sqlite3
from typing import Any, Dict, List

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

TABLE = "fw_enterprise_splunk_qradar_arcsight_logrhythm_siem_fw_auditor"
CHECKS = [('splunk_9997_8089_hec_8088_tls_mutual_auth', 'Enforce TLS on Splunk 9997/HEC 8088 and restrict management port 8089 to deployment VLAN', 25, 'critical'), ('syslog_tls_6514_cleartext_udp_514_segmented', 'Migrate cross-zone syslog to RFC 5425 TLS 6514 and isolate legacy UDP 514 per VLAN', 25, 'critical'), ('qradar_console_event_collector_ssh_tunnel_only', 'Restrict QRadar Console/Event-Collector sync and LogRhythm Mediator to SOC management VLAN', 20, 'high'), ('siem_indexers_zero_direct_user_or_wan_ingress', 'Block direct workstation and WAN ingress to SIEM indexers, storage tiers, and search heads', 15, 'medium'), ('soar_active_response_egress_scoped_and_audited', 'Restrict outbound SIEM/SOAR firewall-block actions strictly to dedicated API accounts/IPs', 15, 'medium')]

COLS = [
    ("id", "Unique audit row identifier", "int"),
    ("org_id", "Organization scope identifier", "int"),
    ("deployment_name", "Audited platform deployment name", "text"),
    ("passed_controls", "Number of passing firewall controls", "int"),
    ("total_controls", "Total evaluated firewall controls", "int"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("posture_grade", "Compliance posture verdict", "text"),
    ("findings_json", "JSON array of findings", "text"),
    ("created_at", "UTC timestamp of audit", "datetime"),
]


def _ensure_table(conn: sqlite3.Connection) -> None:
    conn.execute(
        f"""
        CREATE TABLE IF NOT EXISTS {TABLE} (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            org_id INTEGER NOT NULL DEFAULT 1,
            deployment_name TEXT NOT NULL DEFAULT '',
            passed_controls INTEGER NOT NULL DEFAULT 0,
            total_controls INTEGER NOT NULL DEFAULT 0,
            risk_score INTEGER NOT NULL DEFAULT 0,
            posture_grade TEXT NOT NULL DEFAULT 'pass',
            findings_json TEXT NOT NULL DEFAULT '[]',
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        )
        """
    )


def evaluate_posture(controls: Dict[str, Any], deployment_name: str = "example-deployment") -> Dict[str, Any]:
    """Evaluate firewall segmentation and application security posture."""
    findings: List[Dict[str, str]] = []
    passed = 0
    risk = 0
    for key, desc, weight, severity in CHECKS:
        if bool(controls.get(key, False)):
            passed += 1
        else:
            risk += weight
            findings.append({"code": key, "severity": severity, "detail": desc})
    risk = min(100, risk)
    grade = "pass" if risk == 0 else ("warn" if risk < 40 else "fail")
    return {
        "schema": "mmit.fw.enterprise_siem_ingest.v1",
        "deployment_name": deployment_name,
        "passed_controls": passed,
        "total_controls": len(CHECKS),
        "risk_score": risk,
        "posture_grade": grade,
        "findings": findings,
    }


@router.post("/api/v1/network/fw-splunk-qradar-arcsight-logrhythm-siem/audit")
async def api_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    orgs = apiq.allowed_orgs(tok)
    org_id = int(orgs[0]) if orgs else 1
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    controls = payload.get("controls") if isinstance(payload.get("controls"), dict) else payload
    name = str(payload.get("deployment_name") or "example-deployment")
    res = evaluate_posture(controls, deployment_name=name)
    res["org_id"] = org_id
    return JSONResponse(res)


@router.get("/network/fw-splunk-qradar-arcsight-logrhythm-siem/report.md")
async def md_report() -> PlainTextResponse:
    lines = ["# Splunk Forwarder, IBM QRadar, ArcSight and LogRhythm SIEM-Ingest Firewall Auditor", ""]
    for key, desc, _w, sev in CHECKS:
        lines.append(f"- **{key}** ({sev}): {desc}")
    return PlainTextResponse("\n".join(lines), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
