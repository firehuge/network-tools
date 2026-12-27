"""Arkime 8005 & Malcolm Full-Packet-Capture Sensor-Management Firewall Auditor.

Offline-first enterprise firewall security auditor aligned with NIST SP 800-53 AU-9/SI-4/SC-7, CISA NSM Architecture Guidance.
"""
from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

COLS_ARKIME8005_MALCOLM_PCAP_SENSOR_MGMT_FW_SEC = [
    ("score", "Audit posture score (0-100)", "int"),
    ("grade", "Letter grade (A-F)", "text"),
    ("finding_count", "Total findings detected", "int"),
    ("critical_count", "Critical findings count", "int"),
    ("high_count", "High findings count", "int"),
    ("findings", "Detailed findings list", "list"),
    ("remediation_cli", "Vendor-neutral CLI remediation lines", "list"),
    ("standards", "Compliance standards referenced", "text"),
    ("audited_at", "UTC ISO-8601 audit timestamp", "datetime"),
]

_CHECKS = [('PCAP-01', 'Arkime Viewer TCP 8005 / Wise 8081 Exposed Outside SOC-OOB VLAN', 'critical', 'Restrict Arkime Viewer 8005 exclusively to SOC-analyst OOB workstations over HTTPS with MFA.'), ('PCAP-02', 'Malcolm / Arkime OpenSearch Storage TCP 9200 Exposed Broadly', 'critical', 'Restrict OpenSearch 9200 strictly to Arkime/Malcolm ingest and viewer hosts inside the NSM VLAN.'), ('PCAP-03', 'Passive SPAN/TAP Capture Sensor Permitted Outbound WAN or Corp-LAN Egress', 'critical', 'Enforce strict receive-only SPAN/TAP isolation; block all outbound WAN and corp-LAN egress from sensors.'), ('PCAP-04', 'PCAP Storage Node Permitted Direct Unencrypted S3/NFS Export Cross-Zone', 'high', 'Require TLS 1.2+ or IPsec for any off-box PCAP archive replication.'), ('PCAP-05', 'NSM Sensor Management SSH TCP 22 Exposed to Non-SOC Subnets', 'high', 'Restrict NSM sensor SSH strictly to SOC-admin jump boxes with key-based auth.'), ('PCAP-06', 'Full-Packet-Capture Firewall Policies Missing Session-End Logging', 'medium', 'Enable log-end yes on all Arkime/Malcolm NSM firewall policies.')]

_BAD_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*(?:8005|8081).*action\\s+allow', re.I)),
    (1, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*9200.*action\\s+allow', re.I)),
    (2, re.compile('from\\s+pcap-sensor\\s+to\\s+(?:untrust|corp-lan).*destination\\s+any.*action\\s+allow', re.I)),
    (3, re.compile('from\\s+pcap-storage.*service\\s+tcp-2049.*action\\s+allow', re.I)),
    (4, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*to\\s+pcap-sensor.*tcp-22.*action\\s+allow', re.I)),
    (5, re.compile('action\\s+allow(?!.*log-end\\s+yes)', re.I)),
]


def evaluate_config(config_text: str) -> dict:
    """Deterministically audit firewall configuration text."""
    text = (config_text or "").strip()
    findings = []
    remediation = []
    lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]

    for idx, pat in _BAD_PATTERNS:
        cid, name, sev, fix = _CHECKS[idx]
        matched = [ln for ln in lines if pat.search(ln)]
        if matched:
            findings.append({
                "id": cid,
                "title": name,
                "severity": sev,
                "matched_lines": matched[:5],
                "recommendation": fix,
            })
            remediation.append(f"# {cid} ({sev.upper()}): {fix}")

    penalties = {"critical": 25, "high": 15, "medium": 8, "low": 4}
    score = max(0, 100 - sum(penalties.get(f["severity"], 5) for f in findings))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "score": score,
        "grade": grade,
        "finding_count": len(findings),
        "critical_count": sum(1 for f in findings if f["severity"] == "critical"),
        "high_count": sum(1 for f in findings if f["severity"] == "high"),
        "findings": findings,
        "remediation_cli": remediation,
        "standards": "NIST SP 800-53 AU-9/SI-4/SC-7, CISA NSM Architecture Guidance",
        "audited_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/network/arkime8005-malcolm-pcap-sensor-mgmt-fw-sec", response_class=HTMLResponse)
def page_view(request: Request):
    esc_title = html.escape("Arkime 8005 & Malcolm Full-Packet-Capture Sensor-Management Firewall Auditor")
    esc_std = html.escape("NIST SP 800-53 AU-9/SI-4/SC-7, CISA NSM Architecture Guidance")
    body = (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        f"<title>{esc_title}</title></head><body>"
        f"<h1>{esc_title}</h1><p>Standards: {esc_std}</p>"
        "<table><thead><tr><th scope=\"col\">ID</th><th scope=\"col\">Check</th><th scope=\"col\">Severity</th></tr></thead><tbody>"
        + "".join(
            f"<tr><th scope=\"row\">{html.escape(c[0])}</th><td>{html.escape(c[1])}</td><td>{html.escape(c[2])}</td></tr>"
            for c in _CHECKS
        )
        + "</tbody></table></body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/arkime8005-malcolm-pcap-sensor-mgmt-fw-sec/export.md", response_class=PlainTextResponse)
def export_markdown(request: Request):
    lines = ["# Arkime 8005 & Malcolm Full-Packet-Capture Sensor-Management Firewall Auditor", "", "Standards: NIST SP 800-53 AU-9/SI-4/SC-7, CISA NSM Architecture Guidance", "", "| ID | Check | Severity |", "| --- | --- | --- |"]
    for cid, name, sev, _fix in _CHECKS:
        lines.append(f"| {cid} | {name} | {sev} |")
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/arkime8005-malcolm-pcap-sensor-mgmt-fw-sec/audit")
async def api_audit(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    cfg = str(payload.get("config_text") or payload.get("config") or "")
    return JSONResponse(evaluate_config(cfg))


def register(app, T=None):
    app.include_router(router)
