"""Enterprise Splunk (8089/9997), OpenSearch (9200/9600) & Graylog (9000) SIEM-Ingest Firewall Auditor.

Standard: NIST SP 800-53 AU-9 / SC-7 / SC-8 / CIS Log-Pipeline Hardening
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_SPLUNK8089_OPENSEARCH9600_GRAYLOG_FW_SEC = [
    ('device_name', 'SOC/SIEM-plane firewall hostname', 'text'),
    ('splunk_8089_mgmt_soc_only', 'True when Splunk management TCP 8089 is restricted to SOC VRF', 'bool'),
    ('splunk_9997_ingest_tls_allowlisted', 'True when Splunk ingest TCP 9997 enforces TLS and allowlisted CIDRs', 'bool'),
    ('opensearch_9200_9600_isolated', 'True when OpenSearch 9200 and 9600 are isolated to SIEM cluster VRF', 'bool'),
    ('graylog_9000_sso_and_ingest_segmented', 'True when Graylog 9000 is SSO-gated and ingest is segmented', 'bool'),
    ('siem_mgmt_probes_alerted', 'True when unauthorized SIEM management port probes trigger alerts', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('splunk_8089_mgmt_soc_only', 'Splunk Management API TCP 8089 Restricted Strictly to SOC/Deployment-Server VRF', 25, 'Block Splunk mgmt port TCP 8089 from campus, app, and WAN zones to prevent deployment-server RCE and credential theft.'),
    ('splunk_9997_ingest_tls_allowlisted', 'Splunk Forwarder Ingest TCP 9997 Enforces TLS & Verified Forwarder Source CIDRs', 25, 'Require TLS 1.2+ on Splunk 9997 and restrict ingest strictly to authorized universal/heavy forwarder CIDRs to stop log flooding.'),
    ('opensearch_9200_9600_isolated', 'OpenSearch REST (9200) & Performance Analyzer (9600) Isolated to SIEM Cluster VRF', 25, 'Block OpenSearch 9200/9600 from non-SOC subnets and enforce HTTPS mTLS for inter-node 9300 and API access.'),
    ('graylog_9000_sso_and_ingest_segmented', 'Graylog Web/API (9000) Gated Behind SOC SSO & Syslog/GELF Ingest Segmented', 15, 'Restrict Graylog TCP 9000 to SOC analyst PAWs via HTTPS SSO and isolate GELF/Syslog ingest onto a dedicated logging VLAN.'),
    ('siem_mgmt_probes_alerted', 'Unauthorized Probes to SIEM Management Ports (8089/9000/9200/9600) Alerted Immediately', 10, 'Trigger immediate anti-tampering alerts when non-SOC hosts probe SIEM management or indexer control ports.'),
]


def _grade(score: int) -> tuple[str, str]:
    if score >= 90:
        return "A", "low"
    if score >= 80:
        return "B", "low"
    if score >= 70:
        return "C", "medium"
    if score >= 60:
        return "D", "high"
    return "F", "critical"


def audit_target(item: dict) -> dict:
    score = 0
    findings = []
    res = {'device_name': str(item.get('device_name') or "unnamed-target.example.com")}
    for key, label, weight, remediation in CHECKS:
        passed = bool(item.get(key, False))
        res[key] = passed
        if passed:
            score += weight
        else:
            findings.append({"control": key, "label": label, "weight": weight, "remediation": remediation})
    grade, risk = _grade(score)
    res["score"] = score
    res["grade"] = grade
    res["risk_level"] = risk
    res["findings"] = findings
    return res


def run_audit(payload: dict) -> dict:
    raw_items = payload.get("items") or payload.get("targets")
    if not isinstance(raw_items, list) or not raw_items:
        raw_items = [{'device_name': 'fw-soc-siem-01.example.com', 'splunk_8089_mgmt_soc_only': True, 'splunk_9997_ingest_tls_allowlisted': True, 'opensearch_9200_9600_isolated': True, 'graylog_9000_sso_and_ingest_segmented': True, 'siem_mgmt_probes_alerted': True}, {'device_name': 'fw-legacy-log-02.example.net', 'splunk_8089_mgmt_soc_only': False, 'splunk_9997_ingest_tls_allowlisted': False, 'opensearch_9200_9600_isolated': False, 'graylog_9000_sso_and_ingest_segmented': False, 'siem_mgmt_probes_alerted': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV153C',
        "title": 'Enterprise Splunk (8089/9997), OpenSearch (9200/9600) & Graylog (9000) SIEM-Ingest Firewall Auditor',
        "standard": 'NIST SP 800-53 AU-9 / SC-7 / SC-8 / CIS Log-Pipeline Hardening',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/splunk8089-opensearch9600-graylog-fw-sec/audit")
async def api_audit(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    if isinstance(tok, JSONResponse):
        return tok
    _ = apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(run_audit(payload))


@router.get("/network/splunk8089-opensearch9600-graylog-fw-sec/report.md")
async def md_report():
    report = run_audit({})
    lines = [
        f"# {report['title']}",
        "",
        f"- Standard: {report['standard']}",
        f"- Average Score: {report['average_score']}/100 (Grade {report['grade']}, Risk: {report['risk_level']})",
        "",
        "| Target | Score | Grade | Risk | Findings |",
        "| --- | ---: | :---: | :---: | ---: |",
    ]
    for item in report["items"]:
        lines.append(
            f"| {item['device_name']} | {item['score']} | {item['grade']} | {item['risk_level']} | {len(item['findings'])} |"
        )
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)
