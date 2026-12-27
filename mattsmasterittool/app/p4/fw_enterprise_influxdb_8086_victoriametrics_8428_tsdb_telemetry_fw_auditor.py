"""Enterprise InfluxDB (8086), VictoriaMetrics (8428) & Graphite (2003) Time-Series Telemetry Firewall Auditor.

Standard: NIST SP 800-53 AU-9 / SC-7 / SC-8 / CIS Observability Hardening
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_INFLUXDB8086_VICTORIAMETRICS8428_TSDB_FW_SEC = [
    ('device_name', 'Observability/TSDB-plane firewall hostname', 'text'),
    ('influxdb_8086_tls_and_subnet_isolated', 'True when InfluxDB 8086 is isolated from WAN/campus and enforces HTTPS', 'bool'),
    ('victoriametrics_8428_8480_segmented', 'True when VictoriaMetrics 8428/8480/8481 write/read paths are segmented', 'bool'),
    ('graphite_2003_statsd_8125_plaintext_locked', 'True when Graphite 2003 and StatsD 8125 are restricted to telemetry VLAN', 'bool'),
    ('tsdb_admin_delete_endpoints_blocked', 'True when TSDB admin/delete APIs are restricted to SRE PAW subnets', 'bool'),
    ('tsdb_port_probes_logged_siem', 'True when unauthorized TSDB port probes are logged to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('influxdb_8086_tls_and_subnet_isolated', 'InfluxDB HTTP API TCP 8086 Isolated from WAN & Campus; Enforces HTTPS & Token Auth', 25, 'Block cleartext InfluxDB TCP 8086 from untrusted zones; enforce HTTPS TLS 1.2+ with scoped write/read tokens from collector subnets only.'),
    ('victoriametrics_8428_8480_segmented', 'VictoriaMetrics Single (8428) & Cluster vminsert/vmselect (8480/8481) Segmented', 25, 'Separate metric-write collectors (8480) from dashboard-query readers (8481) and block direct WAN exposure to 8428.'),
    ('graphite_2003_statsd_8125_plaintext_locked', 'Plaintext Graphite (2003/2004) & StatsD (UDP 8125) Restricted Strictly to Local Telemetry VLAN', 25, 'Drop unauthenticated Graphite 2003/2004 and StatsD UDP 8125 across WAN and campus boundaries to stop metric poisoning.'),
    ('tsdb_admin_delete_endpoints_blocked', 'TSDB Admin, Drop-Series & Snapshot Endpoints Restricted Strictly to SRE PAW Subnets', 15, 'Block destructive TSDB admin/delete API paths from general collector and viewer subnets via L7 proxy/WAF policy.'),
    ('tsdb_port_probes_logged_siem', 'Unauthorized TCP/UDP 2003/8086/8125/8428 Probes Logged to SOC SIEM', 10, 'Log denied connections targeting time-series telemetry ports to SOC SIEM for observability-blinding detection.'),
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
        raw_items = [{'device_name': 'fw-tsdb-obs-01.example.com', 'influxdb_8086_tls_and_subnet_isolated': True, 'victoriametrics_8428_8480_segmented': True, 'graphite_2003_statsd_8125_plaintext_locked': True, 'tsdb_admin_delete_endpoints_blocked': True, 'tsdb_port_probes_logged_siem': True}, {'device_name': 'fw-legacy-tsdb-02.example.org', 'influxdb_8086_tls_and_subnet_isolated': False, 'victoriametrics_8428_8480_segmented': False, 'graphite_2003_statsd_8125_plaintext_locked': False, 'tsdb_admin_delete_endpoints_blocked': False, 'tsdb_port_probes_logged_siem': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV156B',
        "title": 'Enterprise InfluxDB (8086), VictoriaMetrics (8428) & Graphite (2003) Time-Series Telemetry Firewall Auditor',
        "standard": 'NIST SP 800-53 AU-9 / SC-7 / SC-8 / CIS Observability Hardening',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/influxdb8086-victoriametrics8428-tsdb-fw-sec/audit")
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


@router.get("/network/influxdb8086-victoriametrics8428-tsdb-fw-sec/report.md")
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
