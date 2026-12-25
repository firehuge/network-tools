"""Enterprise Oracle TNS (TCP 1521 Poisoning) & MS-SQL Browser (UDP 1434 Amp) Database-Perimeter Firewall Auditor.

Standard: CVE-2012-1675 / CIS Database Benchmark / NIST SP 800-53 SC-7 / SC-8
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_ORACLE_TNS1521_SQL_BROWSER1434_FW_SEC = [
    ('device_name', 'Data-center firewall or segmentation gateway hostname', 'text'),
    ('tns_tcp1521_isolated_app_tier', 'True when Oracle TNS TCP 1521 is restricted to app-tier subnets only', 'bool'),
    ('tns_listener_poison_cost_blocked', 'True when TNS listener poisoning / remote registration is blocked', 'bool'),
    ('sql_browser_udp1434_blocked', 'True when MS-SQL Browser UDP 1434 is blocked globally', 'bool'),
    ('db_tls_tcps_enforced', 'True when encrypted TCPS/TLS database transport is enforced', 'bool'),
    ('db_port_probes_logged_siem', 'True when unauthorized database port probes are logged to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('tns_tcp1521_isolated_app_tier', 'Oracle TNS TCP 1521 Isolated to Allowlisted App-Tier Subnets Only', 25, 'Restrict TCP 1521 (Oracle TNS) strictly to application-tier source subnets; block all WAN, DMZ, and workstation-VLAN access.'),
    ('tns_listener_poison_cost_blocked', 'TNS Remote Registration / CVE-2012-1675 Listener Poisoning Blocked by IPS/COST', 25, 'Enforce Class of Secure Transport (COST) and IPS signatures blocking unauthorized remote TNS service registration.'),
    ('sql_browser_udp1434_blocked', 'MS-SQL Browser UDP 1434 Blocked Globally Against Reflection & Instance Recon', 25, 'Deny UDP 1434 across all perimeter, campus, and server zones to prevent SQL instance discovery and UDP reflection.'),
    ('db_tls_tcps_enforced', 'Database Transport Enforces TCPS (2484) / TDS TLS 1.2+ Encryption', 15, 'Require TCPS (TCP 2484) or TDS Force-Encryption TLS 1.2+ on database firewall rules and drop cleartext credential handshakes.'),
    ('db_port_probes_logged_siem', 'Unauthorized TCP 1521/1433 & UDP 1434 Probes Logged to SOC SIEM', 10, 'Log denied TCP 1521, TCP 1433, and UDP 1434 flows with source host identity to SIEM for lateral-movement detection.'),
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
        raw_items = [{'device_name': 'fw-db-segment-01.example.com', 'tns_tcp1521_isolated_app_tier': True, 'tns_listener_poison_cost_blocked': True, 'sql_browser_udp1434_blocked': True, 'db_tls_tcps_enforced': True, 'db_port_probes_logged_siem': True}, {'device_name': 'fw-legacy-db-02.example.net', 'tns_tcp1521_isolated_app_tier': False, 'tns_listener_poison_cost_blocked': False, 'sql_browser_udp1434_blocked': False, 'db_tls_tcps_enforced': False, 'db_port_probes_logged_siem': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV149A',
        "title": 'Enterprise Oracle TNS (TCP 1521 Poisoning) & MS-SQL Browser (UDP 1434 Amp) Database-Perimeter Firewall Auditor',
        "standard": 'CVE-2012-1675 / CIS Database Benchmark / NIST SP 800-53 SC-7 / SC-8',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/oracle-tns1521-sql-browser1434-fw-sec/audit")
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


@router.get("/network/oracle-tns1521-sql-browser1434-fw-sec/report.md")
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
