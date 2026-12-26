"""Enterprise PostgreSQL (TCP 5432) & MySQL/MariaDB (TCP 3306) Relational-DB TLS/SCRAM Firewall Auditor.

Standard: CIS PostgreSQL & MySQL Benchmarks / PCI-DSS v4.0 Req 1 / NIST SP 800-53 SC-7 / SC-8
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_POSTGRES5432_MYSQL3306_RDBMS_FW_SEC = [
    ('device_name', 'Data-tier firewall or DB segmentation gateway hostname', 'text'),
    ('postgres_5432_app_tier_only', 'True when PostgreSQL TCP 5432 is restricted to app-tier and bastion IPs', 'bool'),
    ('mysql_3306_app_tier_only', 'True when MySQL/MariaDB 3306/33060 are restricted to app-tier and bastion IPs', 'bool'),
    ('rdbms_tls_verify_full_enforced', 'True when mandatory TLS 1.2+ transport is enforced on DB connections', 'bool'),
    ('replication_subnet_segmented', 'True when DB replication traffic is isolated on a private DB VRF', 'bool'),
    ('rdbms_port_probes_logged_siem', 'True when unauthorized TCP 5432/3306 probes are logged to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('postgres_5432_app_tier_only', 'PostgreSQL TCP 5432 Blocked at Perimeter & Restricted to App-Tier Subnets Only', 25, 'Deny TCP 5432 from WAN, DMZ, and user VLANs; allow only explicit application-tier and DBA-bastion source IPs.'),
    ('mysql_3306_app_tier_only', 'MySQL/MariaDB TCP 3306 & X-Protocol 33060 Isolated to App-Tier Subnets', 25, 'Block TCP 3306 and 33060 from untrusted zones and require dedicated DBA jump-host access for administrative queries.'),
    ('rdbms_tls_verify_full_enforced', 'Database Connections Enforce TLS 1.2+ (sslmode=verify-full / REQUIRE X509)', 25, 'Enforce mandatory TLS 1.2+ on PostgreSQL (hostssl + scram-sha-256) and MySQL (require_secure_transport=ON) with DPI verification.'),
    ('replication_subnet_segmented', 'WAL/Binlog Replication Traffic Segmented on Dedicated Private DB VRF', 15, 'Isolate primary-to-replica WAL/binlog streaming onto a private database replication VLAN unreachable from app tiers.'),
    ('rdbms_port_probes_logged_siem', 'Unauthorized TCP 5432 & TCP 3306 Connection Attempts Logged to SIEM', 10, 'Log denied TCP 5432 and TCP 3306 flows with source identity to SOC SIEM for credential-stuffing and exfil detection.'),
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
        raw_items = [{'device_name': 'fw-rdbms-tier-01.example.com', 'postgres_5432_app_tier_only': True, 'mysql_3306_app_tier_only': True, 'rdbms_tls_verify_full_enforced': True, 'replication_subnet_segmented': True, 'rdbms_port_probes_logged_siem': True}, {'device_name': 'fw-legacy-sql-02.example.net', 'postgres_5432_app_tier_only': False, 'mysql_3306_app_tier_only': False, 'rdbms_tls_verify_full_enforced': False, 'replication_subnet_segmented': False, 'rdbms_port_probes_logged_siem': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV151C',
        "title": 'Enterprise PostgreSQL (TCP 5432) & MySQL/MariaDB (TCP 3306) Relational-DB TLS/SCRAM Firewall Auditor',
        "standard": 'CIS PostgreSQL & MySQL Benchmarks / PCI-DSS v4.0 Req 1 / NIST SP 800-53 SC-7 / SC-8',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/postgres5432-mysql3306-rdbms-fw-sec/audit")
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


@router.get("/network/postgres5432-mysql3306-rdbms-fw-sec/report.md")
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
