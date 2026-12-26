"""Enterprise Apache Cassandra (9042/7000) & ClickHouse (8123/9000) Distributed-Analytics Firewall Auditor.

Standard: CIS Cloud-Native / NIST SP 800-53 SC-7 / SC-8 / OWASP Data Plane
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_CASSANDRA9042_CLICKHOUSE8123_FW_SEC = [
    ('device_name', 'Data-tier firewall or VPC gateway hostname', 'text'),
    ('cassandra_cql_9042_isolated', 'True when Cassandra CQL 9042 is restricted to app-tier subnets with TLS', 'bool'),
    ('cassandra_internode_7001_jmx_7199_locked', 'True when Cassandra inter-node 7000/7001 and JMX 7199 are locked down', 'bool'),
    ('clickhouse_8123_9000_isolated', 'True when ClickHouse 8123/9000 are blocked from WAN and TLS 8443/9440 enforced', 'bool'),
    ('analytics_cluster_keeper_isolated', 'True when ClickHouse Keeper 9181 and replication 9009 are cluster-only', 'bool'),
    ('analytics_port_probes_logged_siem', 'True when unauthorized analytics-plane probes are logged to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('cassandra_cql_9042_isolated', 'Cassandra CQL TCP 9042 Isolated to App-Tier Subnets with TLS & PasswordAuth', 25, 'Restrict Cassandra CQL TCP 9042 strictly to application-tier source subnets with client-to-node TLS 1.2+ enabled.'),
    ('cassandra_internode_7001_jmx_7199_locked', 'Cassandra Inter-Node Gossip (7000/7001) & JMX (7199) Locked from Non-Cluster Subnets', 25, 'Block unencrypted TCP 7000 and JMX 7199 across all non-cluster VLANs; enforce encrypted inter-node TLS TCP 7001 between peers only.'),
    ('clickhouse_8123_9000_isolated', 'ClickHouse HTTP 8123/8443 & Native TCP 9000/9440 Isolated from WAN & User VLANs', 25, 'Block cleartext ClickHouse 8123/9000 at perimeter and user zones; enforce HTTPS 8443 and native TLS 9440 for analytics clients.'),
    ('analytics_cluster_keeper_isolated', 'ClickHouse Keeper (9181) & Inter-Server Replication (9009) Cluster-Only', 15, 'Restrict ClickHouse Keeper 9181 and inter-server replication 9009 strictly to cluster member IPs with mTLS.'),
    ('analytics_port_probes_logged_siem', 'Unauthorized TCP 7199/8123/9000/9042 Probes Logged to SOC SIEM', 10, 'Log denied connections to Cassandra JMX/CQL and ClickHouse ports to SOC SIEM for data-lake exfiltration alerting.'),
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
        raw_items = [{'device_name': 'fw-analytics-tier-01.example.com', 'cassandra_cql_9042_isolated': True, 'cassandra_internode_7001_jmx_7199_locked': True, 'clickhouse_8123_9000_isolated': True, 'analytics_cluster_keeper_isolated': True, 'analytics_port_probes_logged_siem': True}, {'device_name': 'fw-legacy-olap-02.example.net', 'cassandra_cql_9042_isolated': False, 'cassandra_internode_7001_jmx_7199_locked': False, 'clickhouse_8123_9000_isolated': False, 'analytics_cluster_keeper_isolated': False, 'analytics_port_probes_logged_siem': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV152A',
        "title": 'Enterprise Apache Cassandra (9042/7000) & ClickHouse (8123/9000) Distributed-Analytics Firewall Auditor',
        "standard": 'CIS Cloud-Native / NIST SP 800-53 SC-7 / SC-8 / OWASP Data Plane',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/cassandra9042-clickhouse8123-fw-sec/audit")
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


@router.get("/network/cassandra9042-clickhouse8123-fw-sec/report.md")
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
