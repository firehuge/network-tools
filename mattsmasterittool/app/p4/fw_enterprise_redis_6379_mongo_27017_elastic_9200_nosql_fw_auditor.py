"""Enterprise Redis (TCP 6379), MongoDB (TCP 27017) & Elasticsearch (TCP 9200) NoSQL Data-Plane Perimeter Firewall Auditor.

Standard: CIS Benchmark / OWASP Cloud-Native / NIST SP 800-53 SC-7 / SC-8
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_REDIS6379_MONGO27017_ELASTIC9200_FW_SEC = [
    ('device_name', 'Data-center firewall or segmentation gateway hostname', 'text'),
    ('redis_tcp6379_isolated', 'True when Redis TCP 6379 is blocked at perimeter and isolated to app-tier', 'bool'),
    ('mongodb_tcp27017_isolated', 'True when MongoDB TCP 27017 is blocked at perimeter and user VLANs', 'bool'),
    ('elasticsearch_9200_9300_isolated', 'True when Elasticsearch 9200/9300 are restricted to cluster/SIEM subnets', 'bool'),
    ('nosql_tls_auth_enforced', 'True when NoSQL data planes enforce TLS 1.2+ and authentication', 'bool'),
    ('nosql_port_scans_logged_siem', 'True when unauthorized NoSQL port scans are logged to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('redis_tcp6379_isolated', 'Redis TCP 6379 Blocked at Perimeter & Isolated to App-Tier Subnets Only', 25, 'Block TCP 6379 at perimeter/DMZ and restrict east-west access strictly to allowlisted app-tier subnets with ACL + TLS.'),
    ('mongodb_tcp27017_isolated', 'MongoDB TCP 27017 Blocked at Perimeter & Isolated from Workstation VLANs', 25, 'Deny TCP 27017 from WAN, DMZ, and user VLANs; require SCRAM-SHA-256 and TLS 1.2+ on all replica-set connections.'),
    ('elasticsearch_9200_9300_isolated', 'Elasticsearch HTTP 9200 & Transport 9300 Isolated to Cluster/SIEM Subnets', 25, 'Restrict TCP 9200 and inter-node TCP 9300 to cluster nodes and SIEM ingestors only; never expose 9200 to untrusted zones.'),
    ('nosql_tls_auth_enforced', 'East-West NoSQL Traffic Enforces TLS 1.2+ & Strong Authentication', 15, 'Require encrypted TLS transport and strong auth/RBAC across Redis, MongoDB, and Elasticsearch data planes.'),
    ('nosql_port_scans_logged_siem', 'Unauthorized TCP 6379/27017/9200 Scans Logged to SOC SIEM', 10, 'Log denied TCP 6379, 27017, and 9200/9300 connection attempts to SOC SIEM for ransom-bot and lateral-movement alerting.'),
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
        raw_items = [{'device_name': 'fw-data-tier-01.example.com', 'redis_tcp6379_isolated': True, 'mongodb_tcp27017_isolated': True, 'elasticsearch_9200_9300_isolated': True, 'nosql_tls_auth_enforced': True, 'nosql_port_scans_logged_siem': True}, {'device_name': 'fw-legacy-nosql-02.example.net', 'redis_tcp6379_isolated': False, 'mongodb_tcp27017_isolated': False, 'elasticsearch_9200_9300_isolated': False, 'nosql_tls_auth_enforced': False, 'nosql_port_scans_logged_siem': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV150A',
        "title": 'Enterprise Redis (TCP 6379), MongoDB (TCP 27017) & Elasticsearch (TCP 9200) NoSQL Data-Plane Perimeter Firewall Auditor',
        "standard": 'CIS Benchmark / OWASP Cloud-Native / NIST SP 800-53 SC-7 / SC-8',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/redis6379-mongo27017-elastic9200-fw-sec/audit")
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


@router.get("/network/redis6379-mongo27017-elastic9200-fw-sec/report.md")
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
