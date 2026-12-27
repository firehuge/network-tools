"""Enterprise Apache ZooKeeper (2181/2888/3888) & Alibaba Nacos (8848/9848) Coordination-Plane Firewall Auditor.

Standard: OWASP API Security / Apache ZooKeeper Security / NIST SP 800-53 SC-7 / SC-8
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_ZOOKEEPER2181_NACOS8848_COORDINATION_FW_SEC = [
    ('device_name', 'Service-coordination firewall hostname', 'text'),
    ('zookeeper_2181_4lw_isolated_tls', 'True when ZooKeeper 2181/2281 is isolated to quorum consumers with TLS', 'bool'),
    ('zookeeper_peer_2888_3888_quorum_only', 'True when ZooKeeper peer ports 2888/3888 are ensemble-only', 'bool'),
    ('nacos_8848_9848_auth_isolated', 'True when Nacos 8848/9848 and Raft 7848 are isolated from WAN', 'bool'),
    ('coordination_admin_8080_blocked', 'True when ZooKeeper AdminServer 8080 and JMX endpoints are blocked', 'bool'),
    ('coordination_plane_probes_logged', 'True when unauthorized coordination-plane probes are logged to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('zookeeper_2181_4lw_isolated_tls', 'ZooKeeper Client TCP 2181/2281 Isolated to Quorum Consumers with TLS & 4LW Disabled', 25, 'Block ZooKeeper TCP 2181 from WAN and campus zones; enforce TLS client port 2281 and restrict strictly to authorized broker/app IPs.'),
    ('zookeeper_peer_2888_3888_quorum_only', 'ZooKeeper Follower (2888) & Leader-Election (3888) Ports Restricted Strictly to Ensemble Peers', 25, 'Allow TCP 2888 and 3888 exclusively between ZooKeeper ensemble member IPs with Quorum TLS enabled.'),
    ('nacos_8848_9848_auth_isolated', 'Nacos HTTP (8848) & gRPC (9848/9849) Isolated from WAN with Auth & Raft 7848 Locked', 25, 'Block public and campus access to Nacos 8848, 9848, and Raft 7848 to prevent unauthenticated config/secret extraction and RCE.'),
    ('coordination_admin_8080_blocked', 'ZooKeeper Jetty AdminServer (8080) & JMX Endpoints Blocked Across Non-Admin Subnets', 15, 'Deny access to ZooKeeper AdminServer 8080 and JMX monitoring ports from all non-monitoring/non-admin subnets.'),
    ('coordination_plane_probes_logged', 'Unauthorized TCP 2181/2888/3888/8848/9848 Probes Logged to SOC SIEM', 10, 'Log denied connections targeting ZooKeeper and Nacos coordination ports to SOC SIEM for distributed-config tampering alerts.'),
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
        raw_items = [{'device_name': 'fw-coord-plane-01.example.com', 'zookeeper_2181_4lw_isolated_tls': True, 'zookeeper_peer_2888_3888_quorum_only': True, 'nacos_8848_9848_auth_isolated': True, 'coordination_admin_8080_blocked': True, 'coordination_plane_probes_logged': True}, {'device_name': 'fw-legacy-zk-02.example.org', 'zookeeper_2181_4lw_isolated_tls': False, 'zookeeper_peer_2888_3888_quorum_only': False, 'nacos_8848_9848_auth_isolated': False, 'coordination_admin_8080_blocked': False, 'coordination_plane_probes_logged': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV155D',
        "title": 'Enterprise Apache ZooKeeper (2181/2888/3888) & Alibaba Nacos (8848/9848) Coordination-Plane Firewall Auditor',
        "standard": 'OWASP API Security / Apache ZooKeeper Security / NIST SP 800-53 SC-7 / SC-8',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/zookeeper2181-nacos8848-coordination-fw-sec/audit")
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


@router.get("/network/zookeeper2181-nacos8848-coordination-fw-sec/report.md")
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
