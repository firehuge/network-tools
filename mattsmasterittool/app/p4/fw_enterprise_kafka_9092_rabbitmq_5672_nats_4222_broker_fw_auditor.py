"""Enterprise Apache Kafka (9092), RabbitMQ (5672/15672) & NATS (4222) Message-Broker Firewall Auditor.

Standard: CIS Cloud-Native / NIST SP 800-53 SC-7 / SC-8 / OWASP API Security
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_KAFKA9092_RABBITMQ5672_NATS4222_FW_SEC = [
    ('device_name', 'Data-center firewall or VPC security gateway hostname', 'text'),
    ('kafka_plaintext_9092_blocked', 'True when plaintext Kafka 9092 is blocked and TLS 9093 is isolated', 'bool'),
    ('rabbitmq_5672_mgmt_15672_isolated', 'True when cleartext AMQP 5672 is blocked and 15672 is admin-only', 'bool'),
    ('nats_4222_cluster_6222_isolated', 'True when NATS 4222/6222 are isolated with TLS and NKey/JWT auth', 'bool'),
    ('broker_zookeeper_2181_kraft_locked', 'True when ZooKeeper 2181 and KRaft controller ports are broker-only', 'bool'),
    ('broker_port_probes_logged_siem', 'True when unauthorized broker port probes are logged to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('kafka_plaintext_9092_blocked', 'Cleartext Kafka TCP 9092 Blocked; SASL_SSL / mTLS TCP 9093 Isolated to Producers/Consumers', 25, 'Deny plaintext Kafka TCP 9092 across all zones and restrict SASL_SSL TCP 9093 strictly to allowlisted service subnets.'),
    ('rabbitmq_5672_mgmt_15672_isolated', 'RabbitMQ Cleartext AMQP 5672 Blocked; AMQPS 5671 & Mgmt UI 15672 Segmented', 25, 'Block cleartext AMQP 5672 and isolate RabbitMQ Management UI (15672) strictly inside admin/bastion VRFs with HTTPS.'),
    ('nats_4222_cluster_6222_isolated', 'NATS Client 4222 & Cluster Route 6222 Isolated with TLS & NKey/JWT Auth', 25, 'Restrict NATS 4222 to app-tier workloads and isolate cluster/leaf-node ports (6222/7422) strictly between broker peers.'),
    ('broker_zookeeper_2181_kraft_locked', 'Kafka KRaft Controller (9094) / Legacy ZooKeeper (2181) Isolated to Broker Nodes Only', 15, 'Block ZooKeeper TCP 2181 and KRaft controller ports from all non-broker subnets to prevent metadata poisoning.'),
    ('broker_port_probes_logged_siem', 'Unauthorized Message-Broker Port Probes Logged to SOC SIEM', 10, 'Log denied TCP 2181, 4222, 5672, 9092, and 15672 probes to SIEM for event-bus exfiltration detection.'),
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
        raw_items = [{'device_name': 'fw-eventbus-01.example.com', 'kafka_plaintext_9092_blocked': True, 'rabbitmq_5672_mgmt_15672_isolated': True, 'nats_4222_cluster_6222_isolated': True, 'broker_zookeeper_2181_kraft_locked': True, 'broker_port_probes_logged_siem': True}, {'device_name': 'fw-legacy-mq-02.example.net', 'kafka_plaintext_9092_blocked': False, 'rabbitmq_5672_mgmt_15672_isolated': False, 'nats_4222_cluster_6222_isolated': False, 'broker_zookeeper_2181_kraft_locked': False, 'broker_port_probes_logged_siem': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV151A',
        "title": 'Enterprise Apache Kafka (9092), RabbitMQ (5672/15672) & NATS (4222) Message-Broker Firewall Auditor',
        "standard": 'CIS Cloud-Native / NIST SP 800-53 SC-7 / SC-8 / OWASP API Security',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/kafka9092-rabbitmq5672-nats4222-fw-sec/audit")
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


@router.get("/network/kafka9092-rabbitmq5672-nats4222-fw-sec/report.md")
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
