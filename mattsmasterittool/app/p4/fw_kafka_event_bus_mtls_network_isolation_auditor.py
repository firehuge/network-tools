"""Kafka & Event-Streaming Broker mTLS, SASL & Private-VPC Isolation Auditor.

Evaluates Kafka/MSK/Confluent/RabbitMQ streaming clusters for cleartext listener
disablement, mTLS + SASL/SCRAM-SHA-512 enforcement, controller/KRaft port
isolation, PrivateLink-only cross-VPC federation, and topic ACL governance.
Aligned with NIST SP 800-53 SC-8, CIS Cloud Benchmarks, and SOC 2 CC6.6.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_KAFKA_NET = [
    ("broker_cluster", "Event-streaming broker cluster name", "text"),
    ("platform", "Streaming platform (MSK, Confluent, RabbitMQ, Event Hubs)", "text"),
    ("plaintext_listener_disabled", "Cleartext PLAINTEXT broker listener disabled", "bool"),
    ("mtls_sasl_enforced", "Broker enforces mTLS or SASL/SCRAM-SHA-512 over TLS", "bool"),
    ("controller_ports_isolated", "KRaft/ZooKeeper controller ports isolated from client VLANs", "bool"),
    ("privatelink_federation_only", "Cross-VPC/partner streaming uses PrivateLink (no public IP)", "bool"),
    ("topic_acl_least_priv", "Default-deny topic ACLs and audit logging enabled", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified event-bus network findings", "text"),
]

_DEMO_BROKERS = [
    {
        "broker_cluster": "prod-orders-msk-east",
        "platform": "AWS MSK (KRaft)",
        "plaintext_listener_disabled": True,
        "mtls_sasl_enforced": True,
        "controller_ports_isolated": True,
        "privatelink_federation_only": True,
        "topic_acl_least_priv": True,
    },
    {
        "broker_cluster": "dev-telemetry-kafka-flat",
        "platform": "Self-Managed Kafka",
        "plaintext_listener_disabled": False,
        "mtls_sasl_enforced": False,
        "controller_ports_isolated": False,
        "privatelink_federation_only": False,
        "topic_acl_least_priv": False,
    },
]


def _grade(score: int) -> str:
    if score <= 10:
        return "A"
    if score <= 25:
        return "B"
    if score <= 45:
        return "C"
    if score <= 70:
        return "D"
    return "F"


def audit_kafka_event_bus_mtls(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_BROKERS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("plaintext_listener_disabled", False):
            risk += 25
            notes.append("Cleartext PLAINTEXT broker port 9092 open on network")
        if not item.get("mtls_sasl_enforced", False):
            risk += 25
            notes.append("Missing mTLS or SASL/SCRAM-SHA-512 client authentication")
        if not item.get("controller_ports_isolated", False):
            risk += 20
            notes.append("KRaft/ZooKeeper controller ports reachable from producer/consumer subnets")
        if not item.get("privatelink_federation_only", False):
            risk += 15
            notes.append("Public broker endpoints exposed instead of PrivateLink")
        if not item.get("topic_acl_least_priv", False):
            risk += 15
            notes.append("Permissive wildcard topic ACLs without audit logging")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "broker_cluster": str(item.get("broker_cluster", "unknown")),
            "platform": str(item.get("platform", "unknown")),
            "plaintext_listener_disabled": bool(item.get("plaintext_listener_disabled", False)),
            "mtls_sasl_enforced": bool(item.get("mtls_sasl_enforced", False)),
            "controller_ports_isolated": bool(item.get("controller_ports_isolated", False)),
            "privatelink_federation_only": bool(item.get("privatelink_federation_only", False)),
            "topic_acl_least_priv": bool(item.get("topic_acl_least_priv", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_kafka_event_bus_mtls_network_isolation_auditor",
        "standards": ["NIST SP 800-53 SC-8", "CIS Cloud Benchmarks", "SOC 2 CC6.6"],
        "total_clusters": len(results),
        "critical_clusters": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Kafka & Event-Streaming Broker mTLS & Network Isolation Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Clusters Audited:** {report['total_clusters']} ({report['critical_clusters']} critical)",
        "",
        "| Cluster | Platform | No Plaintext | mTLS/SASL | Ctrl Isolated | PrivateLink | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['broker_cluster']} | {r['platform']} | "
            f"{'Yes' if r['plaintext_listener_disabled'] else 'No'} | "
            f"{'Yes' if r['mtls_sasl_enforced'] else 'No'} | "
            f"{'Yes' if r['controller_ports_isolated'] else 'No'} | "
            f"{'Yes' if r['privatelink_federation_only'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/kafka-event-bus-mtls-isolation/audit")
async def api_audit_kafka_net(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_kafka_event_bus_mtls(body.get("items"))


@router.post("/network/kafka-event-bus-mtls-isolation.md", response_class=PlainTextResponse)
async def md_audit_kafka_net(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_kafka_event_bus_mtls(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
