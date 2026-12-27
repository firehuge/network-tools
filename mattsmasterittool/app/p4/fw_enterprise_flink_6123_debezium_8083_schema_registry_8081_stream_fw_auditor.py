"""Enterprise Apache Flink (6123/8081), Debezium CDC (8083) & Schema Registry (8081) Stream-Processing Firewall Auditor.

Standard: OWASP API Security / Apache Flink Security / NIST SP 800-53 SC-7 / SC-8
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_FLINK6123_DEBEZIUM8083_SCHEMAREG8081_FW_SEC = [
    ('device_name', 'Stream-processing firewall hostname', 'text'),
    ('flink_8081_jar_upload_isolated', 'True when Apache Flink 8081 and JobManager 6123 are blocked from untrusted zones', 'bool'),
    ('debezium_connect_8083_isolated', 'True when Debezium/Kafka-Connect 8083 is isolated behind authenticated admin VRF', 'bool'),
    ('schema_registry_8081_mtls_enforced', 'True when Schema Registry 8081 enforces HTTPS mTLS and subnet ACLs', 'bool'),
    ('stream_worker_egress_allowlisted', 'True when Flink TaskManagers and CDC workers enforce strict egress allowlists', 'bool'),
    ('stream_plane_probes_logged_siem', 'True when unauthorized streaming-plane probes are logged to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('flink_8081_jar_upload_isolated', 'Apache Flink REST/Web UI (8081) & JobManager RPC (6123) Blocked from WAN & Non-Stream Zones', 25, 'Block Flink 8081 and 6123 from all untrusted zones to prevent unauthenticated malicious JAR upload RCE.'),
    ('debezium_connect_8083_isolated', 'Debezium / Kafka-Connect REST API (TCP 8083) Isolated Behind Authenticated Admin VRF', 25, 'Restrict Kafka Connect/Debezium REST TCP 8083 strictly to CI/CD and streaming-admin subnets with TLS client authentication.'),
    ('schema_registry_8081_mtls_enforced', 'Confluent Schema Registry (8081) Enforces HTTPS mTLS & Producer/Consumer Subnet ACLs', 25, 'Require HTTPS mTLS on Schema Registry and allow access exclusively from authorized Kafka producer/consumer application subnets.'),
    ('stream_worker_egress_allowlisted', 'Flink TaskManagers & CDC Connectors Enforce Strict Egress Allowlists', 15, 'Apply default-deny outbound firewall rules on Flink TaskManagers and CDC workers so malicious jobs cannot open reverse shells.'),
    ('stream_plane_probes_logged_siem', 'Unauthorized TCP 6123/8081/8083 Probes Logged to SOC SIEM', 10, 'Log denied connections targeting Flink, Debezium, and Schema Registry ports to SOC SIEM for JAR-upload RCE detection.'),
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
        raw_items = [{'device_name': 'fw-stream-plane-01.example.com', 'flink_8081_jar_upload_isolated': True, 'debezium_connect_8083_isolated': True, 'schema_registry_8081_mtls_enforced': True, 'stream_worker_egress_allowlisted': True, 'stream_plane_probes_logged_siem': True}, {'device_name': 'fw-legacy-cdc-02.example.org', 'flink_8081_jar_upload_isolated': False, 'debezium_connect_8083_isolated': False, 'schema_registry_8081_mtls_enforced': False, 'stream_worker_egress_allowlisted': False, 'stream_plane_probes_logged_siem': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV154D',
        "title": 'Enterprise Apache Flink (6123/8081), Debezium CDC (8083) & Schema Registry (8081) Stream-Processing Firewall Auditor',
        "standard": 'OWASP API Security / Apache Flink Security / NIST SP 800-53 SC-7 / SC-8',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/flink6123-debezium8083-schemareg8081-fw-sec/audit")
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


@router.get("/network/flink6123-debezium8083-schemareg8081-fw-sec/report.md")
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
