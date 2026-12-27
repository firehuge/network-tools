"""Enterprise Apache ActiveMQ OpenWire (61616, CVE-2023-46604) & IBM MQ (1414) Message-Queue Firewall Auditor.

Standard: CISA KEV CVE-2023-46604 / IBM MQ Security / NIST SP 800-53 SC-7 / SC-8
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_ACTIVEMQ61616_OPENWIRE_IBMMQ1414_FW_SEC = [
    ('device_name', 'Middleware/MQ-plane firewall hostname', 'text'),
    ('activemq_openwire_61616_isolated_tls', 'True when ActiveMQ OpenWire 61616 is isolated and TLS 61617 enforced', 'bool'),
    ('activemq_console_jolokia_8161_admin_only', 'True when ActiveMQ Web Console and Jolokia 8161 are admin-VRF only', 'bool'),
    ('ibmmq_1414_tls_mtls_channel_isolated', 'True when IBM MQ 1414 enforces TLS/mTLS and explicit peer CIDRs', 'bool'),
    ('mq_broker_outbound_wan_blocked', 'True when MQ broker subnets are blocked from arbitrary outbound WAN egress', 'bool'),
    ('mq_plane_probes_logged_siem', 'True when unauthorized MQ port probes are logged to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('activemq_openwire_61616_isolated_tls', 'ActiveMQ OpenWire TCP 61616 Blocked from WAN & Campus; Enforces TLS 61617 & App-Tier ACL', 25, 'Block cleartext OpenWire TCP 61616 across perimeter and campus zones to prevent CVE-2023-46604 RCE; enforce TLS 61617 strictly for app-tier IPs.'),
    ('activemq_console_jolokia_8161_admin_only', 'ActiveMQ Web Console & Jolokia JMX API (TCP 8161) Restricted Strictly to Admin PAW VRF', 25, 'Block ActiveMQ TCP 8161 from non-admin subnets to prevent unauthorized queue inspection and Jolokia MBean RCE.'),
    ('ibmmq_1414_tls_mtls_channel_isolated', 'IBM MQ Listener TCP 1414 Enforces TLS/mTLS & Explicit Queue-Manager Peer CIDRs', 25, 'Restrict IBM MQ TCP 1414 strictly to authorized queue-manager and application peer IPs with mandatory TLS channel ciphers.'),
    ('mq_broker_outbound_wan_blocked', 'ActiveMQ & IBM MQ Broker Subnets Blocked from Arbitrary Outbound Internet Egress', 15, 'Drop outbound HTTP/HTTPS/LDAP egress from MQ broker subnets so deserialization payloads cannot fetch remote XML class definitions.'),
    ('mq_plane_probes_logged_siem', 'Unauthorized TCP 1414/8161/61616 Probes Logged to SOC SIEM', 10, 'Log denied connections targeting ActiveMQ and IBM MQ ports to SOC SIEM for ransomware-exploitation detection.'),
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
        raw_items = [{'device_name': 'fw-mq-middleware-01.example.com', 'activemq_openwire_61616_isolated_tls': True, 'activemq_console_jolokia_8161_admin_only': True, 'ibmmq_1414_tls_mtls_channel_isolated': True, 'mq_broker_outbound_wan_blocked': True, 'mq_plane_probes_logged_siem': True}, {'device_name': 'fw-legacy-mq-02.example.net', 'activemq_openwire_61616_isolated_tls': False, 'activemq_console_jolokia_8161_admin_only': False, 'ibmmq_1414_tls_mtls_channel_isolated': False, 'mq_broker_outbound_wan_blocked': False, 'mq_plane_probes_logged_siem': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV157C',
        "title": 'Enterprise Apache ActiveMQ OpenWire (61616, CVE-2023-46604) & IBM MQ (1414) Message-Queue Firewall Auditor',
        "standard": 'CISA KEV CVE-2023-46604 / IBM MQ Security / NIST SP 800-53 SC-7 / SC-8',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/activemq61616-openwire-ibmmq1414-fw-sec/audit")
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


@router.get("/network/activemq61616-openwire-ibmmq1414-fw-sec/report.md")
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
