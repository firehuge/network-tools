"""Enterprise Trino/Presto (8443), Hive Metastore (9083) & Thrift (10000) Lakehouse Firewall Auditor.

Standard: NIST SP 800-53 SC-7 / SC-8 / CIS Cloud Data Lakehouse Hardening
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_TRINO8443_HIVE9083_THRIFT10000_LAKEHOUSE_FW_SEC = [
    ('device_name', 'Data-lakehouse firewall or VPC gateway hostname', 'text'),
    ('trino_presto_8080_blocked_8443_tls', 'True when Trino/Presto HTTP 8080 is blocked and HTTPS 8443 is enforced', 'bool'),
    ('hive_metastore_9083_cluster_only', 'True when Hive Metastore Thrift 9083 is isolated to compute nodes', 'bool'),
    ('hiveserver2_10000_kerberos_tls_only', 'True when HiveServer2 10000 enforces TLS and Kerberos with zero WAN exposure', 'bool'),
    ('lakehouse_privatelink_egress_pinned', 'True when cloud lakehouse access is pinned over PrivateLink endpoints', 'bool'),
    ('lakehouse_plane_probes_logged_siem', 'True when unauthorized lakehouse port probes are logged to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('trino_presto_8080_blocked_8443_tls', 'Trino/Presto Cleartext HTTP 8080 Blocked; HTTPS 8443 Enforces OIDC/TLS & BI-Subnet ACL', 25, 'Block cleartext Trino/Presto TCP 8080; require HTTPS 8443 with OIDC/Kerberos authentication from vetted BI and analytics subnets only.'),
    ('hive_metastore_9083_cluster_only', 'Hive Metastore Thrift TCP 9083 Isolated Strictly to Lakehouse Compute Nodes', 25, 'Restrict Hive Metastore TCP 9083 exclusively to Spark/Trino compute clusters so unauthorized hosts cannot tamper with table metadata or S3 paths.'),
    ('hiveserver2_10000_kerberos_tls_only', 'HiveServer2 TCP 10000 Enforces TLS & SASL/Kerberos with Zero WAN Exposure', 25, 'Block public WAN and campus access to HiveServer2 TCP 10000; require encrypted JDBC/Thrift with Kerberos or LDAP-over-TLS.'),
    ('lakehouse_privatelink_egress_pinned', 'Cloud Lakehouse (Snowflake/Databricks) Access Pinned Strictly Over PrivateLink Endpoints', 15, 'Enforce VPC PrivateLink / Private Service Connect endpoints for cloud lakehouse queries and block public-endpoint bypass egress.'),
    ('lakehouse_plane_probes_logged_siem', 'Unauthorized TCP 8080/8443/9083/10000 Probes Logged to SOC SIEM', 10, 'Log denied connections targeting Trino, Hive Metastore, and HiveServer2 ports to SOC SIEM for data-lake exfiltration alerting.'),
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
        raw_items = [{'device_name': 'fw-lakehouse-01.example.com', 'trino_presto_8080_blocked_8443_tls': True, 'hive_metastore_9083_cluster_only': True, 'hiveserver2_10000_kerberos_tls_only': True, 'lakehouse_privatelink_egress_pinned': True, 'lakehouse_plane_probes_logged_siem': True}, {'device_name': 'fw-legacy-bi-02.example.net', 'trino_presto_8080_blocked_8443_tls': False, 'hive_metastore_9083_cluster_only': False, 'hiveserver2_10000_kerberos_tls_only': False, 'lakehouse_privatelink_egress_pinned': False, 'lakehouse_plane_probes_logged_siem': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV155A',
        "title": 'Enterprise Trino/Presto (8443), Hive Metastore (9083) & Thrift (10000) Lakehouse Firewall Auditor',
        "standard": 'NIST SP 800-53 SC-7 / SC-8 / CIS Cloud Data Lakehouse Hardening',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/trino8443-hive9083-thrift10000-lakehouse-fw-sec/audit")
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


@router.get("/network/trino8443-hive9083-thrift10000-lakehouse-fw-sec/report.md")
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
