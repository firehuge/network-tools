"""Enterprise SAP NetWeaver (3200/3300/3600), SAP Router (3299) & RFC Gateway ERP-Core Firewall Auditor.

Standard: SAP Security Baseline / CISA AA21-096A / Onapsis 10KBLAZE Mitigation / NIST SP 800-53 SC-7
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_SAP_NETWEAVER3200_RFC3300_SAPROUTER3299_FW_SEC = [
    ('device_name', 'ERP-core segmentation firewall hostname', 'text'),
    ('sap_rfc_gw_3300_msg_3600_isolated', 'True when SAP RFC Gateway 3300-3399 and Message Server 3600-3699 are isolated', 'bool'),
    ('sap_router_3299_acl_snc_enforced', 'True when SAProuter 3299 enforces SNC and explicit peer IP ACLs', 'bool'),
    ('sap_dispatcher_3200_snc_tls_only', 'True when SAP Dispatcher and ICM enforce SNC/HTTPS only', 'bool'),
    ('erp_core_db_hana_30015_segmented', 'True when SAP HANA 30015 and ERP DB ports are isolated to app servers', 'bool'),
    ('sap_erp_probes_logged_siem', 'True when unauthorized SAP ERP port probes are logged to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('sap_rfc_gw_3300_msg_3600_isolated', 'SAP RFC Gateway (3300-3399) & Message Server (3600-3699) Blocked from Campus & WAN', 25, 'Block SAP RFC Gateway 3300-3399 and Message Server 3600-3699 from user and WAN zones to mitigate 10KBLAZE unauthenticated RCE.'),
    ('sap_router_3299_acl_snc_enforced', 'SAProuter TCP 3299 Enforces Strict Route-Permission Table, SNC & Explicit Peer IPs', 25, 'Never expose wildcard SAProuter TCP 3299; restrict strictly to SAP Support SNC peers with explicit source/destination IP ACLs.'),
    ('sap_dispatcher_3200_snc_tls_only', 'SAP Dispatcher (3200-3299) & ICM Web (8000/44300) Enforce SNC/HTTPS Only', 25, 'Block cleartext SAP HTTP 8000 and unencrypted DIAG traffic; require SNC encryption and HTTPS 44300 via Web Dispatcher.'),
    ('erp_core_db_hana_30015_segmented', 'SAP HANA SQL (30015) & ERP Core Database Subnets Isolated Strictly to App Servers', 15, 'Restrict SAP HANA TCP 30015/30013 and ERP DB ports strictly to authenticated SAP application server IPs.'),
    ('sap_erp_probes_logged_siem', 'Unauthorized SAP Port Probes (3200/3299/3300/3600/30015) Logged to SOC SIEM', 10, 'Log denied connections targeting SAP ERP core ports to SOC SIEM for immediate financial-system intrusion alerting.'),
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
        raw_items = [{'device_name': 'fw-erp-sap-01.example.com', 'sap_rfc_gw_3300_msg_3600_isolated': True, 'sap_router_3299_acl_snc_enforced': True, 'sap_dispatcher_3200_snc_tls_only': True, 'erp_core_db_hana_30015_segmented': True, 'sap_erp_probes_logged_siem': True}, {'device_name': 'fw-legacy-erp-02.example.net', 'sap_rfc_gw_3300_msg_3600_isolated': False, 'sap_router_3299_acl_snc_enforced': False, 'sap_dispatcher_3200_snc_tls_only': False, 'erp_core_db_hana_30015_segmented': False, 'sap_erp_probes_logged_siem': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV154C',
        "title": 'Enterprise SAP NetWeaver (3200/3300/3600), SAP Router (3299) & RFC Gateway ERP-Core Firewall Auditor',
        "standard": 'SAP Security Baseline / CISA AA21-096A / Onapsis 10KBLAZE Mitigation / NIST SP 800-53 SC-7',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/sap-netweaver3200-rfc3300-saprouter3299-fw-sec/audit")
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


@router.get("/network/sap-netweaver3200-rfc3300-saprouter3299-fw-sec/report.md")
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
