"""Enterprise Oracle WebLogic T3/IIOP (7001), WildFly/JBoss (9990) & Tomcat Manager App-Server Firewall Auditor.

Standard: CISA KEV WebLogic/Ghostcat / OWASP AppServer Hardening / NIST SP 800-53 SC-7
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_WEBLOGIC7001_T3_WILDFLY9990_TOMCAT_MGR_FW_SEC = [
    ('device_name', 'Application-tier firewall or edge WAF hostname', 'text'),
    ('weblogic_t3_iiop_7001_console_blocked', 'True when WebLogic T3/IIOP 7001/7002 and /console are blocked from WAN/campus', 'bool'),
    ('wildfly_jboss_9990_admin_isolated', 'True when WildFly/JBoss management 9990/9993 is restricted to admin VRF', 'bool'),
    ('tomcat_manager_and_ajp_8009_blocked', 'True when Tomcat /manager and AJP 8009 Ghostcat are blocked', 'bool'),
    ('java_appserver_jndi_ldap_egress_blocked', 'True when Java app-server subnets block outbound WAN LDAP/RMI JNDI egress', 'bool'),
    ('appserver_admin_probes_logged_siem', 'True when blocked app-server admin probes are logged to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('weblogic_t3_iiop_7001_console_blocked', 'Oracle WebLogic T3/IIOP (7001/7002) & /console Paths Blocked from WAN & Campus', 25, 'Drop WebLogic T3/T3S/IIOP protocol traffic and /console URL paths at perimeter firewalls and WAFs to block unauthenticated RCE.'),
    ('wildfly_jboss_9990_admin_isolated', 'WildFly/JBoss Management Interface (TCP 9990/9993) Restricted Strictly to Admin PAW VRF', 25, 'Block TCP 9990 and 9993 from all non-admin subnets so attackers cannot deploy malicious WAR payloads.'),
    ('tomcat_manager_and_ajp_8009_blocked', 'Apache Tomcat /manager, /host-manager & AJP Connector (TCP 8009 Ghostcat) Blocked', 25, 'Block AJP TCP 8009 (CVE-2020-1938 Ghostcat) across untrusted subnets and drop /manager and /host-manager at the edge WAF.'),
    ('java_appserver_jndi_ldap_egress_blocked', 'Java App-Server Subnets Blocked from Outbound LDAP (389/636) & RMI (1099) WAN Egress', 15, 'Enforce outbound deny rules for LDAP, LDAPS, RMI, and arbitrary WAN HTTP from Java app-server VLANs to neutralize JNDI RCE callbacks.'),
    ('appserver_admin_probes_logged_siem', 'Blocked T3/IIOP, AJP 8009, /console & /manager Probes Logged to SOC SIEM', 10, 'Log all denied WebLogic, WildFly, and Tomcat management probes to SOC SIEM for automated exploit-scanner alerting.'),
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
        raw_items = [{'device_name': 'waf-appserver-tier-01.example.com', 'weblogic_t3_iiop_7001_console_blocked': True, 'wildfly_jboss_9990_admin_isolated': True, 'tomcat_manager_and_ajp_8009_blocked': True, 'java_appserver_jndi_ldap_egress_blocked': True, 'appserver_admin_probes_logged_siem': True}, {'device_name': 'waf-legacy-java-02.example.org', 'weblogic_t3_iiop_7001_console_blocked': False, 'wildfly_jboss_9990_admin_isolated': False, 'tomcat_manager_and_ajp_8009_blocked': False, 'java_appserver_jndi_ldap_egress_blocked': False, 'appserver_admin_probes_logged_siem': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV157D',
        "title": 'Enterprise Oracle WebLogic T3/IIOP (7001), WildFly/JBoss (9990) & Tomcat Manager App-Server Firewall Auditor',
        "standard": 'CISA KEV WebLogic/Ghostcat / OWASP AppServer Hardening / NIST SP 800-53 SC-7',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/weblogic7001-t3-wildfly9990-tomcat-mgr-fw-sec/audit")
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


@router.get("/network/weblogic7001-t3-wildfly9990-tomcat-mgr-fw-sec/report.md")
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
