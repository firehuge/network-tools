"""Enterprise Memcached (UDP/TCP 11211 51,000x Amp) & CLDAP (UDP 389) DDoS Reflection Firewall Auditor.

Standard: CISA TA18-065A / RFC 4511 / NIST SP 800-53 SC-5 / SC-7
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_MEMCACHED11211_CLDAP389_AMP_FW_SEC = [
    ('device_name', 'Firewall or data-center edge router hostname', 'text'),
    ('memcached_udp11211_blocked', 'True when Memcached UDP 11211 is blocked across all zones', 'bool'),
    ('memcached_tcp11211_segmented', 'True when Memcached TCP 11211 is restricted to app-tier subnets only', 'bool'),
    ('cldap_udp389_perimeter_blocked', 'True when CLDAP UDP 389 is blocked at perimeter and DMZ zones', 'bool'),
    ('cache_tls_sasl_enforced', 'True when cache clusters require TLS and SASL authentication', 'bool'),
    ('amp_probe_telemetry_logged', 'True when UDP 11211 and UDP 389 reflection probes are logged to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('memcached_udp11211_blocked', 'Memcached UDP 11211 Blocked Globally (Zero 51,000x Amplification Surface)', 25, 'Deny UDP 11211 across all perimeter, DMZ, and server VLANs; disable Memcached UDP listener (-U 0) on every cache node.'),
    ('memcached_tcp11211_segmented', 'Memcached TCP 11211 Isolated to App-Tier Private Subnets Only', 25, 'Restrict TCP 11211 strictly to allowlisted application-tier subnets with zero WAN or management-zone exposure.'),
    ('cldap_udp389_perimeter_blocked', 'CLDAP UDP 389 Blocked at Perimeter & DMZ Against 56x Reflection DDoS', 25, 'Deny inbound and outbound UDP 389 (CLDAP) at perimeter firewalls so Active Directory DCs cannot be abused as DDoS reflectors.'),
    ('cache_tls_sasl_enforced', 'East-West Cache Access Enforces TLS & SASL Authentication', 15, 'Require TLS 1.2+ and SASL authentication on Memcached/cache clusters to prevent unauthenticated cache poisoning or credential scraping.'),
    ('amp_probe_telemetry_logged', 'Blocked UDP 11211 & UDP 389 Reflection Probes Logged to SOC SIEM', 10, 'Log denied UDP 11211 and UDP 389 packets with source IP and payload length to SIEM for DDoS reconnaissance detection.'),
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
        raw_items = [{'device_name': 'fw-dc-core-01.example.com', 'memcached_udp11211_blocked': True, 'memcached_tcp11211_segmented': True, 'cldap_udp389_perimeter_blocked': True, 'cache_tls_sasl_enforced': True, 'amp_probe_telemetry_logged': True}, {'device_name': 'fw-legacy-cache-02.example.net', 'memcached_udp11211_blocked': False, 'memcached_tcp11211_segmented': False, 'cldap_udp389_perimeter_blocked': False, 'cache_tls_sasl_enforced': False, 'amp_probe_telemetry_logged': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV148A',
        "title": 'Enterprise Memcached (UDP/TCP 11211 51,000x Amp) & CLDAP (UDP 389) DDoS Reflection Firewall Auditor',
        "standard": 'CISA TA18-065A / RFC 4511 / NIST SP 800-53 SC-5 / SC-7',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/memcached11211-cldap389-amp-fw-sec/audit")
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


@router.get("/network/memcached11211-cldap389-amp-fw-sec/report.md")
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
