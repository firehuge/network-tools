"""Enterprise Legacy Daytime (13), Time (37), Sysstat (11) & Netstat (15) Info-Leak & Amplification Firewall Auditor.

Standard: RFC 867 / RFC 868 / NIST SP 800-53 CM-7 / CIS Controls v8 4.8
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_DAYTIME13_TIME37_SYSSTAT11_NETSTAT15_FW_SEC = [
    ('device_name', 'Firewall or edge router hostname', 'text'),
    ('daytime_port13_blocked', 'True when TCP/UDP 13 Daytime is blocked across perimeter and campus zones', 'bool'),
    ('time_port37_blocked', 'True when TCP/UDP 37 Time protocol is blocked globally', 'bool'),
    ('sysstat_tcp11_blocked', 'True when TCP 11 Sysstat recon port is blocked globally', 'bool'),
    ('netstat_tcp15_blocked', 'True when TCP 15 Netstat enumeration port is blocked globally', 'bool'),
    ('legacy_inetd_probes_logged', 'True when probes to legacy ports 11/13/15/37 are logged to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('daytime_port13_blocked', 'Daytime TCP/UDP 13 Blocked Across Perimeter & Internal Zones', 25, 'Deny TCP/UDP 13 (Daytime) across all firewall zones; use authenticated NTPv4/NTS for time synchronization.'),
    ('time_port37_blocked', 'Legacy Time Protocol TCP/UDP 37 Blocked Globally', 25, 'Block TCP/UDP 37 (RFC 868 Time) to prevent unauthenticated clock-skew probing and UDP reflection.'),
    ('sysstat_tcp11_blocked', 'Legacy Active-Users / Sysstat TCP 11 Recon Port Blocked', 25, 'Deny TCP 11 (systat) globally so unauthenticated remote scanners cannot enumerate running processes or logged-in users.'),
    ('netstat_tcp15_blocked', 'Legacy Netstat TCP 15 Socket-Enumeration Port Blocked', 15, 'Deny TCP 15 (netstat) globally to prevent unauthenticated remote enumeration of active host sockets and routing tables.'),
    ('legacy_inetd_probes_logged', 'Inbound & Egress Probes to Ports 11/13/15/37 Logged to SIEM', 10, 'Forward denied connection logs for legacy inetd ports 11, 13, 15, and 37 to SOC SIEM for scanner tracking.'),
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
        raw_items = [{'device_name': 'fw-perimeter-01.example.com', 'daytime_port13_blocked': True, 'time_port37_blocked': True, 'sysstat_tcp11_blocked': True, 'netstat_tcp15_blocked': True, 'legacy_inetd_probes_logged': True}, {'device_name': 'fw-legacy-dmz-02.example.net', 'daytime_port13_blocked': False, 'time_port37_blocked': False, 'sysstat_tcp11_blocked': False, 'netstat_tcp15_blocked': False, 'legacy_inetd_probes_logged': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV146A',
        "title": 'Enterprise Legacy Daytime (13), Time (37), Sysstat (11) & Netstat (15) Info-Leak & Amplification Firewall Auditor',
        "standard": 'RFC 867 / RFC 868 / NIST SP 800-53 CM-7 / CIS Controls v8 4.8',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/daytime13-time37-sysstat11-netstat15-fw-sec/audit")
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


@router.get("/network/daytime13-time37-sysstat11-netstat15-fw-sec/report.md")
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
