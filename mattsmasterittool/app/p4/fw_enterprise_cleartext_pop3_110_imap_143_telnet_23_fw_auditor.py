"""Enterprise Cleartext POP3 (TCP 110), IMAP (TCP 143) & Telnet (TCP 23) Credential-Exposure Firewall Auditor.

Standard: RFC 8314 / NIST SP 800-53 SC-8 / CIS Controls v8 3.10
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_CLEARTEXT_POP3_IMAP_TELNET_FW_SEC = [
    ('device_name', 'Firewall or security gateway hostname', 'text'),
    ('pop3_tcp110_blocked', 'True when TCP 110 cleartext POP3 is denied across perimeter and campus zones', 'bool'),
    ('imap_tcp143_blocked', 'True when TCP 143 cleartext IMAP is denied and IMAPS 993 is enforced', 'bool'),
    ('telnet_tcp23_blocked', 'True when TCP 23 Telnet is blocked globally in favor of SSHv2', 'bool'),
    ('starttls_downgrade_stripped', 'True when IPS/DPI blocks plaintext AUTH and STARTTLS downgrade attempts', 'bool'),
    ('egress_legacy_mail_logged', 'True when denied TCP 23/110/143 attempts are forwarded to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('pop3_tcp110_blocked', 'POP3 TCP 110 Cleartext Mail Blocked at Perimeter & Internal Zones', 25, 'Block TCP 110 (POP3) across all untrusted and campus zones; migrate clients to implicit TLS POP3S (TCP 995) per RFC 8314.'),
    ('imap_tcp143_blocked', 'IMAP TCP 143 Cleartext Mail Blocked & IMAPS 993 Enforced', 25, 'Block TCP 143 (IMAP) and enforce implicit TLS IMAPS (TCP 993) with TLS 1.2+ and AEAD cipher suites.'),
    ('telnet_tcp23_blocked', 'Telnet TCP 23 Management & Transit Blocked Globally', 25, 'Deny TCP 23 (Telnet) across WAN, DMZ, and OOB management VRFs; require SSHv2 with FIPS-validated algorithms.'),
    ('starttls_downgrade_stripped', 'STARTTLS Cleartext Stripping & Plaintext AUTH Alerts Enabled', 15, 'Enable IPS/DPI signatures to alert and drop plaintext USER/PASS/LOGIN exchanges and STARTTLS downgrade tampering.'),
    ('egress_legacy_mail_logged', 'Egress Cleartext Mail & Telnet Connection Attempts Logged to SIEM', 10, 'Log denied TCP 23/110/143 flows with source host and user identity to SIEM for legacy client decommissioning.'),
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
        raw_items = [{'device_name': 'fw-edge-primary-01.example.com', 'pop3_tcp110_blocked': True, 'imap_tcp143_blocked': True, 'telnet_tcp23_blocked': True, 'starttls_downgrade_stripped': True, 'egress_legacy_mail_logged': True}, {'device_name': 'fw-branch-legacy-02.example.net', 'pop3_tcp110_blocked': False, 'imap_tcp143_blocked': False, 'telnet_tcp23_blocked': False, 'starttls_downgrade_stripped': False, 'egress_legacy_mail_logged': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV145A',
        "title": 'Enterprise Cleartext POP3 (TCP 110), IMAP (TCP 143) & Telnet (TCP 23) Credential-Exposure Firewall Auditor',
        "standard": 'RFC 8314 / NIST SP 800-53 SC-8 / CIS Controls v8 3.10',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/cleartext-pop3-imap-telnet-fw-sec/audit")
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


@router.get("/network/cleartext-pop3-imap-telnet-fw-sec/report.md")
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
