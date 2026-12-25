"""TCP ISN Randomization (RFC 6528) & Blind In-Window Reset/SYN (RFC 5961) Firewall Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_TCP_ISN_RFC6528_BLIND_RESET_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("rfc6528_isn_randomization", "RFC 6528 keyed-hash TCP ISN randomization enabled at firewall/ADC", "bool"),
    ("rfc5961_exact_rst_validation", "RFC 5961 exact-sequence RST validation & challenge-ACK enforced", "bool"),
    ("challenge_ack_rate_limited", "RFC 5961 challenge-ACK global rate limit hardened against side-channel", "bool"),
    ("syn_in_established_challenged", "In-window SYN on ESTABLISHED sessions challenged rather than reset", "bool"),
    ("tcp_spoof_reset_siem", "High-rate out-of-window RST/SYN blind-injection attempts alerted to SIEM", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_tcp_isn_rfc6528_blind_reset_records() -> list[dict[str, Any]]:
    return [{'device': 'edge-fw-01.example.com', 'vendor': 'PAN-OS', 'mgmt_ip': '192.0.2.181', 'zone': 'inet-edge', 'rfc6528_isn_randomization': True, 'rfc5961_exact_rst_validation': True, 'challenge_ack_rate_limited': True, 'syn_in_established_challenged': True, 'tcp_spoof_reset_siem': True}, {'device': 'legacy-adc-02.example.org', 'vendor': 'F5 BIG-IP', 'mgmt_ip': '198.51.100.182', 'zone': 'dmz-vip', 'rfc6528_isn_randomization': False, 'rfc5961_exact_rst_validation': False, 'challenge_ack_rate_limited': False, 'syn_in_established_challenged': False, 'tcp_spoof_reset_siem': False}, {'device': 'hq-fw-03.example.net', 'vendor': 'FortiOS', 'mgmt_ip': '203.0.113.183', 'zone': 'ext-edge', 'rfc6528_isn_randomization': True, 'rfc5961_exact_rst_validation': True, 'challenge_ack_rate_limited': True, 'syn_in_established_challenged': True, 'tcp_spoof_reset_siem': True}, {'device': 'branch-fw-04.example.com', 'vendor': 'Cisco FTD', 'mgmt_ip': '192.0.2.184', 'zone': 'branch-wan', 'rfc6528_isn_randomization': True, 'rfc5961_exact_rst_validation': True, 'challenge_ack_rate_limited': False, 'syn_in_established_challenged': False, 'tcp_spoof_reset_siem': True}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("rfc6528_isn_randomization")):
        passed += 1
    else:
        findings.append({"control": "rfc6528_isn_randomization", "issue": "Predictable TCP ISNs allow off-path attackers to spoof connections and inject malicious payloads", "remediation": "Enable RFC 6528 cryptographic TCP ISN randomization on all perimeter firewalls and load balancers"})
    if bool(rec.get("rfc5961_exact_rst_validation")):
        passed += 1
    else:
        findings.append({"control": "rfc5961_exact_rst_validation", "issue": "Accepting any in-window RST enables blind off-path teardown of long-lived BGP and TLS sessions", "remediation": "Enforce RFC 5961 exact-sequence RST checks and challenge-ACKs for in-window non-exact resets"})
    if bool(rec.get("challenge_ack_rate_limited")):
        passed += 1
    else:
        findings.append({"control": "challenge_ack_rate_limited", "issue": "Unbounded or overly tight global challenge-ACK limits leak TCP sequence state (CVE-2016-5696)", "remediation": "Use per-connection or randomized challenge-ACK limits to prevent off-path sequence inference"})
    if bool(rec.get("syn_in_established_challenged")):
        passed += 1
    else:
        findings.append({"control": "syn_in_established_challenged", "issue": "Accepting spoofed in-window SYNs terminates active enterprise TCP sessions without authentication", "remediation": "Enforce RFC 5961 challenge-ACK handling for unexpected SYNs on established TCP connections"})
    if bool(rec.get("tcp_spoof_reset_siem")):
        passed += 1
    else:
        findings.append({"control": "tcp_spoof_reset_siem", "issue": "Silent TCP anomaly drops hide active off-path BGP/session-hijack probing", "remediation": "Log and alert sustained out-of-window RST/SYN bursts to SIEM"})

    total = 5
    score = int(round((passed / total) * 100)) if total else 100
    if score == 100:
        risk_level = "low"
    elif score >= 80:
        risk_level = "medium"
    elif score >= 40:
        risk_level = "high"
    else:
        risk_level = "critical"
    out = dict(rec)
    out.update({
        "passed_controls": passed,
        "total_controls": total,
        "score": score,
        "risk_level": risk_level,
        "findings_count": len(findings),
        "findings": findings,
    })
    return out


def audit_tcp_isn_rfc6528_blind_reset(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_tcp_isn_rfc6528_blind_reset_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV133B",
        "title": "TCP ISN Randomization (RFC 6528) & Blind In-Window Reset/SYN (RFC 5961) Firewall Auditor",
        "device_count": len(items),
        "average_score": avg_score,
        "critical_count": critical_count,
        "high_count": high_count,
        "items": items,
    }


def _render_markdown(result: dict[str, Any]) -> str:
    lines = [
        f"# {result['title']}",
        "",
        f"- **Devices Audited:** {result['device_count']}",
        f"- **Average Score:** {result['average_score']}%",
        f"- **Critical / High:** {result['critical_count']} / {result['high_count']}",
        "",
        "| Device | Vendor | IP | Zone | Score | Risk | Findings |",
        "| --- | --- | --- | --- | ---: | --- | ---: |",
    ]
    for it in result["items"]:
        lines.append(
            f"| {it['device']} | {it['vendor']} | {it['mgmt_ip']} | {it['zone']} | {it['score']}% | {it['risk_level']} | {it['findings_count']} |"
        )
    return "\n".join(lines) + "\n"


@router.get("/network/tcp-isn-rfc6528-blind-reset-sec", response_class=HTMLResponse)
async def page_fwv133b(request: Request) -> HTMLResponse:
    res = audit_tcp_isn_rfc6528_blind_reset()
    rows = []
    for it in res["items"]:
        rows.append(
            "<tr>"
            f"<td>{it['device']}</td>"
            f"<td>{it['vendor']}</td>"
            f"<td>{it['mgmt_ip']}</td>"
            f"<td>{it['zone']}</td>"
            f"<td>{it['score']}%</td>"
            f"<td>{it['risk_level']}</td>"
            f"<td>{it['findings_count']}</td>"
            "</tr>"
        )
    html = (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        f"<title>{res['title']}</title></head><body>"
        f"<h1>{res['title']}</h1>"
        f"<p>Devices: {res['device_count']} | Average Score: {res['average_score']}%</p>"
        "<table><thead><tr>"
        "<th scope=\"col\">Device</th><th scope=\"col\">Vendor</th>"
        "<th scope=\"col\">IP</th><th scope=\"col\">Zone</th>"
        "<th scope=\"col\">Score</th><th scope=\"col\">Risk</th>"
        "<th scope=\"col\">Findings</th></tr></thead><tbody>"
        + "".join(rows)
        + "</tbody></table></body></html>"
    )
    return HTMLResponse(content=html)


@router.get("/network/tcp-isn-rfc6528-blind-reset-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv133b(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_tcp_isn_rfc6528_blind_reset()))


@router.post("/api/v1/network/tcp-isn-rfc6528-blind-reset-sec/audit")
async def api_audit_fwv133b(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_tcp_isn_rfc6528_blind_reset(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
