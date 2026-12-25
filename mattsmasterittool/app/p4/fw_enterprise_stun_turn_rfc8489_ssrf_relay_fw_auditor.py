"""STUN/TURN (RFC 8489 / RFC 8656) WebRTC Relay SSRF & Internal-IP Bypass Firewall Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_STUN_TURN_RFC8489_SSRF_RELAY_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("turn_private_cidr_denied", "TURN relay denies peer allocations to RFC 1918, loopback & link-local CIDRs", "bool"),
    ("turn_long_term_auth_required", "RFC 8489/8656 ephemeral HMAC-SHA1/256 REST credentials enforced (no anonymous relay)", "bool"),
    ("turns_tls_5349_enforced", "TURN over TLS (TURNS TCP 5349) / DTLS preferred over cleartext UDP 3478", "bool"),
    ("turn_relay_port_range_bounded", "TURN ephemeral UDP relay port range tightly scoped and isolated in DMZ", "bool"),
    ("turn_ssrf_denied_siem", "Blocked TURN CreatePermission internal-IP SSRF probes alerted to SIEM", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_stun_turn_rfc8489_ssrf_relay_records() -> list[dict[str, Any]]:
    return [{'device': 'turn-dmz-01.example.com', 'vendor': 'coturn', 'mgmt_ip': '192.0.2.21', 'zone': 'webrtc-dmz', 'turn_private_cidr_denied': True, 'turn_long_term_auth_required': True, 'turns_tls_5349_enforced': True, 'turn_relay_port_range_bounded': True, 'turn_ssrf_denied_siem': True}, {'device': 'rtc-gw-02.example.org', 'vendor': 'PAN-OS', 'mgmt_ip': '198.51.100.22', 'zone': 'voice-dmz', 'turn_private_cidr_denied': False, 'turn_long_term_auth_required': False, 'turns_tls_5349_enforced': False, 'turn_relay_port_range_bounded': False, 'turn_ssrf_denied_siem': False}, {'device': 'edge-turn-03.example.net', 'vendor': 'FortiOS', 'mgmt_ip': '203.0.113.23', 'zone': 'ext-rtc', 'turn_private_cidr_denied': True, 'turn_long_term_auth_required': True, 'turns_tls_5349_enforced': True, 'turn_relay_port_range_bounded': True, 'turn_ssrf_denied_siem': True}, {'device': 'media-gw-04.example.com', 'vendor': 'F5 BIG-IP', 'mgmt_ip': '192.0.2.24', 'zone': 'collab-dmz', 'turn_private_cidr_denied': True, 'turn_long_term_auth_required': True, 'turns_tls_5349_enforced': False, 'turn_relay_port_range_bounded': False, 'turn_ssrf_denied_siem': True}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("turn_private_cidr_denied")):
        passed += 1
    else:
        findings.append({"control": "turn_private_cidr_denied", "issue": "Open TURN relays allow remote attackers to pivot into internal metadata services and LAN hosts via CreatePermission", "remediation": "Configure explicit denied-peer-ip blocks for loopback, RFC 1918, link-local, and internal VLANs on every TURN server"})
    if bool(rec.get("turn_long_term_auth_required")):
        passed += 1
    else:
        findings.append({"control": "turn_long_term_auth_required", "issue": "Unauthenticated TURN relays become open DDoS/proxy bridges for external attackers", "remediation": "Require short-lived HMAC-signed TURN credentials with <= 24h TTL and disable anonymous relay"})
    if bool(rec.get("turns_tls_5349_enforced")):
        passed += 1
    else:
        findings.append({"control": "turns_tls_5349_enforced", "issue": "Plaintext STUN/TURN exposes session metadata and allows trivial on-path hijacking", "remediation": "Enforce TURNS (TLS 1.2+/1.3 on TCP 5349) with valid CA-signed certificates"})
    if bool(rec.get("turn_relay_port_range_bounded")):
        passed += 1
    else:
        findings.append({"control": "turn_relay_port_range_bounded", "issue": "Wide unrestricted TURN relay ranges bypass perimeter firewall port segmentation", "remediation": "Pin TURN relay allocation ports to a dedicated DMZ range with egress restricted to external peers only"})
    if bool(rec.get("turn_ssrf_denied_siem")):
        passed += 1
    else:
        findings.append({"control": "turn_ssrf_denied_siem", "issue": "Silent TURN permission denials hide active external SSRF pivoting attempts", "remediation": "Log and alert denied TURN peer-IP allocations targeting internal or metadata addresses to SIEM"})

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


def audit_stun_turn_rfc8489_ssrf_relay(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_stun_turn_rfc8489_ssrf_relay_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV135B",
        "title": "STUN/TURN (RFC 8489 / RFC 8656) WebRTC Relay SSRF & Internal-IP Bypass Firewall Auditor",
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


@router.get("/network/stun-turn-rfc8489-ssrf-relay-sec", response_class=HTMLResponse)
async def page_fwv135b(request: Request) -> HTMLResponse:
    res = audit_stun_turn_rfc8489_ssrf_relay()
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


@router.get("/network/stun-turn-rfc8489-ssrf-relay-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv135b(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_stun_turn_rfc8489_ssrf_relay()))


@router.post("/api/v1/network/stun-turn-rfc8489-ssrf-relay-sec/audit")
async def api_audit_fwv135b(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_stun_turn_rfc8489_ssrf_relay(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
