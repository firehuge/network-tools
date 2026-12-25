"""QUIC Retry Token & Initial-Packet 3x Amplification Guard (RFC 9000 / RFC 9001) Edge Firewall Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_QUIC_RETRY_TOKEN_RFC9000_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("retry_token_enabled", "QUIC Retry stateless address validation enabled (RFC 9000)", "bool"),
    ("amp_limit_3x_enforced", "RFC 9000 3x anti-amplification cap enforced", "bool"),
    ("retry_key_rotation_min", "Retry token AEAD key rotation interval (minutes)", "int"),
    ("initial_pkt_min_1200b", "Minimum 1200-byte QUIC Initial packet padding verified", "bool"),
    ("retry_token_ttl_sec", "QUIC Retry token expiration TTL (seconds)", "int"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_quic_retry_token_rfc9000_records() -> list[dict[str, Any]]:
    return [{'device': 'h3-edge-01.example.com', 'vendor': 'Envoy', 'mgmt_ip': '192.0.2.81', 'zone': 'public-h3', 'retry_token_enabled': True, 'amp_limit_3x_enforced': True, 'retry_key_rotation_min': 30, 'initial_pkt_min_1200b': True, 'retry_token_ttl_sec': 15}, {'device': 'h3-edge-02.example.org', 'vendor': 'NGINX', 'mgmt_ip': '198.51.100.82', 'zone': 'dmz-cdn', 'retry_token_enabled': False, 'amp_limit_3x_enforced': False, 'retry_key_rotation_min': 1440, 'initial_pkt_min_1200b': False, 'retry_token_ttl_sec': 600}, {'device': 'adc-quic-03.example.net', 'vendor': 'F5 BIG-IP', 'mgmt_ip': '203.0.113.83', 'zone': 'partner-h3', 'retry_token_enabled': True, 'amp_limit_3x_enforced': True, 'retry_key_rotation_min': 60, 'initial_pkt_min_1200b': True, 'retry_token_ttl_sec': 30}, {'device': 'edge-fw-04.example.com', 'vendor': 'PAN-OS', 'mgmt_ip': '192.0.2.84', 'zone': 'untrust-udp443', 'retry_token_enabled': True, 'amp_limit_3x_enforced': True, 'retry_key_rotation_min': 180, 'initial_pkt_min_1200b': False, 'retry_token_ttl_sec': 120}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("retry_token_enabled")):
        passed += 1
    else:
        findings.append({"control": "retry_token_enabled", "issue": "Missing QUIC Retry address validation allows spoofed UDP/443 handshake floods", "remediation": "Enable RFC 9000 QUIC Retry tokens on internet-facing HTTP/3 load balancers and firewalls"})
    if bool(rec.get("amp_limit_3x_enforced")):
        passed += 1
    else:
        findings.append({"control": "amp_limit_3x_enforced", "issue": "Unbounded pre-validation QUIC responses turn edge proxies into UDP/443 reflection amplifiers", "remediation": "Enforce strict 3x byte amplification limit prior to client source-address validation"})
    if 1 <= rec.get("retry_key_rotation_min", 9999) <= 60:
        passed += 1
    else:
        findings.append({"control": "retry_key_rotation_min", "issue": "Static QUIC Retry AEAD keys permit long-lived token replay across spoofed flows", "remediation": "Rotate QUIC Retry AEAD token keys at least every 60 minutes"})
    if bool(rec.get("initial_pkt_min_1200b")):
        passed += 1
    else:
        findings.append({"control": "initial_pkt_min_1200b", "issue": "Accepting sub-1200-byte QUIC Initial datagrams bypasses RFC 9000 anti-amplification padding", "remediation": "Drop QUIC Initial datagrams smaller than 1200 bytes at edge UDP/443 listeners"})
    if 1 <= rec.get("retry_token_ttl_sec", 9999) <= 30:
        passed += 1
    else:
        findings.append({"control": "retry_token_ttl_sec", "issue": "Long-lived Retry tokens weaken anti-replay protection under distributed UDP floods", "remediation": "Bound QUIC Retry token validity TTL to <= 30 seconds"})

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


def audit_quic_retry_token_rfc9000(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_quic_retry_token_rfc9000_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV125A",
        "title": "QUIC Retry Token & Initial-Packet 3x Amplification Guard (RFC 9000 / RFC 9001) Edge Firewall Auditor",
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


@router.get("/network/quic-retry-token-rfc9000-sec", response_class=HTMLResponse)
async def page_fwv125a(request: Request) -> HTMLResponse:
    res = audit_quic_retry_token_rfc9000()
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


@router.get("/network/quic-retry-token-rfc9000-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv125a(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_quic_retry_token_rfc9000()))


@router.post("/api/v1/network/quic-retry-token-rfc9000-sec/audit")
async def api_audit_fwv125a(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_quic_retry_token_rfc9000(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
