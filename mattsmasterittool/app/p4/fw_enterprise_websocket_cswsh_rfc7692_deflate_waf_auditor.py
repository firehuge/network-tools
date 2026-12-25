"""WebSocket CSWSH Origin Validation & RFC 7692 permessage-deflate Zip-Bomb WAF Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_WEBSOCKET_CSWSH_RFC7692_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("ws_origin_strictly_allowlisted", "WebSocket Upgrade Origin header strictly allowlisted", "bool"),
    ("wss_tls_only_enforced", "Plaintext ws:// blocked at perimeter (wss:// TLS 1.2+ only)", "bool"),
    ("rfc7692_deflate_bomb_capped", "RFC 7692 permessage-deflate disabled or decompressed size capped", "bool"),
    ("max_frame_and_idle_bounded", "Max WebSocket message size limit (KiB)", "int"),
    ("cswsh_origin_reject_siem", "Rejected WebSocket Origin & oversized-frame events alerted to SIEM", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_websocket_cswsh_rfc7692_records() -> list[dict[str, Any]]:
    return [{'device': 'waf-edge-01.example.com', 'vendor': 'Envoy', 'mgmt_ip': '192.0.2.121', 'zone': 'public-api', 'ws_origin_strictly_allowlisted': True, 'wss_tls_only_enforced': True, 'rfc7692_deflate_bomb_capped': True, 'max_frame_and_idle_bounded': 512, 'cswsh_origin_reject_siem': True}, {'device': 'revproxy-02.example.org', 'vendor': 'NGINX', 'mgmt_ip': '198.51.100.122', 'zone': 'realtime-dmz', 'ws_origin_strictly_allowlisted': False, 'wss_tls_only_enforced': False, 'rfc7692_deflate_bomb_capped': False, 'max_frame_and_idle_bounded': 65536, 'cswsh_origin_reject_siem': False}, {'device': 'adc-gw-03.example.net', 'vendor': 'F5 BIG-IP', 'mgmt_ip': '203.0.113.123', 'zone': 'app-edge', 'ws_origin_strictly_allowlisted': True, 'wss_tls_only_enforced': True, 'rfc7692_deflate_bomb_capped': True, 'max_frame_and_idle_bounded': 1024, 'cswsh_origin_reject_siem': True}, {'device': 'lb-edge-04.example.com', 'vendor': 'HAProxy', 'mgmt_ip': '192.0.2.124', 'zone': 'partner-ws', 'ws_origin_strictly_allowlisted': True, 'wss_tls_only_enforced': True, 'rfc7692_deflate_bomb_capped': False, 'max_frame_and_idle_bounded': 4096, 'cswsh_origin_reject_siem': False}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("ws_origin_strictly_allowlisted")):
        passed += 1
    else:
        findings.append({"control": "ws_origin_strictly_allowlisted", "issue": "Missing Origin validation lets malicious websites hijack authenticated sessions via Cross-Site WebSocket Hijacking (CSWSH)", "remediation": "Validate the WebSocket HTTP Upgrade Origin header against an explicit allowlist at edge WAFs"})
    if bool(rec.get("wss_tls_only_enforced")):
        passed += 1
    else:
        findings.append({"control": "wss_tls_only_enforced", "issue": "Unencrypted ws:// upgrades expose session tokens and fail transparent proxy framing checks", "remediation": "Redirect or block plaintext ws:// and enforce wss:// over TLS 1.2+/1.3 exclusively"})
    if bool(rec.get("rfc7692_deflate_bomb_capped")):
        passed += 1
    else:
        findings.append({"control": "rfc7692_deflate_bomb_capped", "issue": "Unbounded permessage-deflate compression allows tiny frames to expand into multi-gigabyte RAM zip-bombs", "remediation": "Disable permessage-deflate on untrusted WebSocket endpoints or cap decompressed message size <= 1 MiB"})
    if 1 <= rec.get("max_frame_and_idle_bounded", 999999) <= 1024:
        passed += 1
    else:
        findings.append({"control": "max_frame_and_idle_bounded", "issue": "Oversized WebSocket frames and infinite idle upgrades exhaust reverse-proxy memory and file descriptors", "remediation": "Cap WebSocket message size to <= 1024 KiB and enforce idle ping/pong timeouts"})
    if bool(rec.get("cswsh_origin_reject_siem")):
        passed += 1
    else:
        findings.append({"control": "cswsh_origin_reject_siem", "issue": "Silent WebSocket 403/1009 drops hide active CSWSH and memory-exhaustion probing", "remediation": "Log and alert rejected WebSocket Upgrade Origin checks and RFC 7692 size violations to SIEM"})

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


def audit_websocket_cswsh_rfc7692(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_websocket_cswsh_rfc7692_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV131D",
        "title": "WebSocket CSWSH Origin Validation & RFC 7692 permessage-deflate Zip-Bomb WAF Auditor",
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


@router.get("/network/websocket-cswsh-rfc7692-sec", response_class=HTMLResponse)
async def page_fwv131d(request: Request) -> HTMLResponse:
    res = audit_websocket_cswsh_rfc7692()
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


@router.get("/network/websocket-cswsh-rfc7692-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv131d(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_websocket_cswsh_rfc7692()))


@router.post("/api/v1/network/websocket-cswsh-rfc7692-sec/audit")
async def api_audit_fwv131d(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_websocket_cswsh_rfc7692(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
