"""IPsec IKEv2 Cookie Challenge (RFC 7296) & IKE_SA_INIT Flood Guard Firewall Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_IKEV2_COOKIE_RFC7296_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("cookie_challenge_enabled", "IKEv2 COOKIE challenge enabled (RFC 7296)", "bool"),
    ("cookie_threshold_half_open", "Half-open SA threshold triggering COOKIE", "int"),
    ("cookie_secret_rotation_min", "COOKIE secret rotation interval (minutes)", "int"),
    ("sa_init_rate_limit_pps", "IKE_SA_INIT per-source rate limit (pps)", "int"),
    ("drop_unsolicited_ikev1", "Legacy IKEv1 Aggressive Mode disabled", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_ikev2_cookie_rfc7296_records() -> list[dict[str, Any]]:
    return [{'device': 'vpn-gw-01.example.com', 'vendor': 'PAN-OS', 'mgmt_ip': '192.0.2.51', 'zone': 'wan-ipsec', 'cookie_challenge_enabled': True, 'cookie_threshold_half_open': 100, 'cookie_secret_rotation_min': 30, 'sa_init_rate_limit_pps': 25, 'drop_unsolicited_ikev1': True}, {'device': 'vpn-gw-02.example.org', 'vendor': 'FortiOS', 'mgmt_ip': '198.51.100.52', 'zone': 'branch-vpn', 'cookie_challenge_enabled': False, 'cookie_threshold_half_open': 5000, 'cookie_secret_rotation_min': 1440, 'sa_init_rate_limit_pps': 500, 'drop_unsolicited_ikev1': False}, {'device': 'edge-rtr-03.example.net', 'vendor': 'Cisco IOS-XE', 'mgmt_ip': '203.0.113.53', 'zone': 's2s-tunnel', 'cookie_challenge_enabled': True, 'cookie_threshold_half_open': 200, 'cookie_secret_rotation_min': 60, 'sa_init_rate_limit_pps': 40, 'drop_unsolicited_ikev1': True}, {'device': 'dmz-fw-04.example.com', 'vendor': 'pfSense', 'mgmt_ip': '192.0.2.54', 'zone': 'remote-access', 'cookie_challenge_enabled': True, 'cookie_threshold_half_open': 1000, 'cookie_secret_rotation_min': 180, 'sa_init_rate_limit_pps': 150, 'drop_unsolicited_ikev1': False}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("cookie_challenge_enabled")):
        passed += 1
    else:
        findings.append({"control": "cookie_challenge_enabled", "issue": "Missing IKEv2 COOKIE challenge allows spoofed-source IKE_SA_INIT state exhaustion", "remediation": "Enable RFC 7296 IKEv2 COOKIE challenge on all internet-facing IPsec gateways"})
    if 1 <= rec.get("cookie_threshold_half_open", 99999) <= 250:
        passed += 1
    else:
        findings.append({"control": "cookie_threshold_half_open", "issue": "High or unset half-open SA threshold delays COOKIE protection under UDP/500 flood", "remediation": "Set half-open SA COOKIE trigger threshold <= 250 concurrent embryonic SAs"})
    if 1 <= rec.get("cookie_secret_rotation_min", 9999) <= 60:
        passed += 1
    else:
        findings.append({"control": "cookie_secret_rotation_min", "issue": "Static or slow COOKIE secret rotation weakens stateless anti-spoofing replay defense", "remediation": "Rotate IKEv2 COOKIE HMAC secret at least every 60 minutes"})
    if 1 <= rec.get("sa_init_rate_limit_pps", 99999) <= 50:
        passed += 1
    else:
        findings.append({"control": "sa_init_rate_limit_pps", "issue": "Unthrottled IKE_SA_INIT packets enable DH group CPU exhaustion and UDP amplification", "remediation": "Apply per-source IKE_SA_INIT rate limit <= 50 pps on UDP 500/4500"})
    if bool(rec.get("drop_unsolicited_ikev1")):
        passed += 1
    else:
        findings.append({"control": "drop_unsolicited_ikev1", "issue": "Legacy IKEv1 Aggressive Mode leaks PSK hashes and lacks RFC 7296 stateless cookies", "remediation": "Disable IKEv1 Aggressive Mode and enforce IKEv2 with strong DH groups (19/20/21)"})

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


def audit_ikev2_cookie_rfc7296(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_ikev2_cookie_rfc7296_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV124B",
        "title": "IPsec IKEv2 Cookie Challenge (RFC 7296) & IKE_SA_INIT Flood Guard Firewall Auditor",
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


@router.get("/network/ikev2-cookie-rfc7296-sec", response_class=HTMLResponse)
async def page_fwv124b(request: Request) -> HTMLResponse:
    res = audit_ikev2_cookie_rfc7296()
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


@router.get("/network/ikev2-cookie-rfc7296-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv124b(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_ikev2_cookie_rfc7296()))


@router.post("/api/v1/network/ikev2-cookie-rfc7296-sec/audit")
async def api_audit_fwv124b(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_ikev2_cookie_rfc7296(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
