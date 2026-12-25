"""HTTP Alt-Svc (RFC 7838) Cache-Poisoning & Unauthorized-Origin Redirect Perimeter Proxy Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_HTTP_ALTSVC_RFC7838_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("upstream_altsvc_stripped", "Untrusted upstream Alt-Svc headers stripped at edge proxy", "bool"),
    ("altsvc_same_host_only", "Alt-Svc targets restricted to same-host / allowlisted ports", "bool"),
    ("altsvc_max_age_capped", "Alt-Svc ma= cache max-age (seconds)", "int"),
    ("altsvc_persist_disabled", "Alt-Svc persist=1 disabled across network changes", "bool"),
    ("altsvc_clear_rollback_ready", "Alt-Svc clear rollback header tested in runbook", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_http_altsvc_rfc7838_records() -> list[dict[str, Any]]:
    return [{'device': 'edge-waf-01.example.com', 'vendor': 'Envoy', 'mgmt_ip': '192.0.2.131', 'zone': 'public-web', 'upstream_altsvc_stripped': True, 'altsvc_same_host_only': True, 'altsvc_max_age_capped': 3600, 'altsvc_persist_disabled': True, 'altsvc_clear_rollback_ready': True}, {'device': 'revproxy-02.example.org', 'vendor': 'NGINX', 'mgmt_ip': '198.51.100.132', 'zone': 'api-dmz', 'upstream_altsvc_stripped': False, 'altsvc_same_host_only': False, 'altsvc_max_age_capped': 2592000, 'altsvc_persist_disabled': False, 'altsvc_clear_rollback_ready': False}, {'device': 'adc-gw-03.example.net', 'vendor': 'F5 BIG-IP', 'mgmt_ip': '203.0.113.133', 'zone': 'partner-web', 'upstream_altsvc_stripped': True, 'altsvc_same_host_only': True, 'altsvc_max_age_capped': 86400, 'altsvc_persist_disabled': True, 'altsvc_clear_rollback_ready': True}, {'device': 'edge-lb-04.example.com', 'vendor': 'HAProxy', 'mgmt_ip': '192.0.2.134', 'zone': 'app-ingress', 'upstream_altsvc_stripped': True, 'altsvc_same_host_only': False, 'altsvc_max_age_capped': 604800, 'altsvc_persist_disabled': True, 'altsvc_clear_rollback_ready': False}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("upstream_altsvc_stripped")):
        passed += 1
    else:
        findings.append({"control": "upstream_altsvc_stripped", "issue": "Forwarding untrusted backend Alt-Svc headers allows origin-cache poisoning and traffic hijacking", "remediation": "Strip backend Alt-Svc headers at edge reverse proxies unless explicitly allowlisted"})
    if bool(rec.get("altsvc_same_host_only")):
        passed += 1
    else:
        findings.append({"control": "altsvc_same_host_only", "issue": "Cross-host or arbitrary-port Alt-Svc redirects steer browsers past WAF and TLS inspection", "remediation": "Restrict advertised Alt-Svc targets to same-host :443 (h3=:443) only"})
    if 1 <= rec.get("altsvc_max_age_capped", 9999999) <= 86400:
        passed += 1
    else:
        findings.append({"control": "altsvc_max_age_capped", "issue": "Excessive Alt-Svc max-age pins clients to stale or compromised alternate endpoints for weeks", "remediation": "Cap Alt-Svc ma= parameter to <= 86400 seconds (24 hours)"})
    if bool(rec.get("altsvc_persist_disabled")):
        passed += 1
    else:
        findings.append({"control": "altsvc_persist_disabled", "issue": "Setting persist=1 retains alternate-service mappings across VPN/network transitions", "remediation": "Omit persist=1 from public Alt-Svc response headers"})
    if bool(rec.get("altsvc_clear_rollback_ready")):
        passed += 1
    else:
        findings.append({"control": "altsvc_clear_rollback_ready", "issue": "Lack of Alt-Svc: clear capability delays emergency HTTP/3 rollback during edge incidents", "remediation": "Verify edge WAF/CDN can emit Alt-Svc: clear immediately during incident rollback"})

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


def audit_http_altsvc_rfc7838(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_http_altsvc_rfc7838_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV126A",
        "title": "HTTP Alt-Svc (RFC 7838) Cache-Poisoning & Unauthorized-Origin Redirect Perimeter Proxy Auditor",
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


@router.get("/network/http-altsvc-rfc7838-sec", response_class=HTMLResponse)
async def page_fwv126a(request: Request) -> HTMLResponse:
    res = audit_http_altsvc_rfc7838()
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


@router.get("/network/http-altsvc-rfc7838-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv126a(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_http_altsvc_rfc7838()))


@router.post("/api/v1/network/http-altsvc-rfc7838-sec/audit")
async def api_audit_fwv126a(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_http_altsvc_rfc7838(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
