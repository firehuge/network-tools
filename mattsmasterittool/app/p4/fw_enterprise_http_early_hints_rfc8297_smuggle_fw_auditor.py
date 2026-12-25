"""HTTP 103 Early Hints (RFC 8297) Preload-Smuggling & Header-Desync Perimeter Proxy Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_HTTP_EARLY_HINTS_RFC8297_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("h11_103_stripped", "103 Early Hints stripped on HTTP/1.1 client connections", "bool"),
    ("link_preload_allowlisted", "103 Link preload/preconnect origins strictly allowlisted", "bool"),
    ("max_103_responses_capped", "Max 103 interim responses permitted per request", "int"),
    ("csp_preserved_on_final", "Final response CSP enforced alongside 103 Early Hints", "bool"),
    ("untrusted_backend_103_blocked", "Untrusted upstream 103 interim responses blocked by default", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_http_early_hints_rfc8297_records() -> list[dict[str, Any]]:
    return [{'device': 'edge-waf-01.example.com', 'vendor': 'Envoy', 'mgmt_ip': '192.0.2.221', 'zone': 'public-web', 'h11_103_stripped': True, 'link_preload_allowlisted': True, 'max_103_responses_capped': 1, 'csp_preserved_on_final': True, 'untrusted_backend_103_blocked': True}, {'device': 'revproxy-02.example.org', 'vendor': 'NGINX', 'mgmt_ip': '198.51.100.222', 'zone': 'dmz-api', 'h11_103_stripped': False, 'link_preload_allowlisted': False, 'max_103_responses_capped': 50, 'csp_preserved_on_final': False, 'untrusted_backend_103_blocked': False}, {'device': 'adc-gw-03.example.net', 'vendor': 'F5 BIG-IP', 'mgmt_ip': '203.0.113.223', 'zone': 'partner-web', 'h11_103_stripped': True, 'link_preload_allowlisted': True, 'max_103_responses_capped': 2, 'csp_preserved_on_final': True, 'untrusted_backend_103_blocked': True}, {'device': 'edge-lb-04.example.com', 'vendor': 'HAProxy', 'mgmt_ip': '192.0.2.224', 'zone': 'app-dmz', 'h11_103_stripped': True, 'link_preload_allowlisted': False, 'max_103_responses_capped': 10, 'csp_preserved_on_final': True, 'untrusted_backend_103_blocked': False}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("h11_103_stripped")):
        passed += 1
    else:
        findings.append({"control": "h11_103_stripped", "issue": "Legacy HTTP/1.1 proxies and clients mishandle 103 interim responses, causing response-splitting desync", "remediation": "Emit 103 Early Hints only over HTTP/2 and HTTP/3; strip 103 on HTTP/1.1 client legs"})
    if bool(rec.get("link_preload_allowlisted")):
        passed += 1
    else:
        findings.append({"control": "link_preload_allowlisted", "issue": "Unfiltered backend 103 Link headers allow data exfiltration or unauthorized third-party preloads", "remediation": "Restrict 103 Early Hints Link headers to same-origin or explicitly allowlisted CDN hosts"})
    if 1 <= rec.get("max_103_responses_capped", 999) <= 2:
        passed += 1
    else:
        findings.append({"control": "max_103_responses_capped", "issue": "Unbounded 103 interim frames from compromised backends enable client parser memory exhaustion", "remediation": "Cap interim 103 responses to <= 2 per request at edge reverse proxies"})
    if bool(rec.get("csp_preserved_on_final")):
        passed += 1
    else:
        findings.append({"control": "csp_preserved_on_final", "issue": "Preloading resources in 103 that violate final CSP weakens browser isolation guarantees", "remediation": "Ensure 103 Early Hints Link targets conform to the final response Content-Security-Policy"})
    if bool(rec.get("untrusted_backend_103_blocked")):
        passed += 1
    else:
        findings.append({"control": "untrusted_backend_103_blocked", "issue": "Forwarding 103 from unvetted third-party upstreams exposes edge proxies to header smuggling", "remediation": "Block upstream 103 Early Hints unless explicitly enabled per vetted backend pool"})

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


def audit_http_early_hints_rfc8297(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_http_early_hints_rfc8297_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV128B",
        "title": "HTTP 103 Early Hints (RFC 8297) Preload-Smuggling & Header-Desync Perimeter Proxy Auditor",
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


@router.get("/network/http-early-hints-rfc8297-sec", response_class=HTMLResponse)
async def page_fwv128b(request: Request) -> HTMLResponse:
    res = audit_http_early_hints_rfc8297()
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


@router.get("/network/http-early-hints-rfc8297-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv128b(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_http_early_hints_rfc8297()))


@router.post("/api/v1/network/http-early-hints-rfc8297-sec/audit")
async def api_audit_fwv128b(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_http_early_hints_rfc8297(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
