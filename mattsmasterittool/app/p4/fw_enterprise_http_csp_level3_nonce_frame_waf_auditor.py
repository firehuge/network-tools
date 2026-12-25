"""HTTP Content-Security-Policy (CSP Level 3) Nonce/Strict-Dynamic & frame-ancestors Edge WAF Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_HTTP_CSP_LEVEL3_NONCE_FRAME_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("csp_no_unsafe_inline_eval", "CSP script-src forbids unsafe-inline and unsafe-eval (uses per-response nonce)", "bool"),
    ("frame_ancestors_restricted", "CSP frame-ancestors set to 'none' or explicit trusted origins", "bool"),
    ("object_base_uri_locked", "CSP locks object-src 'none' and base-uri 'self'", "bool"),
    ("csp_enforcing_not_report_only", "CSP deployed in enforcing mode (not Report-Only only)", "bool"),
    ("csp_violation_reporting_siem", "CSP report-to / Reporting API violation bursts forwarded to SIEM", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_http_csp_level3_nonce_frame_records() -> list[dict[str, Any]]:
    return [{'device': 'edge-waf-01.example.com', 'vendor': 'Envoy', 'mgmt_ip': '192.0.2.231', 'zone': 'public-web', 'csp_no_unsafe_inline_eval': True, 'frame_ancestors_restricted': True, 'object_base_uri_locked': True, 'csp_enforcing_not_report_only': True, 'csp_violation_reporting_siem': True}, {'device': 'portal-vip-02.example.org', 'vendor': 'NGINX', 'mgmt_ip': '198.51.100.232', 'zone': 'dmz-web', 'csp_no_unsafe_inline_eval': False, 'frame_ancestors_restricted': False, 'object_base_uri_locked': False, 'csp_enforcing_not_report_only': False, 'csp_violation_reporting_siem': False}, {'device': 'f5-edge-03.example.net', 'vendor': 'F5 BIG-IP', 'mgmt_ip': '203.0.113.233', 'zone': 'ext-vip', 'csp_no_unsafe_inline_eval': True, 'frame_ancestors_restricted': True, 'object_base_uri_locked': True, 'csp_enforcing_not_report_only': True, 'csp_violation_reporting_siem': True}, {'device': 'haproxy-04.example.com', 'vendor': 'HAProxy', 'mgmt_ip': '192.0.2.234', 'zone': 'app-web', 'csp_no_unsafe_inline_eval': True, 'frame_ancestors_restricted': True, 'object_base_uri_locked': False, 'csp_enforcing_not_report_only': False, 'csp_violation_reporting_siem': True}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("csp_no_unsafe_inline_eval")):
        passed += 1
    else:
        findings.append({"control": "csp_no_unsafe_inline_eval", "issue": "Permitting unsafe-inline or unsafe-eval neutralizes XSS mitigation on enterprise web portals", "remediation": "Enforce per-request cryptographic nonces or SHA-256 hashes in script-src without unsafe-inline/unsafe-eval"})
    if bool(rec.get("frame_ancestors_restricted")):
        passed += 1
    else:
        findings.append({"control": "frame_ancestors_restricted", "issue": "Missing frame-ancestors allows third-party clickjacking overlays on authenticated workflows", "remediation": "Emit Content-Security-Policy: frame-ancestors 'none' (or strict allowlist) on all web VIPs"})
    if bool(rec.get("object_base_uri_locked")):
        passed += 1
    else:
        findings.append({"control": "object_base_uri_locked", "issue": "Unrestricted object-src and base-uri allow plugin injection and relative-URL hijacking", "remediation": "Add object-src 'none' and base-uri 'self' to every edge CSP policy"})
    if bool(rec.get("csp_enforcing_not_report_only")):
        passed += 1
    else:
        findings.append({"control": "csp_enforcing_not_report_only", "issue": "Leaving CSP permanently in Content-Security-Policy-Report-Only logs XSS without blocking it", "remediation": "Graduate production web applications to enforcing Content-Security-Policy headers"})
    if bool(rec.get("csp_violation_reporting_siem")):
        passed += 1
    else:
        findings.append({"control": "csp_violation_reporting_siem", "issue": "Unmonitored CSP violation spikes hide active XSS injection or supply-chain script tampering", "remediation": "Collect CSP Reporting API / report-to telemetry and alert SIEM on anomalous violation bursts"})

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


def audit_http_csp_level3_nonce_frame(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_http_csp_level3_nonce_frame_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV134C",
        "title": "HTTP Content-Security-Policy (CSP Level 3) Nonce/Strict-Dynamic & frame-ancestors Edge WAF Auditor",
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


@router.get("/network/http-csp-level3-nonce-frame-sec", response_class=HTMLResponse)
async def page_fwv134c(request: Request) -> HTMLResponse:
    res = audit_http_csp_level3_nonce_frame()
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


@router.get("/network/http-csp-level3-nonce-frame-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv134c(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_http_csp_level3_nonce_frame()))


@router.post("/api/v1/network/http-csp-level3-nonce-frame-sec/audit")
async def api_audit_fwv134c(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_http_csp_level3_nonce_frame(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
