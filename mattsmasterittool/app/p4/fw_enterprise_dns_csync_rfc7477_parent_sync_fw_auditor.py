"""DNS CSYNC (RFC 7477) Automated Parent-Zone NS/Glue Sync & Delegation Hijack Firewall Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_DNS_CSYNC_RFC7477_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("csync_dnssec_validated", "CSYNC RRsets strictly DNSSEC-validated before parent sync", "bool"),
    ("soa_minimum_flag_set", "RFC 7477 soaminimum flag enforced against replay", "bool"),
    ("immediate_flag_governed", "CSYNC immediate flag gated by change-control policy", "bool"),
    ("csync_type_bitmap_scoped", "CSYNC type bitmap limited to A/AAAA/NS only", "bool"),
    ("stale_csync_removed", "Completed CSYNC records purged post-synchronization", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_dns_csync_rfc7477_records() -> list[dict[str, Any]]:
    return [{'device': 'dns-auth-01.example.com', 'vendor': 'BIND 9', 'mgmt_ip': '192.0.2.181', 'zone': 'ext-primary', 'csync_dnssec_validated': True, 'soa_minimum_flag_set': True, 'immediate_flag_governed': True, 'csync_type_bitmap_scoped': True, 'stale_csync_removed': True}, {'device': 'dns-auth-02.example.org', 'vendor': 'Knot DNS', 'mgmt_ip': '198.51.100.182', 'zone': 'parent-zone', 'csync_dnssec_validated': False, 'soa_minimum_flag_set': False, 'immediate_flag_governed': False, 'csync_type_bitmap_scoped': False, 'stale_csync_removed': False}, {'device': 'dns-auth-03.example.net', 'vendor': 'PowerDNS', 'mgmt_ip': '203.0.113.183', 'zone': 'ext-delegation', 'csync_dnssec_validated': True, 'soa_minimum_flag_set': True, 'immediate_flag_governed': True, 'csync_type_bitmap_scoped': True, 'stale_csync_removed': True}, {'device': 'dns-fw-04.example.com', 'vendor': 'Infoblox', 'mgmt_ip': '192.0.2.184', 'zone': 'partner-auth', 'csync_dnssec_validated': True, 'soa_minimum_flag_set': False, 'immediate_flag_governed': True, 'csync_type_bitmap_scoped': True, 'stale_csync_removed': False}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("csync_dnssec_validated")):
        passed += 1
    else:
        findings.append({"control": "csync_dnssec_validated", "issue": "Processing unsigned CSYNC records enables complete parent-zone NS/glue delegation hijacking", "remediation": "Require valid DNSSEC RRSIG chain on all RFC 7477 CSYNC records before updating parent delegations"})
    if bool(rec.get("soa_minimum_flag_set")):
        passed += 1
    else:
        findings.append({"control": "soa_minimum_flag_set", "issue": "Omitting soaminimum allows replayed stale CSYNC records to revert recent NS migrations", "remediation": "Set the RFC 7477 soaminimum flag and verify SOA serial monotonicity on every CSYNC poll"})
    if bool(rec.get("immediate_flag_governed")):
        passed += 1
    else:
        findings.append({"control": "immediate_flag_governed", "issue": "Uncontrolled immediate CSYNC execution can push untested NS changes straight to production parents", "remediation": "Gate CSYNC immediate flag updates with automated pre-flight NS reachability checks and change logs"})
    if bool(rec.get("csync_type_bitmap_scoped")):
        passed += 1
    else:
        findings.append({"control": "csync_type_bitmap_scoped", "issue": "Overly broad CSYNC type bitmaps risk unintended parent record mutation", "remediation": "Restrict CSYNC type bitmaps strictly to NS, A, and AAAA glue records"})
    if bool(rec.get("stale_csync_removed")):
        passed += 1
    else:
        findings.append({"control": "stale_csync_removed", "issue": "Leaving stale CSYNC records published indefinitely creates avoidable delegation drift risk", "remediation": "Automate removal of CSYNC records once parent delegation convergence is confirmed"})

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


def audit_dns_csync_rfc7477(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_dns_csync_rfc7477_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV127B",
        "title": "DNS CSYNC (RFC 7477) Automated Parent-Zone NS/Glue Sync & Delegation Hijack Firewall Auditor",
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


@router.get("/network/dns-csync-rfc7477-sec", response_class=HTMLResponse)
async def page_fwv127b(request: Request) -> HTMLResponse:
    res = audit_dns_csync_rfc7477()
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


@router.get("/network/dns-csync-rfc7477-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv127b(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_dns_csync_rfc7477()))


@router.post("/api/v1/network/dns-csync-rfc7477-sec/audit")
async def api_audit_fwv127b(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_dns_csync_rfc7477(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
