"""DNS NS Delegation Glue & Bailiwick-Poisoning (RFC 8499 / RFC 9471) Firewall Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_DNS_GLUE_BAILIWICK_RFC9471_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("out_of_bailiwick_dropped", "Out-of-bailiwick additional glue records strictly dropped", "bool"),
    ("in_domain_glue_verified", "In-domain glue validated against child authoritative apex", "bool"),
    ("sibling_glue_complete", "RFC 9471 sibling glue completeness enforced on primaries", "bool"),
    ("dnssec_parent_child_aligned", "DNSSEC parent DS and child NS delegation aligned", "bool"),
    ("glue_mismatch_alerted", "Parent/child glue drift alerted to SIEM", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_dns_glue_bailiwick_rfc9471_records() -> list[dict[str, Any]]:
    return [{'device': 'dns-rec-01.example.com', 'vendor': 'Unbound', 'mgmt_ip': '192.0.2.11', 'zone': 'corp-dns', 'out_of_bailiwick_dropped': True, 'in_domain_glue_verified': True, 'sibling_glue_complete': True, 'dnssec_parent_child_aligned': True, 'glue_mismatch_alerted': True}, {'device': 'dns-rec-02.example.org', 'vendor': 'BIND 9', 'mgmt_ip': '198.51.100.12', 'zone': 'dmz-dns', 'out_of_bailiwick_dropped': False, 'in_domain_glue_verified': False, 'sibling_glue_complete': False, 'dnssec_parent_child_aligned': False, 'glue_mismatch_alerted': False}, {'device': 'dns-auth-03.example.net', 'vendor': 'Knot DNS', 'mgmt_ip': '203.0.113.13', 'zone': 'ext-primary', 'out_of_bailiwick_dropped': True, 'in_domain_glue_verified': True, 'sibling_glue_complete': True, 'dnssec_parent_child_aligned': True, 'glue_mismatch_alerted': True}, {'device': 'dns-fw-04.example.com', 'vendor': 'Infoblox', 'mgmt_ip': '192.0.2.14', 'zone': 'branch-dns', 'out_of_bailiwick_dropped': True, 'in_domain_glue_verified': True, 'sibling_glue_complete': False, 'dnssec_parent_child_aligned': True, 'glue_mismatch_alerted': False}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("out_of_bailiwick_dropped")):
        passed += 1
    else:
        findings.append({"control": "out_of_bailiwick_dropped", "issue": "Caching out-of-bailiwick A/AAAA glue enables Kaminsky-class DNS cache poisoning", "remediation": "Drop all additional-section glue outside the delegating zone bailiwick on recursive resolvers"})
    if bool(rec.get("in_domain_glue_verified")):
        passed += 1
    else:
        findings.append({"control": "in_domain_glue_verified", "issue": "Stale or mismatched parent glue hijacks resolution when child NS records change", "remediation": "Cross-verify parent glue against child authoritative NS/A/AAAA RRsets"})
    if bool(rec.get("sibling_glue_complete")):
        passed += 1
    else:
        findings.append({"control": "sibling_glue_complete", "issue": "Missing sibling glue causes cyclic delegation resolution failures and resolver DoS", "remediation": "Emit complete RFC 9471 in-domain and sibling glue records on authoritative primaries"})
    if bool(rec.get("dnssec_parent_child_aligned")):
        passed += 1
    else:
        findings.append({"control": "dnssec_parent_child_aligned", "issue": "Unvalidated glue transitions expose delegations to transient hijacking during NS moves", "remediation": "Sign child NS/A/AAAA glue targets with DNSSEC and audit parent-child alignment"})
    if bool(rec.get("glue_mismatch_alerted")):
        passed += 1
    else:
        findings.append({"control": "glue_mismatch_alerted", "issue": "Silent glue drift leads to lame delegations and shadow-hijack exposure", "remediation": "Alert SIEM whenever parent glue diverges from authoritative child NS addresses"})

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


def audit_dns_glue_bailiwick_rfc9471(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_dns_glue_bailiwick_rfc9471_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV129A",
        "title": "DNS NS Delegation Glue & Bailiwick-Poisoning (RFC 8499 / RFC 9471) Firewall Auditor",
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


@router.get("/network/dns-glue-bailiwick-rfc9471-sec", response_class=HTMLResponse)
async def page_fwv129a(request: Request) -> HTMLResponse:
    res = audit_dns_glue_bailiwick_rfc9471()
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


@router.get("/network/dns-glue-bailiwick-rfc9471-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv129a(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_dns_glue_bailiwick_rfc9471()))


@router.post("/api/v1/network/dns-glue-bailiwick-rfc9471-sec/audit")
async def api_audit_fwv129a(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_dns_glue_bailiwick_rfc9471(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
