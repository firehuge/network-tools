"""DNS NSID (RFC 5001) & CHAOS TXT version.bind / hostname.bind (RFC 4892) Fingerprint Scrubbing Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_DNS_NSID_RFC5001_CHAOS_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("chaos_version_bind_hidden", "CH TXT version.bind / version.server suppressed (RFC 4892)", "bool"),
    ("chaos_hostname_id_hidden", "CH TXT hostname.bind / id.server scrubbed externally", "bool"),
    ("nsid_opaque_or_internal", "RFC 5001 NSID opaque or restricted to internal ACLs", "bool"),
    ("chaos_class_query_dropped", "External CHAOS-class DNS queries blocked/refused at FW", "bool"),
    ("nsid_query_rate_limited", "EDNS0 NSID / CHAOS reconnaissance queries rate-limited", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_dns_nsid_rfc5001_chaos_records() -> list[dict[str, Any]]:
    return [{'device': 'dns-auth-01.example.com', 'vendor': 'BIND 9', 'mgmt_ip': '192.0.2.151', 'zone': 'ext-anycast', 'chaos_version_bind_hidden': True, 'chaos_hostname_id_hidden': True, 'nsid_opaque_or_internal': True, 'chaos_class_query_dropped': True, 'nsid_query_rate_limited': True}, {'device': 'dns-rec-02.example.org', 'vendor': 'Unbound', 'mgmt_ip': '198.51.100.152', 'zone': 'dmz-dns', 'chaos_version_bind_hidden': False, 'chaos_hostname_id_hidden': False, 'nsid_opaque_or_internal': False, 'chaos_class_query_dropped': False, 'nsid_query_rate_limited': False}, {'device': 'dns-fw-03.example.net', 'vendor': 'Infoblox', 'mgmt_ip': '203.0.113.153', 'zone': 'public-auth', 'chaos_version_bind_hidden': True, 'chaos_hostname_id_hidden': True, 'nsid_opaque_or_internal': True, 'chaos_class_query_dropped': True, 'nsid_query_rate_limited': True}, {'device': 'dns-edge-04.example.com', 'vendor': 'Knot DNS', 'mgmt_ip': '192.0.2.154', 'zone': 'partner-dns', 'chaos_version_bind_hidden': True, 'chaos_hostname_id_hidden': False, 'nsid_opaque_or_internal': False, 'chaos_class_query_dropped': True, 'nsid_query_rate_limited': True}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("chaos_version_bind_hidden")):
        passed += 1
    else:
        findings.append({"control": "chaos_version_bind_hidden", "issue": "Exposing exact BIND/Unbound/PowerDNS versions speeds targeted CVE exploitation", "remediation": "Configure version none / hide-version yes on all external and DMZ DNS listeners"})
    if bool(rec.get("chaos_hostname_id_hidden")):
        passed += 1
    else:
        findings.append({"control": "chaos_hostname_id_hidden", "issue": "Leaking internal server hostnames reveals datacenter topology and naming conventions", "remediation": "Set server-id none / hide-identity yes on external authoritative and recursive views"})
    if bool(rec.get("nsid_opaque_or_internal")):
        passed += 1
    else:
        findings.append({"control": "nsid_opaque_or_internal", "issue": "Plaintext NSID strings expose backend anycast node hostnames and internal cluster IDs", "remediation": "Use opaque short node codes for NSID or restrict NSID replies to internal monitoring ACLs"})
    if bool(rec.get("chaos_class_query_dropped")):
        passed += 1
    else:
        findings.append({"control": "chaos_class_query_dropped", "issue": "Unfiltered CHAOS queries enable low-cost external DNS fingerprinting and recon sweeps", "remediation": "Refuse or drop CHAOS (class 3) queries from untrusted external zones at DNS firewalls"})
    if bool(rec.get("nsid_query_rate_limited")):
        passed += 1
    else:
        findings.append({"control": "nsid_query_rate_limited", "issue": "Repeated NSID/CHAOS probes bypass standard cache and aid anycast topology mapping", "remediation": "Apply DNS RRL and SIEM alerting on bursts of CHAOS or NSID reconnaissance queries"})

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


def audit_dns_nsid_rfc5001_chaos(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_dns_nsid_rfc5001_chaos_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV126C",
        "title": "DNS NSID (RFC 5001) & CHAOS TXT version.bind / hostname.bind (RFC 4892) Fingerprint Scrubbing Auditor",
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


@router.get("/network/dns-nsid-rfc5001-chaos-sec", response_class=HTMLResponse)
async def page_fwv126c(request: Request) -> HTMLResponse:
    res = audit_dns_nsid_rfc5001_chaos()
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


@router.get("/network/dns-nsid-rfc5001-chaos-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv126c(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_dns_nsid_rfc5001_chaos()))


@router.post("/api/v1/network/dns-nsid-rfc5001-chaos-sec/audit")
async def api_audit_fwv126c(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_dns_nsid_rfc5001_chaos(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
