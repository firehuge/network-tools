"""BGP AIGP Accumulated IGP Metric (RFC 7311) Boundary-Scrubbing & Inter-AS Manipulation Firewall Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_BGP_AIGP_RFC7311_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("ebgp_aigp_disabled_default", "AIGP disabled on untrusted external eBGP sessions", "bool"),
    ("aigp_stripped_at_as_edge", "AIGP attribute stripped on untrusted AS boundary egress", "bool"),
    ("aigp_domain_peer_allowlist", "AIGP permitted only across explicit single-admin ASNs", "bool"),
    ("aigp_tlv_malformed_guarded", "RFC 7311/7606 malformed AIGP TLV discard enforced", "bool"),
    ("aigp_metric_bounds_checked", "Internal AIGP metric bounds and loopback cost verified", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_bgp_aigp_rfc7311_records() -> list[dict[str, Any]]:
    return [{'device': 'ebgp-edge-01.example.com', 'vendor': 'Cisco IOS-XE', 'mgmt_ip': '192.0.2.191', 'zone': 'inet-transit', 'ebgp_aigp_disabled_default': True, 'aigp_stripped_at_as_edge': True, 'aigp_domain_peer_allowlist': True, 'aigp_tlv_malformed_guarded': True, 'aigp_metric_bounds_checked': True}, {'device': 'ebgp-edge-02.example.org', 'vendor': 'FRR', 'mgmt_ip': '198.51.100.192', 'zone': 'ixp-peering', 'ebgp_aigp_disabled_default': False, 'aigp_stripped_at_as_edge': False, 'aigp_domain_peer_allowlist': False, 'aigp_tlv_malformed_guarded': False, 'aigp_metric_bounds_checked': False}, {'device': 'core-fw-03.example.net', 'vendor': 'PAN-OS', 'mgmt_ip': '203.0.113.193', 'zone': 'wan-edge', 'ebgp_aigp_disabled_default': True, 'aigp_stripped_at_as_edge': True, 'aigp_domain_peer_allowlist': True, 'aigp_tlv_malformed_guarded': True, 'aigp_metric_bounds_checked': True}, {'device': 'wan-rtr-04.example.com', 'vendor': 'VyOS', 'mgmt_ip': '192.0.2.194', 'zone': 'partner-bgp', 'ebgp_aigp_disabled_default': True, 'aigp_stripped_at_as_edge': False, 'aigp_domain_peer_allowlist': True, 'aigp_tlv_malformed_guarded': True, 'aigp_metric_bounds_checked': False}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("ebgp_aigp_disabled_default")):
        passed += 1
    else:
        findings.append({"control": "ebgp_aigp_disabled_default", "issue": "Accepting RFC 7311 AIGP from external peers lets third parties override internal path selection", "remediation": "Disable BGP AIGP send/receive on all external internet and untrusted partner eBGP peers"})
    if bool(rec.get("aigp_stripped_at_as_edge")):
        passed += 1
    else:
        findings.append({"control": "aigp_stripped_at_as_edge", "issue": "Leaking internal AIGP metrics exposes internal IGP topology distances to external networks", "remediation": "Strip BGP attribute 26 (AIGP) at all administrative-domain perimeter route-maps"})
    if bool(rec.get("aigp_domain_peer_allowlist")):
        passed += 1
    else:
        findings.append({"control": "aigp_domain_peer_allowlist", "issue": "Wildcard AIGP neighbor templates risk accidental acceptance on new inter-AS links", "remediation": "Restrict AIGP solely to explicitly allowlisted internal confederation/multi-AS peer groups"})
    if bool(rec.get("aigp_tlv_malformed_guarded")):
        passed += 1
    else:
        findings.append({"control": "aigp_tlv_malformed_guarded", "issue": "Malformed AIGP TLVs on legacy BGP stacks can trigger session resets or metric wrap-around", "remediation": "Enforce RFC 7311/7606 attribute-discard on malformed AIGP TLVs and alert SIEM"})
    if bool(rec.get("aigp_metric_bounds_checked")):
        passed += 1
    else:
        findings.append({"control": "aigp_metric_bounds_checked", "issue": "Unbounded or zeroed AIGP metrics can create suboptimal tromboning across WAN regions", "remediation": "Audit internal AIGP metric bounds and align IGP reference bandwidth across domains"})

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


def audit_bgp_aigp_rfc7311(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_bgp_aigp_rfc7311_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV127C",
        "title": "BGP AIGP Accumulated IGP Metric (RFC 7311) Boundary-Scrubbing & Inter-AS Manipulation Firewall Auditor",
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


@router.get("/network/bgp-aigp-rfc7311-sec", response_class=HTMLResponse)
async def page_fwv127c(request: Request) -> HTMLResponse:
    res = audit_bgp_aigp_rfc7311()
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


@router.get("/network/bgp-aigp-rfc7311-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv127c(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_bgp_aigp_rfc7311()))


@router.post("/api/v1/network/bgp-aigp-rfc7311-sec/audit")
async def api_audit_fwv127c(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_bgp_aigp_rfc7311(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
