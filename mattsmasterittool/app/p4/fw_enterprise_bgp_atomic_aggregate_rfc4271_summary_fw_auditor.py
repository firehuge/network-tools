"""BGP ATOMIC_AGGREGATE & AGGREGATOR (RFC 4271 / RFC 9774) Prefix-Summary Attribution Firewall Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_BGP_ATOMIC_AGGREGATE_RFC4271_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("as_set_summary_blocked", "Summary-only without AS_SET enforced (RFC 9774)", "bool"),
    ("aggregator_4byte_valid", "4-byte AGGREGATOR ASN + router-ID valid", "bool"),
    ("atomic_agg_preserved", "ATOMIC_AGGREGATE preserved on re-advertisement", "bool"),
    ("rpki_roa_covers_aggregate", "RPKI ROA authorizes summarized aggregate prefix", "bool"),
    ("max_aggregate_leaks", "Unintended more-specific leak count", "int"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_bgp_atomic_aggregate_rfc4271_records() -> list[dict[str, Any]]:
    return [{'device': 'ebgp-edge-01.example.com', 'vendor': 'Cisco IOS-XE', 'mgmt_ip': '192.0.2.61', 'zone': 'inet-transit', 'as_set_summary_blocked': True, 'aggregator_4byte_valid': True, 'atomic_agg_preserved': True, 'rpki_roa_covers_aggregate': True, 'max_aggregate_leaks': 0}, {'device': 'ebgp-edge-02.example.org', 'vendor': 'FRR', 'mgmt_ip': '198.51.100.62', 'zone': 'ixp-peering', 'as_set_summary_blocked': False, 'aggregator_4byte_valid': False, 'atomic_agg_preserved': False, 'rpki_roa_covers_aggregate': False, 'max_aggregate_leaks': 7}, {'device': 'core-fw-03.example.net', 'vendor': 'PAN-OS', 'mgmt_ip': '203.0.113.63', 'zone': 'wan-core', 'as_set_summary_blocked': True, 'aggregator_4byte_valid': True, 'atomic_agg_preserved': True, 'rpki_roa_covers_aggregate': True, 'max_aggregate_leaks': 0}, {'device': 'branch-rtr-04.example.com', 'vendor': 'VyOS', 'mgmt_ip': '192.0.2.64', 'zone': 'partner-bgp', 'as_set_summary_blocked': True, 'aggregator_4byte_valid': True, 'atomic_agg_preserved': False, 'rpki_roa_covers_aggregate': False, 'max_aggregate_leaks': 3}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("as_set_summary_blocked")):
        passed += 1
    else:
        findings.append({"control": "as_set_summary_blocked", "issue": "Generating AS_SET in BGP aggregates violates RFC 9774 and breaks RPKI/ASPA validation", "remediation": "Configure aggregate-address summary-only without as-set across all eBGP peers"})
    if bool(rec.get("aggregator_4byte_valid")):
        passed += 1
    else:
        findings.append({"control": "aggregator_4byte_valid", "issue": "Missing or malformed 4-byte AGGREGATOR attribute obscures origin of summarized prefixes", "remediation": "Ensure 4-byte ASN AGGREGATOR attribute carries valid non-zero ASN and loopback router-ID"})
    if bool(rec.get("atomic_agg_preserved")):
        passed += 1
    else:
        findings.append({"control": "atomic_agg_preserved", "issue": "Stripping ATOMIC_AGGREGATE conceals lost AS_PATH specificity and invites route loops", "remediation": "Preserve RFC 4271 ATOMIC_AGGREGATE on aggregated prefixes without fabricating AS_SET"})
    if bool(rec.get("rpki_roa_covers_aggregate")):
        passed += 1
    else:
        findings.append({"control": "rpki_roa_covers_aggregate", "issue": "Aggregated prefix lacking matching RPKI ROA risks invalidation or blackholing by peers", "remediation": "Publish RPKI ROA covering the exact summarized aggregate prefix and maxLength"})
    if rec.get("max_aggregate_leaks", 99) == 0:
        passed += 1
    else:
        findings.append({"control": "max_aggregate_leaks", "issue": "More-specific prefixes leaking alongside summary-only aggregates widen hijack surface", "remediation": "Suppress more-specifics with summary-only and verify outbound prefix-list filters"})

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


def audit_bgp_atomic_aggregate_rfc4271(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_bgp_atomic_aggregate_rfc4271_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV124C",
        "title": "BGP ATOMIC_AGGREGATE & AGGREGATOR (RFC 4271 / RFC 9774) Prefix-Summary Attribution Firewall Auditor",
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


@router.get("/network/bgp-atomic-aggregate-rfc4271-sec", response_class=HTMLResponse)
async def page_fwv124c(request: Request) -> HTMLResponse:
    res = audit_bgp_atomic_aggregate_rfc4271()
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


@router.get("/network/bgp-atomic-aggregate-rfc4271-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv124c(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_bgp_atomic_aggregate_rfc4271()))


@router.post("/api/v1/network/bgp-atomic-aggregate-rfc4271-sec/audit")
async def api_audit_fwv124c(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_bgp_atomic_aggregate_rfc4271(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
