"""BGP RPKI Origin-Validation State Extended Community (RFC 8097) Boundary-Scrubbing Firewall Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_BGP_RPKI_EXTCOMM_RFC8097_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("ebgp_8097_stripped_in", "RFC 8097 Origin-Validation State stripped on eBGP ingress", "bool"),
    ("ebgp_8097_stripped_out", "RFC 8097 Origin-Validation State stripped on eBGP egress", "bool"),
    ("rpki_invalid_dropped", "RPKI Invalid (state 2) prefixes rejected at AS perimeter", "bool"),
    ("ibgp_8097_consistent", "Internal iBGP RPKI OV-State propagation consistent", "bool"),
    ("rtr_cache_redundant", "Redundant RPKI-to-Router (RFC 8210) validators active", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_bgp_rpki_extcomm_rfc8097_records() -> list[dict[str, Any]]:
    return [{'device': 'ebgp-edge-01.example.com', 'vendor': 'Cisco IOS-XE', 'mgmt_ip': '192.0.2.211', 'zone': 'inet-transit', 'ebgp_8097_stripped_in': True, 'ebgp_8097_stripped_out': True, 'rpki_invalid_dropped': True, 'ibgp_8097_consistent': True, 'rtr_cache_redundant': True}, {'device': 'ebgp-edge-02.example.org', 'vendor': 'FRR', 'mgmt_ip': '198.51.100.212', 'zone': 'ixp-peering', 'ebgp_8097_stripped_in': False, 'ebgp_8097_stripped_out': False, 'rpki_invalid_dropped': False, 'ibgp_8097_consistent': False, 'rtr_cache_redundant': False}, {'device': 'core-fw-03.example.net', 'vendor': 'PAN-OS', 'mgmt_ip': '203.0.113.213', 'zone': 'wan-peering', 'ebgp_8097_stripped_in': True, 'ebgp_8097_stripped_out': True, 'rpki_invalid_dropped': True, 'ibgp_8097_consistent': True, 'rtr_cache_redundant': True}, {'device': 'branch-rtr-04.example.com', 'vendor': 'VyOS', 'mgmt_ip': '192.0.2.214', 'zone': 'partner-bgp', 'ebgp_8097_stripped_in': True, 'ebgp_8097_stripped_out': True, 'rpki_invalid_dropped': False, 'ibgp_8097_consistent': False, 'rtr_cache_redundant': True}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("ebgp_8097_stripped_in")):
        passed += 1
    else:
        findings.append({"control": "ebgp_8097_stripped_in", "issue": "Accepting untrusted RFC 8097 OV-State communities from external peers lets attackers spoof RPKI Valid state", "remediation": "Strip non-transitive RFC 8097 (0x4300) Origin-Validation State extended communities on all eBGP ingress"})
    if bool(rec.get("ebgp_8097_stripped_out")):
        passed += 1
    else:
        findings.append({"control": "ebgp_8097_stripped_out", "issue": "Advertising RFC 8097 OV-State to external peers violates RFC 8097 non-transitive scope", "remediation": "Suppress RFC 8097 extended communities on all outbound eBGP route-maps"})
    if bool(rec.get("rpki_invalid_dropped")):
        passed += 1
    else:
        findings.append({"control": "rpki_invalid_dropped", "issue": "Marking RPKI Invalid routes without dropping permits BGP origin hijacks to enter the FIB", "remediation": "Enforce drop-invalid policy on all internet transit and IXP eBGP sessions"})
    if bool(rec.get("ibgp_8097_consistent")):
        passed += 1
    else:
        findings.append({"control": "ibgp_8097_consistent", "issue": "Inconsistent iBGP RFC 8097 signaling causes asymmetric best-path selection across border routers", "remediation": "Propagate RFC 8097 OV-State uniformly across internal iBGP route reflectors"})
    if bool(rec.get("rtr_cache_redundant")):
        passed += 1
    else:
        findings.append({"control": "rtr_cache_redundant", "issue": "Single RPKI validator failure leaves border routers falling back to NotFound on stale cache", "remediation": "Deploy >= 2 independent RPKI-to-Router (RFC 8210) validators with SSH/TLS transport"})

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


def audit_bgp_rpki_extcomm_rfc8097(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_bgp_rpki_extcomm_rfc8097_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV128A",
        "title": "BGP RPKI Origin-Validation State Extended Community (RFC 8097) Boundary-Scrubbing Firewall Auditor",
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


@router.get("/network/bgp-rpki-extcomm-rfc8097-sec", response_class=HTMLResponse)
async def page_fwv128a(request: Request) -> HTMLResponse:
    res = audit_bgp_rpki_extcomm_rfc8097()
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


@router.get("/network/bgp-rpki-extcomm-rfc8097-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv128a(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_bgp_rpki_extcomm_rfc8097()))


@router.post("/api/v1/network/bgp-rpki-extcomm-rfc8097-sec/audit")
async def api_audit_fwv128a(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_bgp_rpki_extcomm_rfc8097(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
