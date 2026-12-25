"""PIM-SM (RFC 7761) Multicast RP-Spoofing & Register-Storm Boundary Firewall Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_PIM_SM_RFC7761_RP_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("bsr_border_filtered", "PIM BSR/Auto-RP boundary filtering enabled at edge", "bool"),
    ("pim_neighbor_filter_set", "Explicit PIM neighbor-filter ACL applied on router links", "bool"),
    ("register_rate_limited", "PIM Register messages rate-limited and ACL-filtered at RP", "bool"),
    ("passive_host_vlans_no_pim", "PIM disabled on user/server access VLANs (IGMP/MLD only)", "bool"),
    ("multicast_rpf_strict", "Strict multicast RPF & SSM (RFC 4607) enforced where possible", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_pim_sm_rfc7761_rp_records() -> list[dict[str, Any]]:
    return [{'device': 'core-rtr-01.example.com', 'vendor': 'Cisco IOS-XE', 'mgmt_ip': '192.0.2.51', 'zone': 'mcast-core', 'bsr_border_filtered': True, 'pim_neighbor_filter_set': True, 'register_rate_limited': True, 'passive_host_vlans_no_pim': True, 'multicast_rpf_strict': True}, {'device': 'edge-rtr-02.example.org', 'vendor': 'FRR', 'mgmt_ip': '198.51.100.52', 'zone': 'partner-wan', 'bsr_border_filtered': False, 'pim_neighbor_filter_set': False, 'register_rate_limited': False, 'passive_host_vlans_no_pim': False, 'multicast_rpf_strict': False}, {'device': 'dc-fw-03.example.net', 'vendor': 'PAN-OS', 'mgmt_ip': '203.0.113.53', 'zone': 'dc-mcast', 'bsr_border_filtered': True, 'pim_neighbor_filter_set': True, 'register_rate_limited': True, 'passive_host_vlans_no_pim': True, 'multicast_rpf_strict': True}, {'device': 'branch-rtr-04.example.com', 'vendor': 'VyOS', 'mgmt_ip': '192.0.2.54', 'zone': 'branch-mcast', 'bsr_border_filtered': True, 'pim_neighbor_filter_set': False, 'register_rate_limited': True, 'passive_host_vlans_no_pim': False, 'multicast_rpf_strict': True}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("bsr_border_filtered")):
        passed += 1
    else:
        findings.append({"control": "bsr_border_filtered", "issue": "Unfiltered BSR/Auto-RP messages let external peers hijack the multicast Rendezvous Point", "remediation": "Enable pim bsr-border and filter 224.0.1.39/40 on all external and partner L3 interfaces"})
    if bool(rec.get("pim_neighbor_filter_set")):
        passed += 1
    else:
        findings.append({"control": "pim_neighbor_filter_set", "issue": "Accepting PIM Hellos from untrusted hosts lets attackers become Designated Router and inject joins", "remediation": "Apply strict PIM neighbor-filter ACLs allowing only authorized router peers"})
    if bool(rec.get("register_rate_limited")):
        passed += 1
    else:
        findings.append({"control": "register_rate_limited", "issue": "Unbounded PIM Register packets from rogue sources exhaust RP control-plane CPU", "remediation": "Configure PIM accept-register ACLs and register-rate-limit on all Rendezvous Points"})
    if bool(rec.get("passive_host_vlans_no_pim")):
        passed += 1
    else:
        findings.append({"control": "passive_host_vlans_no_pim", "issue": "Running PIM on host subnets exposes routing-plane multicast state to endpoints", "remediation": "Disable PIM on host access VLANs and use IGMPv3/MLDv2 snooping only"})
    if bool(rec.get("multicast_rpf_strict")):
        passed += 1
    else:
        findings.append({"control": "multicast_rpf_strict", "issue": "Weak RPF checks allow spoofed multicast trees and L3 amplification loops", "remediation": "Enforce strict unicast-aligned multicast RPF and migrate to SSM (232.0.0.0/8) where feasible"})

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


def audit_pim_sm_rfc7761_rp(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_pim_sm_rfc7761_rp_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV130A",
        "title": "PIM-SM (RFC 7761) Multicast RP-Spoofing & Register-Storm Boundary Firewall Auditor",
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


@router.get("/network/pim-sm-rfc7761-rp-sec", response_class=HTMLResponse)
async def page_fwv130a(request: Request) -> HTMLResponse:
    res = audit_pim_sm_rfc7761_rp()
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


@router.get("/network/pim-sm-rfc7761-rp-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv130a(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_pim_sm_rfc7761_rp()))


@router.post("/api/v1/network/pim-sm-rfc7761-rp-sec/audit")
async def api_audit_fwv130a(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_pim_sm_rfc7761_rp(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
