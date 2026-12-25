"""DHCPv6 Prefix-Delegation (IA_PD RFC 8415) & Route-Injection Perimeter Firewall Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_DHCPV6_IAPD_RFC8415_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("dhcpv6_guard_enabled", "RFC 7610 DHCPv6-Guard enforced on access/edge ports", "bool"),
    ("iapd_prefix_len_bounded", "Delegated IA_PD prefix length bounded (/56 to /64)", "bool"),
    ("iapd_max_leases_per_duid", "Max active IA_PD leases per client DUID", "int"),
    ("iapd_route_injection_filtered", "Dynamic IA_PD route injection restricted to authorized pool", "bool"),
    ("dhcpv6_relay_interface_id", "DHCPv6 Relay Interface-ID / Remote-ID (RFC 4649) logged", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_dhcpv6_iapd_rfc8415_records() -> list[dict[str, Any]]:
    return [{'device': 'ipv6-gw-01.example.com', 'vendor': 'Cisco IOS-XE', 'mgmt_ip': '192.0.2.161', 'zone': 'branch-v6', 'dhcpv6_guard_enabled': True, 'iapd_prefix_len_bounded': True, 'iapd_max_leases_per_duid': 1, 'iapd_route_injection_filtered': True, 'dhcpv6_relay_interface_id': True}, {'device': 'edge-fw-02.example.org', 'vendor': 'pfSense', 'mgmt_ip': '198.51.100.162', 'zone': 'wan-pd', 'dhcpv6_guard_enabled': False, 'iapd_prefix_len_bounded': False, 'iapd_max_leases_per_duid': 50, 'iapd_route_injection_filtered': False, 'dhcpv6_relay_interface_id': False}, {'device': 'core-fw-03.example.net', 'vendor': 'PAN-OS', 'mgmt_ip': '203.0.113.163', 'zone': 'campus-v6', 'dhcpv6_guard_enabled': True, 'iapd_prefix_len_bounded': True, 'iapd_max_leases_per_duid': 2, 'iapd_route_injection_filtered': True, 'dhcpv6_relay_interface_id': True}, {'device': 'branch-rtr-04.example.com', 'vendor': 'VyOS', 'mgmt_ip': '192.0.2.164', 'zone': 'remote-v6', 'dhcpv6_guard_enabled': True, 'iapd_prefix_len_bounded': True, 'iapd_max_leases_per_duid': 8, 'iapd_route_injection_filtered': False, 'dhcpv6_relay_interface_id': True}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("dhcpv6_guard_enabled")):
        passed += 1
    else:
        findings.append({"control": "dhcpv6_guard_enabled", "issue": "Missing DHCPv6-Guard lets rogue endpoints advertise malicious IA_PD prefixes and DNS servers", "remediation": "Enable RFC 7610 DHCPv6-Guard on all non-trusted L2/L3 access and branch interfaces"})
    if bool(rec.get("iapd_prefix_len_bounded")):
        passed += 1
    else:
        findings.append({"control": "iapd_prefix_len_bounded", "issue": "Accepting overly broad IA_PD delegations (/48 or shorter) enables route-table hijack", "remediation": "Enforce strict IA_PD prefix-length bounds (/56-/64) and reject out-of-range delegations"})
    if 1 <= rec.get("iapd_max_leases_per_duid", 9999) <= 2:
        passed += 1
    else:
        findings.append({"control": "iapd_max_leases_per_duid", "issue": "Unbounded IA_PD leases per DUID allow rapid IPv6 pool exhaustion and RIB bloat", "remediation": "Cap active IA_PD prefix delegations to <= 2 per authenticated client DUID"})
    if bool(rec.get("iapd_route_injection_filtered")):
        passed += 1
    else:
        findings.append({"control": "iapd_route_injection_filtered", "issue": "Unfiltered dynamic route injection from IA_PD leases can overwrite corporate IPv6 routes", "remediation": "Restrict DHCPv6-PD route injection strictly to the designated delegated IPv6 supernet"})
    if bool(rec.get("dhcpv6_relay_interface_id")):
        passed += 1
    else:
        findings.append({"control": "dhcpv6_relay_interface_id", "issue": "Missing Relay Interface-ID breaks forensic attribution of delegated IPv6 subnets", "remediation": "Enable DHCPv6 Relay Interface-ID & Remote-ID options and log IA_PD lease bindings to SIEM"})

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


def audit_dhcpv6_iapd_rfc8415(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_dhcpv6_iapd_rfc8415_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV126D",
        "title": "DHCPv6 Prefix-Delegation (IA_PD RFC 8415) & Route-Injection Perimeter Firewall Auditor",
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


@router.get("/network/dhcpv6-iapd-rfc8415-sec", response_class=HTMLResponse)
async def page_fwv126d(request: Request) -> HTMLResponse:
    res = audit_dhcpv6_iapd_rfc8415()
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


@router.get("/network/dhcpv6-iapd-rfc8415-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv126d(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_dhcpv6_iapd_rfc8415()))


@router.post("/api/v1/network/dhcpv6-iapd-rfc8415-sec/audit")
async def api_audit_fwv126d(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_dhcpv6_iapd_rfc8415(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
