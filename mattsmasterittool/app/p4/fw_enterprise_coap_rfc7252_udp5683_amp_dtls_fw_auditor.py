"""CoAP (RFC 7252 / RFC 7959) IoT/OT UDP-5683 Amplification & DTLS-5684 Enforcement Firewall Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_COAP_RFC7252_UDP5683_AMP_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("coap_udp5683_blocked_wan", "Cleartext CoAP UDP 5683 blocked on all internet/WAN-facing interfaces", "bool"),
    ("coaps_dtls5684_enforced", "Internal IoT/OT CoAP enforces CoAPS (DTLS 1.2+ on UDP 5684) with PSK/certs", "bool"),
    ("well_known_core_scoped", "CoAP /.well-known/core discovery restricted to authorized IoT gateways", "bool"),
    ("coap_blockwise_rate_capped", "RFC 7959 block-wise CoAP transfers and multicast 224.0.1.187 rate-limited", "bool"),
    ("coap_amp_probe_siem", "Blocked external UDP 5683 reflection/discovery sweeps alerted to SIEM", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_coap_rfc7252_udp5683_amp_records() -> list[dict[str, Any]]:
    return [{'device': 'ot-fw-01.example.com', 'vendor': 'PAN-OS', 'mgmt_ip': '192.0.2.61', 'zone': 'ot-dmz', 'coap_udp5683_blocked_wan': True, 'coaps_dtls5684_enforced': True, 'well_known_core_scoped': True, 'coap_blockwise_rate_capped': True, 'coap_amp_probe_siem': True}, {'device': 'iot-gw-02.example.org', 'vendor': 'FortiOS', 'mgmt_ip': '198.51.100.62', 'zone': 'iot-wan', 'coap_udp5683_blocked_wan': False, 'coaps_dtls5684_enforced': False, 'well_known_core_scoped': False, 'coap_blockwise_rate_capped': False, 'coap_amp_probe_siem': False}, {'device': 'plant-fw-03.example.net', 'vendor': 'Cisco FTD', 'mgmt_ip': '203.0.113.63', 'zone': 'scada-edge', 'coap_udp5683_blocked_wan': True, 'coaps_dtls5684_enforced': True, 'well_known_core_scoped': True, 'coap_blockwise_rate_capped': True, 'coap_amp_probe_siem': True}, {'device': 'bldg-fw-04.example.com', 'vendor': 'pfSense', 'mgmt_ip': '192.0.2.64', 'zone': 'bms-lan', 'coap_udp5683_blocked_wan': True, 'coaps_dtls5684_enforced': False, 'well_known_core_scoped': True, 'coap_blockwise_rate_capped': False, 'coap_amp_probe_siem': True}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("coap_udp5683_blocked_wan")):
        passed += 1
    else:
        findings.append({"control": "coap_udp5683_blocked_wan", "issue": "Exposed UDP 5683 CoAP endpoints provide 30x-50x UDP reflection amplification DDoS", "remediation": "Block UDP 5683 inbound and outbound on all external perimeter firewalls"})
    if bool(rec.get("coaps_dtls5684_enforced")):
        passed += 1
    else:
        findings.append({"control": "coaps_dtls5684_enforced", "issue": "Unencrypted CoAP allows trivial on-path telemetry spoofing and OT actuator hijacking", "remediation": "Migrate IoT/OT telemetry from cleartext UDP 5683 to authenticated CoAPS DTLS UDP 5684"})
    if bool(rec.get("well_known_core_scoped")):
        passed += 1
    else:
        findings.append({"control": "well_known_core_scoped", "issue": "Open /.well-known/core discovery enumerates every OT sensor and fuels amplification attacks", "remediation": "Restrict CoAP /.well-known/core resource discovery to segmented IoT management gateways"})
    if bool(rec.get("coap_blockwise_rate_capped")):
        passed += 1
    else:
        findings.append({"control": "coap_blockwise_rate_capped", "issue": "Unbounded CoAP multicast discovery floods constrained OT switches and sensor CPUs", "remediation": "Rate-limit CoAP multicast (224.0.1.187 / ff0x::fd) and cap block-wise transfer sizes"})
    if bool(rec.get("coap_amp_probe_siem")):
        passed += 1
    else:
        findings.append({"control": "coap_amp_probe_siem", "issue": "Silent UDP 5683 drops hide botnet DDoS-amplifier scanning against enterprise ranges", "remediation": "Log and alert blocked external UDP 5683 CoAP probes and multicast spikes to SIEM"})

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


def audit_coap_rfc7252_udp5683_amp(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_coap_rfc7252_udp5683_amp_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV136B",
        "title": "CoAP (RFC 7252 / RFC 7959) IoT/OT UDP-5683 Amplification & DTLS-5684 Enforcement Firewall Auditor",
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


@router.get("/network/coap-rfc7252-udp5683-amp-sec", response_class=HTMLResponse)
async def page_fwv136b(request: Request) -> HTMLResponse:
    res = audit_coap_rfc7252_udp5683_amp()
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


@router.get("/network/coap-rfc7252-udp5683-amp-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv136b(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_coap_rfc7252_udp5683_amp()))


@router.post("/api/v1/network/coap-rfc7252-udp5683-amp-sec/audit")
async def api_audit_fwv136b(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_coap_rfc7252_udp5683_amp(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
