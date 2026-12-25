"""SCTP (RFC 9260) Multi-Homing & INIT-Flood Perimeter Firewall Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_SCTP_RFC9260_MULTIHOME_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("sctp_default_deny_edge", "IP protocol 132 (SCTP) default-denied at internet edge", "bool"),
    ("init_cookie_hmac_guarded", "SCTP INIT-flood rate-limit & HMAC-SHA-256 state-cookie enforced", "bool"),
    ("multihome_addr_validated", "Multi-homed INIT/INIT-ACK IP parameters validated against policy", "bool"),
    ("asconf_unauth_blocked", "Unauthenticated SCTP ASCONF (RFC 5061) dynamic IP add dropped", "bool"),
    ("sctp_anomalies_siem", "SCTP ABORT/INIT-flood and invalid vtag anomalies alerted to SIEM", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_sctp_rfc9260_multihome_records() -> list[dict[str, Any]]:
    return [{'device': 'edge-fw-01.example.com', 'vendor': 'PAN-OS', 'mgmt_ip': '192.0.2.61', 'zone': 'inet-edge', 'sctp_default_deny_edge': True, 'init_cookie_hmac_guarded': True, 'multihome_addr_validated': True, 'asconf_unauth_blocked': True, 'sctp_anomalies_siem': True}, {'device': 'sig-gw-02.example.org', 'vendor': 'FortiOS', 'mgmt_ip': '198.51.100.62', 'zone': 'telco-dmz', 'sctp_default_deny_edge': False, 'init_cookie_hmac_guarded': False, 'multihome_addr_validated': False, 'asconf_unauth_blocked': False, 'sctp_anomalies_siem': False}, {'device': 'adc-fw-03.example.net', 'vendor': 'F5 BIG-IP', 'mgmt_ip': '203.0.113.63', 'zone': 'carrier-peering', 'sctp_default_deny_edge': True, 'init_cookie_hmac_guarded': True, 'multihome_addr_validated': True, 'asconf_unauth_blocked': True, 'sctp_anomalies_siem': True}, {'device': 'dmz-fw-04.example.com', 'vendor': 'Cisco FTD', 'mgmt_ip': '192.0.2.64', 'zone': 'partner-dmz', 'sctp_default_deny_edge': True, 'init_cookie_hmac_guarded': False, 'multihome_addr_validated': True, 'asconf_unauth_blocked': False, 'sctp_anomalies_siem': True}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("sctp_default_deny_edge")):
        passed += 1
    else:
        findings.append({"control": "sctp_default_deny_edge", "issue": "Allowing unrestricted SCTP at the perimeter exposes telecom/WebRTC stacks to kernel CVEs", "remediation": "Default-deny IP protocol 132 (SCTP) at perimeter firewalls except explicit peer allowlists"})
    if bool(rec.get("init_cookie_hmac_guarded")):
        passed += 1
    else:
        findings.append({"control": "init_cookie_hmac_guarded", "issue": "Spoofed SCTP INIT floods exhaust stateful firewall association tables and endpoint CPU", "remediation": "Enforce stateful SCTP INIT rate-limiting and RFC 9260 HMAC-SHA-256 state cookies"})
    if bool(rec.get("multihome_addr_validated")):
        passed += 1
    else:
        findings.append({"control": "multihome_addr_validated", "issue": "Unvalidated multi-home address lists let attackers redirect SCTP associations to third-party targets", "remediation": "Inspect and restrict SCTP INIT/INIT-ACK IPv4/IPv6 address parameters to authorized peer CIDRs"})
    if bool(rec.get("asconf_unauth_blocked")):
        passed += 1
    else:
        findings.append({"control": "asconf_unauth_blocked", "issue": "Unauthenticated ASCONF chunks allow mid-session association hijacking", "remediation": "Require RFC 4895 SCTP-AUTH on ASCONF chunks or block dynamic address reconfiguration at perimeter"})
    if bool(rec.get("sctp_anomalies_siem")):
        passed += 1
    else:
        findings.append({"control": "sctp_anomalies_siem", "issue": "Silent SCTP drops hide telecom signaling probes and blind-reset attacks", "remediation": "Log and alert SCTP verification-tag mismatches, INIT floods, and unauthorized ASCONF to SIEM"})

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


def audit_sctp_rfc9260_multihome(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_sctp_rfc9260_multihome_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV130B",
        "title": "SCTP (RFC 9260) Multi-Homing & INIT-Flood Perimeter Firewall Auditor",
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


@router.get("/network/sctp-rfc9260-multihome-sec", response_class=HTMLResponse)
async def page_fwv130b(request: Request) -> HTMLResponse:
    res = audit_sctp_rfc9260_multihome()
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


@router.get("/network/sctp-rfc9260-multihome-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv130b(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_sctp_rfc9260_multihome()))


@router.post("/api/v1/network/sctp-rfc9260-multihome-sec/audit")
async def api_audit_fwv130b(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_sctp_rfc9260_multihome(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
