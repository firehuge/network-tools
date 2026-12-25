"""SIP ALG Pinholing & SIPS/SRTP (RFC 3261 / RFC 3711) VoIP Toll-Fraud Firewall Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_SIP_ALG_SIPS_RFC3711_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("sip_alg_disabled_on_fw", "Legacy firewall SIP ALG disabled in favor of dedicated SBC", "bool"),
    ("sip_trunk_peers_allowlisted", "UDP/TCP 5060-5061 restricted to explicit SIP carrier IPs", "bool"),
    ("sips_tls_and_srtp_enforced", "SIPS (TLS 1.2+) signaling and SRTP (RFC 3711) media enforced", "bool"),
    ("sdp_media_port_range_bounded", "RTP/SRTP media pinholes bounded to SBC port range", "bool"),
    ("sip_flood_401_403_siem", "SIP REGISTER/INVITE floods and 401/403 spikes alerted to SIEM", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_sip_alg_sips_rfc3711_records() -> list[dict[str, Any]]:
    return [{'device': 'edge-fw-01.example.com', 'vendor': 'PAN-OS', 'mgmt_ip': '192.0.2.101', 'zone': 'voip-dmz', 'sip_alg_disabled_on_fw': True, 'sip_trunk_peers_allowlisted': True, 'sips_tls_and_srtp_enforced': True, 'sdp_media_port_range_bounded': True, 'sip_flood_401_403_siem': True}, {'device': 'branch-fw-02.example.org', 'vendor': 'FortiOS', 'mgmt_ip': '198.51.100.102', 'zone': 'branch-wan', 'sip_alg_disabled_on_fw': False, 'sip_trunk_peers_allowlisted': False, 'sips_tls_and_srtp_enforced': False, 'sdp_media_port_range_bounded': False, 'sip_flood_401_403_siem': False}, {'device': 'hq-fw-03.example.net', 'vendor': 'Cisco FTD', 'mgmt_ip': '203.0.113.103', 'zone': 'sbc-edge', 'sip_alg_disabled_on_fw': True, 'sip_trunk_peers_allowlisted': True, 'sips_tls_and_srtp_enforced': True, 'sdp_media_port_range_bounded': True, 'sip_flood_401_403_siem': True}, {'device': 'site-fw-04.example.com', 'vendor': 'pfSense', 'mgmt_ip': '192.0.2.104', 'zone': 'voice-wan', 'sip_alg_disabled_on_fw': True, 'sip_trunk_peers_allowlisted': True, 'sips_tls_and_srtp_enforced': False, 'sdp_media_port_range_bounded': False, 'sip_flood_401_403_siem': True}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("sip_alg_disabled_on_fw")):
        passed += 1
    else:
        findings.append({"control": "sip_alg_disabled_on_fw", "issue": "Stateful firewall SIP ALGs open arbitrary NAT pinholes via forged SDP headers and corrupt TLS SIP", "remediation": "Disable firewall SIP ALG and terminate VoIP trunks exclusively on a hardened SBC"})
    if bool(rec.get("sip_trunk_peers_allowlisted")):
        passed += 1
    else:
        findings.append({"control": "sip_trunk_peers_allowlisted", "issue": "Internet-exposed SIP ports suffer continuous REGISTER/INVITE toll-fraud brute forcing", "remediation": "Restrict SIP signaling ports strictly to authorized carrier SBC CIDR allowlists"})
    if bool(rec.get("sips_tls_and_srtp_enforced")):
        passed += 1
    else:
        findings.append({"control": "sips_tls_and_srtp_enforced", "issue": "Cleartext SIP/RTP exposes VoIP credentials, DTMF PINs, and voice audio to wiretapping", "remediation": "Require SIPS over TLS 1.2+ (5061) and AES-CM/GCM SRTP (RFC 3711) on external trunks"})
    if bool(rec.get("sdp_media_port_range_bounded")):
        passed += 1
    else:
        findings.append({"control": "sdp_media_port_range_bounded", "issue": "Allowing any high UDP port for media creates a wide covert C2/exfiltration channel", "remediation": "Restrict RTP/SRTP media firewall rules to the dedicated SBC media range and peer IPs"})
    if bool(rec.get("sip_flood_401_403_siem")):
        passed += 1
    else:
        findings.append({"control": "sip_flood_401_403_siem", "issue": "Unmonitored SIP auth failures precede international toll-fraud PBX compromises", "remediation": "Alert SIEM on SIP REGISTER/INVITE floods and unauthorized international call spikes"})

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


def audit_sip_alg_sips_rfc3711(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_sip_alg_sips_rfc3711_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV131B",
        "title": "SIP ALG Pinholing & SIPS/SRTP (RFC 3261 / RFC 3711) VoIP Toll-Fraud Firewall Auditor",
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


@router.get("/network/sip-alg-sips-rfc3711-sec", response_class=HTMLResponse)
async def page_fwv131b(request: Request) -> HTMLResponse:
    res = audit_sip_alg_sips_rfc3711()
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


@router.get("/network/sip-alg-sips-rfc3711-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv131b(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_sip_alg_sips_rfc3711()))


@router.post("/api/v1/network/sip-alg-sips-rfc3711-sec/audit")
async def api_audit_fwv131b(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_sip_alg_sips_rfc3711(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
