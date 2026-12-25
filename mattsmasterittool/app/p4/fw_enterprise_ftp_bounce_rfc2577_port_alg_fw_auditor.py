"""FTP Bounce Attack (RFC 2577) PORT/EPRT ALG Pinholing & Cleartext Credential Firewall Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_FTP_BOUNCE_RFC2577_ALG_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("third_party_port_eprt_blocked", "Third-party FTP PORT/EPRT bounce targets strictly blocked", "bool"),
    ("privileged_data_ports_blocked", "FTP PORT/EPRT targets below TCP 1024 rejected", "bool"),
    ("cleartext_ftp_denied_edge", "Cleartext FTP (TCP 21) denied at internet perimeter (SFTP/FTPS only)", "bool"),
    ("pasv_port_range_bounded", "FTPS passive (PASV/EPSV) data ports tightly bounded", "bool"),
    ("ftp_bounce_attempt_siem", "Blocked FTP bounce / invalid PORT attempts alerted to SIEM", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_ftp_bounce_rfc2577_alg_records() -> list[dict[str, Any]]:
    return [{'device': 'dmz-fw-01.example.com', 'vendor': 'PAN-OS', 'mgmt_ip': '192.0.2.111', 'zone': 'mft-dmz', 'third_party_port_eprt_blocked': True, 'privileged_data_ports_blocked': True, 'cleartext_ftp_denied_edge': True, 'pasv_port_range_bounded': True, 'ftp_bounce_attempt_siem': True}, {'device': 'legacy-fw-02.example.org', 'vendor': 'FortiOS', 'mgmt_ip': '198.51.100.112', 'zone': 'partner-ftp', 'third_party_port_eprt_blocked': False, 'privileged_data_ports_blocked': False, 'cleartext_ftp_denied_edge': False, 'pasv_port_range_bounded': False, 'ftp_bounce_attempt_siem': False}, {'device': 'edge-fw-03.example.net', 'vendor': 'Cisco FTD', 'mgmt_ip': '203.0.113.113', 'zone': 'ext-dmz', 'third_party_port_eprt_blocked': True, 'privileged_data_ports_blocked': True, 'cleartext_ftp_denied_edge': True, 'pasv_port_range_bounded': True, 'ftp_bounce_attempt_siem': True}, {'device': 'site-fw-04.example.com', 'vendor': 'VyOS', 'mgmt_ip': '192.0.2.114', 'zone': 'edi-dmz', 'third_party_port_eprt_blocked': True, 'privileged_data_ports_blocked': True, 'cleartext_ftp_denied_edge': False, 'pasv_port_range_bounded': False, 'ftp_bounce_attempt_siem': True}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("third_party_port_eprt_blocked")):
        passed += 1
    else:
        findings.append({"control": "third_party_port_eprt_blocked", "issue": "RFC 2577 FTP bounce lets attackers scan internal RFC 1918 hosts and bypass firewall ACLs via forged PORT commands", "remediation": "Require FTP PORT/EPRT IP to match the control-channel client IP and block third-party targets"})
    if bool(rec.get("privileged_data_ports_blocked")):
        passed += 1
    else:
        findings.append({"control": "privileged_data_ports_blocked", "issue": "Allowing FTP data connections to privileged ports (< 1024) enables protocol smuggling into SMTP/SSH/DNS", "remediation": "Drop any FTP PORT/EPRT command requesting a destination port < 1024"})
    if bool(rec.get("cleartext_ftp_denied_edge")):
        passed += 1
    else:
        findings.append({"control": "cleartext_ftp_denied_edge", "issue": "Plaintext FTP transmits credentials and file data unencrypted and invites ALG pinhole abuse", "remediation": "Block cleartext FTP at internet edges and mandate SFTP (SSH) or explicit FTPS over TLS 1.2+"})
    if bool(rec.get("pasv_port_range_bounded")):
        passed += 1
    else:
        findings.append({"control": "pasv_port_range_bounded", "issue": "Wide ephemeral passive port ranges weaken DMZ micro-segmentation", "remediation": "Constrain FTPS passive data ports to a narrow dedicated range on DMZ transfer gateways"})
    if bool(rec.get("ftp_bounce_attempt_siem")):
        passed += 1
    else:
        findings.append({"control": "ftp_bounce_attempt_siem", "issue": "Silent FTP ALG drops hide active internal-network pivot scanning", "remediation": "Alert SIEM on every blocked FTP PORT/EPRT mismatch or privileged-port bounce attempt"})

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


def audit_ftp_bounce_rfc2577_alg(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_ftp_bounce_rfc2577_alg_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV131C",
        "title": "FTP Bounce Attack (RFC 2577) PORT/EPRT ALG Pinholing & Cleartext Credential Firewall Auditor",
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


@router.get("/network/ftp-bounce-rfc2577-alg-sec", response_class=HTMLResponse)
async def page_fwv131c(request: Request) -> HTMLResponse:
    res = audit_ftp_bounce_rfc2577_alg()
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


@router.get("/network/ftp-bounce-rfc2577-alg-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv131c(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_ftp_bounce_rfc2577_alg()))


@router.post("/api/v1/network/ftp-bounce-rfc2577-alg-sec/audit")
async def api_audit_fwv131c(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_ftp_bounce_rfc2577_alg(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
