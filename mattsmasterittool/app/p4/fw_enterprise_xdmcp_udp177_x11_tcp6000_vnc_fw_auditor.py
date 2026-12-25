"""Unencrypted Remote Display (XDMCP UDP 177, X11 TCP 6000-6063 & VNC 5900) Firewall Auditor."""
from __future__ import annotations

import html
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

TITLE = 'Unencrypted Remote Display (XDMCP UDP 177, X11 TCP 6000-6063 & VNC 5900) Firewall Auditor'
SLUG = 'xdmcp-x11-vnc-cleartext-sec'
CHECKS = [('xdmcp_177_blocked', 'Explicitly block XDMCP UDP/TCP 177 across all perimeter, DMZ, and user VLANs', 25, 'CRITICAL'), ('x11_6000_6063_blocked', 'Block raw X11 TCP 6000-6063 forwarding to prevent keystroke sniffing and screen capture', 25, 'CRITICAL'), ('raw_vnc_5900_blocked', 'Block unencrypted VNC TCP 5900-5909 across firewall zones and require SSH/TLS bastion', 20, 'HIGH'), ('mfa_bastion_enforced', 'Route all authorized GUI administration through MFA-enforced jump hosts with session recording', 15, 'HIGH'), ('gui_scan_siem_alerted', 'Log and alert in SIEM on inbound scans targeting ports 177, 5900-5909, or 6000-6063', 15, 'MEDIUM')]
DEMO_TARGETS = [{'target': 'seg-fw-core-01.example.com', 'ip': '192.0.2.101', 'zone': 'DC-SEG', 'xdmcp_177_blocked': True, 'x11_6000_6063_blocked': True, 'raw_vnc_5900_blocked': True, 'mfa_bastion_enforced': True, 'gui_scan_siem_alerted': True}, {'target': 'campus-fw-02.example.org', 'ip': '198.51.100.102', 'zone': 'USER-VLAN', 'xdmcp_177_blocked': True, 'x11_6000_6063_blocked': True, 'raw_vnc_5900_blocked': False, 'mfa_bastion_enforced': False, 'gui_scan_siem_alerted': True}, {'target': 'legacy-lab-fw-03.example.net', 'ip': '203.0.113.103', 'zone': 'LAB-NET', 'xdmcp_177_blocked': False, 'x11_6000_6063_blocked': False, 'raw_vnc_5900_blocked': False, 'mfa_bastion_enforced': False, 'gui_scan_siem_alerted': False}]

COLS_XDMCP_X11_VNC_CLEARTEXT_SEC = [
    ("target", "Audited firewall, WAF, or gateway hostname", "text"),
    ("ip", "Management or VIP address (RFC 5737)", "text"),
    ("zone", "Security zone or VRF", "text"),
    ("score", "Weighted compliance score (0-100)", "int"),
    ("grade", "Letter grade (A-F)", "text"),
    ("status", "Pass or Fail compliance verdict", "enum"),
    ("failed_controls", "Count of failed security controls", "int"),
    ("findings", "Detailed remediation findings", "list"),
]


def _grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def evaluate_targets(targets: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = targets if isinstance(targets, list) and targets else DEMO_TARGETS
    rows: list[dict[str, Any]] = []
    for raw in items:
        score = 0
        findings: list[str] = []
        for key, desc, weight, sev in CHECKS:
            if bool(raw.get(key, False)):
                score += weight
            else:
                findings.append(f"[{sev}] {desc}")
        grade = _grade(score)
        rows.append(
            {
                "target": str(raw.get("target", "unknown.example.com")),
                "ip": str(raw.get("ip", "192.0.2.1")),
                "zone": str(raw.get("zone", "DMZ")),
                "score": score,
                "grade": grade,
                "status": "PASS" if score >= 80 else "FAIL",
                "failed_controls": len(findings),
                "findings": findings,
            }
        )
    avg_score = round(sum(r["score"] for r in rows) / max(len(rows), 1), 1)
    passing = sum(1 for r in rows if r["status"] == "PASS")
    return {
        "auditor": SLUG,
        "title": TITLE,
        "total_targets": len(rows),
        "passing_targets": passing,
        "failing_targets": len(rows) - passing,
        "average_score": avg_score,
        "rows": rows,
    }


@router.get(f"/network/{SLUG}", response_class=HTMLResponse)
async def ui_page(request: Request) -> HTMLResponse:
    report = evaluate_targets()
    trs = []
    for r in report["rows"]:
        f_txt = "; ".join(r["findings"]) if r["findings"] else "All controls verified"
        trs.append(
            "<tr>"
            f"<td>{html.escape(r['target'])}</td>"
            f"<td>{html.escape(r['ip'])}</td>"
            f"<td>{html.escape(r['zone'])}</td>"
            f"<td>{r['score']}</td>"
            f"<td>{html.escape(r['grade'])}</td>"
            f"<td>{html.escape(r['status'])}</td>"
            f"<td>{html.escape(f_txt)}</td>"
            "</tr>"
        )
    body = (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        f"<title>{html.escape(TITLE)}</title></head><body>"
        f"<h1>{html.escape(TITLE)}</h1>"
        f"<p>Average Score: {report['average_score']} | Passing: {report['passing_targets']}/{report['total_targets']}</p>"
        f"<p><a href='/network/{SLUG}/report.md'>Download Markdown Report</a></p>"
        "<table><thead><tr>"
        "<th scope='col'>Target</th><th scope='col'>IP</th><th scope='col'>Zone</th>"
        "<th scope='col'>Score</th><th scope='col'>Grade</th><th scope='col'>Status</th>"
        "<th scope='col'>Findings</th>"
        "</tr></thead><tbody>"
        + "".join(trs)
        + "</tbody></table></body></html>"
    )
    return HTMLResponse(content=body)


@router.get(f"/network/{SLUG}/report.md", response_class=PlainTextResponse)
async def md_report(request: Request) -> PlainTextResponse:
    report = evaluate_targets()
    lines = [
        f"# {TITLE}",
        "",
        f"- Total Targets: {report['total_targets']}",
        f"- Passing: {report['passing_targets']}",
        f"- Average Score: {report['average_score']}",
        "",
        "| Target | IP | Zone | Score | Grade | Status | Failed Controls |",
        "| --- | --- | --- | ---: | --- | --- | ---: |",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['target']} | {r['ip']} | {r['zone']} | {r['score']} | {r['grade']} | {r['status']} | {r['failed_controls']} |"
        )
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


@router.post(f"/api/v1/network/{SLUG}/audit")
async def api_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    orgs = apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    targets = payload.get("targets") if isinstance(payload, dict) else None
    result = evaluate_targets(targets)
    result["allowed_orgs"] = orgs
    return JSONResponse(result)


def register(app, T=None):
    app.include_router(router)
