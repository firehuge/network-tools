"""Network Printing (IPP/CUPS 631, LPD 515 & JetDirect 9100) Segmentation Firewall Auditor."""
from __future__ import annotations

import html
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

TITLE = 'Network Printing (IPP/CUPS 631, LPD 515 & JetDirect 9100) Segmentation Firewall Auditor'
SLUG = 'ipp-cups-lpd-print-spool-sec'
CHECKS = [('cups_udp_631_blocked', 'Block inbound CUPS-browsed UDP 631 across untrusted zones to neutralize CVE-2024-47176 RCE', 25, 'CRITICAL'), ('raw_jetdirect_9100_isolated', 'Restrict raw JetDirect TCP 9100 strictly to print-server /32 sources on dedicated print VLAN', 25, 'CRITICAL'), ('legacy_lpd_515_blocked', 'Block legacy cleartext LPD TCP 515 across campus and datacenter firewall zones', 20, 'HIGH'), ('ipps_tls13_enforced', 'Require authenticated IPPS over TLS 1.2+/1.3 for enterprise print queues', 15, 'HIGH'), ('print_vlan_egress_denied', 'Deny printer-VLAN egress to internet and server subnets to stop PostScript/PJL pivoting', 15, 'MEDIUM')]
DEMO_TARGETS = [{'target': 'campus-seg-fw-01.example.com', 'ip': '192.0.2.104', 'zone': 'PRINT-VLAN', 'cups_udp_631_blocked': True, 'raw_jetdirect_9100_isolated': True, 'legacy_lpd_515_blocked': True, 'ipps_tls13_enforced': True, 'print_vlan_egress_denied': True}, {'target': 'branch-fw-02.example.org', 'ip': '198.51.100.105', 'zone': 'BRANCH-LAN', 'cups_udp_631_blocked': True, 'raw_jetdirect_9100_isolated': False, 'legacy_lpd_515_blocked': True, 'ipps_tls13_enforced': False, 'print_vlan_egress_denied': True}, {'target': 'legacy-office-fw-03.example.net', 'ip': '203.0.113.106', 'zone': 'FLAT-LAN', 'cups_udp_631_blocked': False, 'raw_jetdirect_9100_isolated': False, 'legacy_lpd_515_blocked': False, 'ipps_tls13_enforced': False, 'print_vlan_egress_denied': False}]

COLS_IPP_CUPS_LPD_PRINT_SPOOL_SEC = [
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
