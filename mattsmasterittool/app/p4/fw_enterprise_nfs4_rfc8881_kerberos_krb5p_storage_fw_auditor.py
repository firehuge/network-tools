"""NFSv4.1/4.2 (RFC 8881) Storage Firewall & RPCSEC_GSS krb5p / RPC-with-TLS Auditor."""
from __future__ import annotations

import html
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

TITLE = 'NFSv4.1/4.2 (RFC 8881) Storage Firewall & RPCSEC_GSS krb5p / RPC-with-TLS Auditor'
SLUG = 'nfs4-rfc8881-kerberos-krb5p-sec'
CHECKS = [('legacy_portmapper_blocked', 'Block legacy NFSv3/portmapper TCP/UDP 111 and mountd across firewall zones', 25, 'CRITICAL'), ('krb5p_or_rpctls_enforced', 'Require RPCSEC_GSS sec=krb5p or RFC 9289 RPC-with-TLS on TCP 2049', 25, 'CRITICAL'), ('root_squash_enforced', 'Enforce root_squash and disallow no_root_squash on all exported volumes', 20, 'HIGH'), ('wildcard_exports_denied', 'Deny wildcard (*) NFS export ACLs and bind explicit storage CIDR lists', 15, 'HIGH'), ('storage_vrf_segmented', 'Confine TCP 2049 NFSv4 traffic to dedicated storage VRF/VLAN with stateful inspection', 15, 'MEDIUM')]
DEMO_TARGETS = [{'target': 'nas-fw-core-01.example.com', 'ip': '192.0.2.141', 'zone': 'STORAGE-VRF', 'legacy_portmapper_blocked': True, 'krb5p_or_rpctls_enforced': True, 'root_squash_enforced': True, 'wildcard_exports_denied': True, 'storage_vrf_segmented': True}, {'target': 'hpc-nfs-gw-02.example.org', 'ip': '198.51.100.142', 'zone': 'APP-STORAGE', 'legacy_portmapper_blocked': True, 'krb5p_or_rpctls_enforced': False, 'root_squash_enforced': True, 'wildcard_exports_denied': False, 'storage_vrf_segmented': True}, {'target': 'legacy-filer-gw-03.example.net', 'ip': '203.0.113.143', 'zone': 'CORP-LAN', 'legacy_portmapper_blocked': False, 'krb5p_or_rpctls_enforced': False, 'root_squash_enforced': False, 'wildcard_exports_denied': False, 'storage_vrf_segmented': False}]

COLS_NFS4_RFC8881_KERBEROS_KRB5P_SEC = [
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
