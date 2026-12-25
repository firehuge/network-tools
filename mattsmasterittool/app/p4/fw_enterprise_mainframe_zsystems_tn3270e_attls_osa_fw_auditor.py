"""Enterprise Mainframe IBM zSystems TN3270E AT-TLS, OSA-Express & Enterprise Extender Firewall Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_MAINFRAME_TN3270E_ATTLS_SEC = [
    ("target_name", "Audited target identifier", "text"),
    ("platform", "Target platform or technology", "text"),
    ("cidr", "RFC 5737 / network CIDR scope", "text"),
    ("score", "Posture score 0-100", "int"),
    ("grade", "Letter grade A-F", "text"),
    ("status", "PASS / WARN / FAIL compliance state", "text"),
    ("critical_findings", "Count of CRITICAL findings", "int"),
    ("high_findings", "Count of HIGH findings", "int"),
    ("findings", "Detailed failed control findings", "list"),
]

_STANDARDS = ['DISA IBM z/OS STIG', 'PCI-DSS Req 1/4', 'FIPS 140-3 (ICSF/CPACF)', 'NIST SP 800-53 SC-8']

_CHECKS = [('tn3270e_attls_mtls_enforced', 'TN3270E terminal sessions encrypted via AT-TLS TLS 1.2+/1.3 with X.509 client-cert mTLS (cleartext TCP/23 blocked)', 'CRITICAL', 25, 'Block cleartext TCP/23 TN3270 at perimeter and mainframe zone firewalls; require AT-TLS TLS 1.3 on TCP/992 with mutual certificate auth.'), ('cleartext_ftp_nje_jes_blocked', 'Cleartext FTP/21, NJE/175 and unauthenticated JES spool submission ports blocked', 'CRITICAL', 25, 'Disable cleartext FTP and unsigned NJE; enforce FTPS/SFTP and AT-TLS-wrapped NJE/2252 with strict partner IP allowlists.'), ('enterprise_extender_ipsec_wrapped', 'SNA Enterprise Extender (UDP/12000-12004) isolated inside z/OS IPsec IKEv2 tunnels', 'HIGH', 20, 'Wrap all Enterprise Extender UDP/12000-12004 LPAR-to-LPAR and site-to-site traffic in FIPS-approved IKEv2/IPsec ESP tunnels.'), ('osa_express_lpar_vlan_isolated', 'OSA-Express / HiperSockets LPAR interfaces segmented by dedicated VLANs and z/OS TCP/IP NetAccess zones', 'HIGH', 15, 'Enforce NetAccess security zones and separate VLANs per LPAR workload tier (prod/dev/CICS/DB2) on OSA-Express adapters.'), ('smf_119_firewall_siem_streamed', 'z/OS SMF Type 119 TCP/IP & AT-TLS handshake records streamed real-time to enterprise SIEM', 'MEDIUM', 15, 'Enable SMF Type 119 connection and AT-TLS event records and forward them to the central SIEM for anomaly correlation.')]

_DEFAULT_ITEMS = [
    {'name': 'zos-prod-lpar-01', 'platform': 'ibm-z16-zos-3.1', 'cidr': '192.0.2.190/32', 'tn3270e_attls_mtls_enforced': True, 'cleartext_ftp_nje_jes_blocked': True, 'enterprise_extender_ipsec_wrapped': True, 'osa_express_lpar_vlan_isolated': True, 'smf_119_firewall_siem_streamed': True},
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


def evaluate_targets(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Evaluate target posture against enterprise firewall/network security controls."""
    records = items if isinstance(items, list) and len(items) > 0 else _DEFAULT_ITEMS
    rows: list[dict[str, Any]] = []
    total_score = 0
    total_crit = 0
    total_high = 0

    for idx, raw in enumerate(records, start=1):
        item = raw if isinstance(raw, dict) else {}
        name = str(item.get("name") or f"target-{idx}")
        platform = str(item.get("platform") or "enterprise-network")
        cidr = str(item.get("cidr") or "192.0.2.1/32")
        score = 100
        findings: list[dict[str, Any]] = []
        crit_cnt = 0
        high_cnt = 0

        for field, desc, severity, weight, remediation in _CHECKS:
            passed = bool(item.get(field, False))
            if not passed:
                score = max(0, score - weight)
                if severity == "CRITICAL":
                    crit_cnt += 1
                elif severity == "HIGH":
                    high_cnt += 1
                findings.append({
                    "control": field,
                    "severity": severity,
                    "weight": weight,
                    "description": desc,
                    "remediation": remediation,
                })

        status = "PASS" if score >= 85 and crit_cnt == 0 else ("WARN" if score >= 65 and crit_cnt == 0 else "FAIL")
        total_score += score
        total_crit += crit_cnt
        total_high += high_cnt
        rows.append({
            "target_name": name,
            "platform": platform,
            "cidr": cidr,
            "score": score,
            "grade": _grade(score),
            "status": status,
            "critical_findings": crit_cnt,
            "high_findings": high_cnt,
            "findings": findings,
        })

    avg_score = round(total_score / max(1, len(rows)))
    overall_status = "PASS" if avg_score >= 85 and total_crit == 0 else ("WARN" if avg_score >= 65 and total_crit == 0 else "FAIL")
    return {
        "auditor": "Mainframe TN3270E/AT-TLS Guard",
        "title": "Enterprise Mainframe IBM zSystems TN3270E AT-TLS, OSA-Express & Enterprise Extender Firewall Auditor",
        "standards": _STANDARDS,
        "evaluated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "target_count": len(rows),
        "average_score": avg_score,
        "overall_grade": _grade(avg_score),
        "overall_status": overall_status,
        "critical_findings": total_crit,
        "high_findings": total_high,
        "rows": rows,
    }


def render_markdown(report: dict[str, Any]) -> str:
    """Render audit report as Markdown."""
    lines = [
        f"# {report['title']}",
        "",
        f"- **Overall Score:** {report['average_score']}/100 ({report['overall_grade']}) — **{report['overall_status']}**",
        f"- **Targets Evaluated:** {report['target_count']} | **Critical:** {report['critical_findings']} | **High:** {report['high_findings']}",
        f"- **Standards:** {', '.join(report['standards'])}",
        "",
        "| Target | Platform | CIDR | Score | Grade | Status | Critical | High |",
        "| --- | --- | --- | ---: | :---: | :---: | ---: | ---: |",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['target_name']} | {r['platform']} | `{r['cidr']}` | {r['score']} | {r['grade']} | {r['status']} | {r['critical_findings']} | {r['high_findings']} |"
        )
    for r in report["rows"]:
        if r["findings"]:
            lines.append("")
            lines.append(f"## Findings: {r['target_name']}")
            for f in r["findings"]:
                lines.append(f"- **[{f['severity']}]** `{f['control']}`: {f['description']} — *Remediation:* {f['remediation']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/mainframe-tn3270e-attls-osa-sec/audit")
async def audit_endpoint(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    items = body.get("mainframe_lpars") if isinstance(body, dict) else None
    if items is None and isinstance(body, dict):
        items = body.get("targets")
    result = evaluate_targets(items)
    if request.query_params.get("format") == "md":
        return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")
    return JSONResponse(result)


@router.get("/network/mainframe-tn3270e-attls-osa-sec.md")
async def audit_markdown_ui(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    result = evaluate_targets(None)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)
