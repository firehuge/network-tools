"""Enterprise Web-Proxy ICAP-over-TLS (RFC 3507) DLP/AV Inspection & WCCPv2 Redirect Hardening Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_ICAP_TLS_RFC3507_WCCP_DLP_PROXY_SEC = [
    ("target_name", "Audited target identifier", "text"),
    ("platform", "Target platform or technology", "text"),
    ("cidr", "RFC 5737 / RFC 3849 network CIDR scope", "text"),
    ("score", "Posture score 0-100", "int"),
    ("grade", "Letter grade A-F", "text"),
    ("status", "PASS / WARN / FAIL compliance state", "text"),
    ("critical_findings", "Count of CRITICAL findings", "int"),
    ("high_findings", "Count of HIGH findings", "int"),
    ("findings", "Detailed failed control findings", "list"),
]

_STANDARDS = ['RFC 3507 (ICAP)', 'ICAPS (TLS 11344)', 'NIST SP 800-53 SC-7', 'DLP Perimeter']

_CHECKS = [('icaps_mtls_port11344_cleartext_disabled', 'Proxy-to-DLP/AV inspection uses ICAP-over-mTLS (port 11344) with TLS 1.2+/1.3 and cleartext ICAP port 1344 disabled', 'CRITICAL', 25, 'Migrate all SWG/ADC ICAP integrations from cleartext TCP/1344 to mutually authenticated ICAPS (TCP/11344) to protect decrypted payloads in transit.'), ('wccpv2_auth_and_gre_acl_source_pinned', 'WCCPv2 router-to-proxy redirection enforces cryptographic service-group authentication and pinned proxy-IP GRE/L2 ACLs', 'CRITICAL', 25, 'Authenticate WCCPv2 service groups with rotated secrets and restrict WCCP UDP/2048 + GRE redirect peers to allow-listed proxy IPs.'), ('dlp_fail_closed_high_risk_zones', 'ICAP REQMOD/RESPMOD policies fail closed on high-risk egress/upload zones rather than silently bypassing DLP on server timeout', 'HIGH', 20, 'Configure deterministic fail-closed ICAP error handling for sensitive outbound file transfers and maintain redundant active-active ICAP pools.'), ('icap_preview_and_oversize_file_policy', 'ICAP preview buffers, trickle-mode timeouts, and oversize-file thresholds prevent inspection bypass via huge/chunked archives', 'HIGH', 15, 'Bound max-file-size bypass rules, inspect nested archives, and tune ICAP preview/trickle settings to close chunked-transfer evasion.'), ('icap_bypass_and_dlp_verdict_siem_logs', 'ICAP server health failovers, fail-open events, and DLP/AV block verdicts stream with user/session IDs to central SIEM', 'MEDIUM', 15, 'Forward ICAP verdict, timeout-bypass, and WCCPv2 topology-change events to SIEM with automated alerting on inspection gaps.')]

_DEFAULT_ITEMS = [
    {'name': 'swg-icaps-dlp-wccp-01', 'platform': 'f5-squid-bluecoat-panos-icaps', 'cidr': '203.0.113.213/32', 'icaps_mtls_port11344_cleartext_disabled': True, 'wccpv2_auth_and_gre_acl_source_pinned': True, 'dlp_fail_closed_high_risk_zones': True, 'icap_preview_and_oversize_file_policy': True, 'icap_bypass_and_dlp_verdict_siem_logs': True},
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
    """Evaluate target posture against security controls."""
    records = items if isinstance(items, list) and items else _DEFAULT_ITEMS
    rows: list[dict[str, Any]] = []
    total_crit = 0
    total_high = 0
    for idx, raw in enumerate(records, start=1):
        item = raw if isinstance(raw, dict) else {}
        name = str(item.get("name") or item.get("target_name") or f"target-{idx}")
        platform = str(item.get("platform") or "enterprise-network")
        cidr = str(item.get("cidr") or "192.0.2.0/24")
        score = 100
        crit = 0
        high = 0
        findings: list[dict[str, Any]] = []
        for key, desc, sev, penalty, rem in _CHECKS:
            passed = bool(item.get(key, False))
            if not passed:
                score = max(0, score - penalty)
                if sev == "CRITICAL":
                    crit += 1
                elif sev == "HIGH":
                    high += 1
                findings.append({
                    "control": key,
                    "severity": sev,
                    "description": desc,
                    "penalty": penalty,
                    "remediation": rem,
                })
        status = "PASS" if score >= 85 and crit == 0 else ("WARN" if score >= 65 and crit == 0 else "FAIL")
        total_crit += crit
        total_high += high
        rows.append({
            "target_name": name,
            "platform": platform,
            "cidr": cidr,
            "score": score,
            "grade": _grade(score),
            "status": status,
            "critical_findings": crit,
            "high_findings": high,
            "findings": findings,
        })
    avg_score = round(sum(r["score"] for r in rows) / len(rows)) if rows else 0
    overall_status = "PASS" if avg_score >= 85 and total_crit == 0 else ("WARN" if avg_score >= 65 and total_crit == 0 else "FAIL")
    return {
        "title": 'Enterprise Web-Proxy ICAP-over-TLS (RFC 3507) DLP/AV Inspection & WCCPv2 Redirect Hardening Auditor',
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "standards": list(_STANDARDS),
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


@router.post("/api/v1/network/icap-tls-wccp-dlp-proxy-sec/audit")
async def audit_endpoint(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    items = body.get("proxy_chains") if isinstance(body, dict) else None
    if items is None and isinstance(body, dict):
        items = body.get("targets")
    result = evaluate_targets(items)
    if request.query_params.get("format") == "md":
        return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")
    return JSONResponse(result)


@router.get("/network/icap-tls-wccp-dlp-proxy-sec.md")
async def audit_markdown_ui(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    result = evaluate_targets(None)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)
