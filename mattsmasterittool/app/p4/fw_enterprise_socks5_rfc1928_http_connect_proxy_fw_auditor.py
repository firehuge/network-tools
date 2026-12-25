"""Enterprise SOCKS5 (RFC 1928) & Explicit HTTP CONNECT Egress Proxy Anti-Pivot Firewall Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_SOCKS5_HTTP_CONNECT_PROXY_SEC = [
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

_STANDARDS = ['RFC 1928 (SOCKS5)', 'RFC 9110 (HTTP CONNECT)', 'NIST SP 800-41r1', 'CISA Egress Control']

_CHECKS = [('proxy_strong_auth_no_anonymous_relay', 'Explicit SOCKS5 and HTTP CONNECT proxies require Kerberos/GSSAPI, mTLS, or OIDC/LDAP auth (anonymous/open relay disabled)', 'CRITICAL', 25, 'Disable unauthenticated SOCKS5 (method 0x00) and open HTTP CONNECT relays, enforcing strong identity-bound authentication.'), ('connect_destination_rfc1918_metadata_denied', 'Proxies block CONNECT/SOCKS5 tunnels to RFC 1918, loopback, link-local, and cloud metadata IPs to prevent internal SSRF pivoting', 'CRITICAL', 25, 'Configure explicit destination-IP deny lists on all egress proxies blocking internal corporate, localhost, and metadata destinations.'), ('connect_port_allowlist_443_only_enforced', 'HTTP CONNECT restricts tunnel destination ports strictly to TLS 443 (blocking arbitrary SSH/22, RDP/3389, SMB/445 tunneling)', 'HIGH', 20, 'Lock HTTP CONNECT Safe_ports/SSL_ports strictly to 443 (and audited exceptions) so attackers cannot tunnel C2 or SSH through web proxies.'), ('direct_egress_blocked_force_proxy_inspection', 'Perimeter firewalls block direct workstation/server egress on TCP 80/443/1080 so workloads cannot bypass proxy TLS/URL inspection', 'HIGH', 15, 'Enforce firewall egress rules allowing outbound web traffic only from authorized proxy/SWG nodes rather than general user subnets.'), ('proxy_tunnel_dest_ja4_siem_logging', 'Authenticated user, SNI/destination FQDN, port, bytes, and denied CONNECT/SOCKS5 pivot attempts log to central SIEM', 'MEDIUM', 15, 'Stream structured proxy tunnel logs (with user identity, SNI, and SSRF-deny reason codes) to central SIEM for threat hunting.')]

_DEFAULT_ITEMS = [
    {'name': 'egress-explicit-proxy-socks5-01', 'platform': 'squid-envoy-zscaler-panos-swg', 'cidr': '203.0.113.224/32', 'proxy_strong_auth_no_anonymous_relay': True, 'connect_destination_rfc1918_metadata_denied': True, 'connect_port_allowlist_443_only_enforced': True, 'direct_egress_blocked_force_proxy_inspection': True, 'proxy_tunnel_dest_ja4_siem_logging': True},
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
        "title": 'Enterprise SOCKS5 (RFC 1928) & Explicit HTTP CONNECT Egress Proxy Anti-Pivot Firewall Auditor',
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


@router.post("/api/v1/network/socks5-http-connect-proxy-sec/audit")
async def audit_endpoint(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    items = body.get("egress_proxies") if isinstance(body, dict) else None
    if items is None and isinstance(body, dict):
        items = body.get("targets")
    result = evaluate_targets(items)
    if request.query_params.get("format") == "md":
        return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")
    return JSONResponse(result)


@router.get("/network/socks5-http-connect-proxy-sec.md")
async def audit_markdown_ui(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    result = evaluate_targets(None)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)
