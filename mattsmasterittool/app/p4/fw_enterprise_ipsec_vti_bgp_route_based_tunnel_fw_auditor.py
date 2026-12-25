"""Enterprise Multi-Vendor Route-Based IPsec VTI & BGP-over-VTI Anti-Replay Firewall Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_IPSEC_VTI_BGP_ROUTE_BASED_SEC = [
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

_STANDARDS = ['RFC 7296 (IKEv2)', 'RFC 4303 (ESP Anti-Replay)', 'NIST SP 800-77r1', 'CNSA / FIPS 140-3']

_CHECKS = [('ikev2_pfs_aes256gcm_enforced', 'Route-based VTI tunnels enforce IKEv2 with PFS DH Group 19/20/21 and AES-256-GCM AEAD (no IKEv1/3DES/SHA1)', 'CRITICAL', 25, 'Migrate all route-based VTI tunnels to IKEv2, AES-256-GCM, SHA-384, and PFS Group 19+ with <=8h Phase-2 SA lifetimes.'), ('esp_anti_replay_window_enabled', 'IPsec ESP anti-replay sequence-number window enabled on every VTI tunnel (anti-replay never disabled)', 'CRITICAL', 25, 'Enable ESP anti-replay protection (window size 64-1024) on every VTI interface to prevent packet-injection replay attacks.'), ('bgp_over_vti_auth_max_prefix', 'BGP-over-VTI peering enforces TCP-AO/MD5 authentication and strict per-tunnel maximum-prefix limits', 'HIGH', 20, 'Configure BGP authentication and explicit inbound/outbound prefix-lists with max-prefix shutdown thresholds on every VTI neighbor.'), ('dpd_bfd_fast_failover_active', 'Dead Peer Detection (DPD) and BFD/tunnel-monitor active for deterministic ECMP/backup VTI failover', 'HIGH', 15, 'Enable IKEv2 DPD and BFD/tunnel-monitor probing on redundant VTI pairs to eliminate black-holed traffic during peer outages.'), ('vti_mss_clamp_and_siem_alerts', 'TCP MSS clamping (<=1360) and IKEv2/BGP flap + SA-drop alerts forwarded to central SIEM', 'MEDIUM', 15, 'Set TCP MSS clamping on VTI interfaces to prevent Path-MTU fragmentation issues and stream IKEv2/BGP state events to SIEM.')]

_DEFAULT_ITEMS = [
    {'name': 'vti-panos-to-aws-tgw-01', 'platform': 'panos-11-route-vti', 'cidr': '192.0.2.161/32', 'ikev2_pfs_aes256gcm_enforced': True, 'esp_anti_replay_window_enabled': True, 'bgp_over_vti_auth_max_prefix': True, 'dpd_bfd_fast_failover_active': True, 'vti_mss_clamp_and_siem_alerts': True},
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
        "auditor": "IPsec VTI & BGP-over-VTI Guard",
        "title": "Enterprise Multi-Vendor Route-Based IPsec VTI & BGP-over-VTI Anti-Replay Firewall Auditor",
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


@router.post("/api/v1/network/ipsec-vti-bgp-route-based-sec/audit")
async def audit_endpoint(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    items = body.get("vti_tunnels") if isinstance(body, dict) else None
    if items is None and isinstance(body, dict):
        items = body.get("targets")
    result = evaluate_targets(items)
    if request.query_params.get("format") == "md":
        return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")
    return JSONResponse(result)


@router.get("/network/ipsec-vti-bgp-route-based-sec.md")
async def audit_markdown_ui(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    result = evaluate_targets(None)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)
