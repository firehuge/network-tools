"""Enterprise RPKI-to-Router (RFC 8210) Transport Security, Redundancy & BGP ASPA Route-Leak Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_RPKI_RTR_RFC8210_ASPA_BGP_SEC = [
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

_STANDARDS = ['RFC 8210 (RPKI-RTR)', 'RFC 9234 (BGP Roles/OTC)', 'IETF ASPA', 'NIST SP 800-189']

_CHECKS = [('rtr_transport_tls_ssh_tcpao_secured', 'RPKI-to-Router (RTR) sessions between border routers and relying-party caches use TLS, SSH, or TCP-AO (no cleartext TCP/323)', 'CRITICAL', 25, 'Migrate RPKI-RTR sessions off cleartext TCP/323 to mutual-TLS, SSH transport, or TCP-AO over dedicated out-of-band management VRFs.'), ('diverse_relying_party_cache_quorum', 'Border routers peer with >=2 diverse RPKI relying-party implementations (e.g., Routinator + OctoRPKI/rpki-client) with stale-cache guards', 'CRITICAL', 25, 'Deploy at least two independent RPKI validators on separate failure domains with bounded expire timers so single-vendor bugs cannot blank ROV tables.'), ('bgp_otc_rfc9234_and_aspa_leak_guard', 'eBGP border sessions enforce RFC 9234 BGP Roles/OTC and ASPA-aligned route-leak rejection on customer/peer/provider links', 'HIGH', 20, 'Enable RFC 9234 BGP Roles (Only-to-Customer attribute) and ASPA validation alongside strict IRR/ROA prefix filters.'), ('rpki_tal_integrity_and_slurm_audit', 'RPKI Trust Anchor Locators (TALs) are checksum-pinned and local SLURM exception files require change-controlled approval', 'HIGH', 15, 'Pin RIR TAL hashes in version control and audit any local SLURM overrides weekly so temporary whitelist entries do not persist.'), ('roa_expiry_and_rtr_flap_siem_alerts', 'Automated telemetry alerts on RTR cache desync, sudden VRP count drops (>10%), and approaching ROA expirations', 'MEDIUM', 15, 'Monitor RPKI validator Prometheus/SNMP metrics for VRP count anomalies, RTR session flaps, and RIR manifest/ROA expiration windows.')]

_DEFAULT_ITEMS = [
    {'name': 'border-rpki-rtr-aspa-01', 'platform': 'frr-iosxr-junos-routinator', 'cidr': '203.0.113.174/32', 'rtr_transport_tls_ssh_tcpao_secured': True, 'diverse_relying_party_cache_quorum': True, 'bgp_otc_rfc9234_and_aspa_leak_guard': True, 'rpki_tal_integrity_and_slurm_audit': True, 'roa_expiry_and_rtr_flap_siem_alerts': True},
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
        "title": 'Enterprise RPKI-to-Router (RFC 8210) Transport Security, Redundancy & BGP ASPA Route-Leak Auditor',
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


@router.post("/api/v1/network/rpki-rtr-aspa-bgp-sec/audit")
async def audit_endpoint(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    items = body.get("rpki_caches") if isinstance(body, dict) else None
    if items is None and isinstance(body, dict):
        items = body.get("targets")
    result = evaluate_targets(items)
    if request.query_params.get("format") == "md":
        return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")
    return JSONResponse(result)


@router.get("/network/rpki-rtr-aspa-bgp-sec.md")
async def audit_markdown_ui(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    result = evaluate_targets(None)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)
