"""Enterprise IGP Control-Plane Auth (IS-IS RFC 5310 HMAC-SHA & OSPFv3 RFC 7166 Trailer) Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_IGP_ISIS_RFC5310_OSPFV3_RFC7166_SEC = [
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

_STANDARDS = ['RFC 5310 (IS-IS HMAC-SHA)', 'RFC 7166 (OSPFv3 Auth)', 'RFC 5709 (OSPFv2 HMAC-SHA)', 'NIST SP 800-53 SC-8']

_CHECKS = [('isis_hmac_sha256_hello_lsp_snp_enforced', 'IS-IS adjacencies enforce RFC 5310 HMAC-SHA-256 across IIH Hellos, LSPs, and CSNP/PSNPs (no cleartext or MD5)', 'CRITICAL', 25, 'Configure IS-IS cryptographic key-chains using HMAC-SHA-256 for both interface Hellos and area/domain LSP/SNP authentication.'), ('ospfv3_rfc7166_auth_trailer_or_ipsec', 'OSPFv3 links enforce RFC 7166 Authentication Trailer (HMAC-SHA-256/384) or IPsec ESP/AH without fallback to null auth', 'CRITICAL', 25, 'Enable OSPFv3 RFC 7166 HMAC-SHA authentication trailers (or IKEv2 IPsec) on every active area and virtual link.'), ('passive_interface_default_all_access', 'IGP processes configure passive-interface default so only explicitly authorized routed P2P trunks form adjacencies', 'HIGH', 20, 'Set passive-interface default in IS-IS/OSPFv3 and activate adjacencies only on verified routed transit links.'), ('hitless_keychain_rotation_schedule', 'IGP authentication key-chains define staggered accept/send lifetimes for <=90-day hitless cryptographic rotation', 'HIGH', 15, 'Maintain overlapping key-chain send/accept windows so IGP HMAC keys rotate quarterly without adjacency resets.'), ('igp_auth_fail_and_max_lsa_alerts', 'IGP authentication mismatches, rogue Hello drops, and max-LSA/LSP threshold breaches stream alerts to SIEM', 'MEDIUM', 15, 'Configure IGP authentication-failure syslog/SNMP traps and max-LSA/LSP overload protection with central SIEM alerting.')]

_DEFAULT_ITEMS = [
    {'name': 'backbone-igp-isis-ospfv3-01', 'platform': 'iosxe-iosxr-junos-frr-igp', 'cidr': '203.0.113.193/32', 'isis_hmac_sha256_hello_lsp_snp_enforced': True, 'ospfv3_rfc7166_auth_trailer_or_ipsec': True, 'passive_interface_default_all_access': True, 'hitless_keychain_rotation_schedule': True, 'igp_auth_fail_and_max_lsa_alerts': True},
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
        "title": 'Enterprise IGP Control-Plane Auth (IS-IS RFC 5310 HMAC-SHA & OSPFv3 RFC 7166 Trailer) Auditor',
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


@router.post("/api/v1/network/igp-isis-ospfv3-crypt-auth-sec/audit")
async def audit_endpoint(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    items = body.get("igp_routers") if isinstance(body, dict) else None
    if items is None and isinstance(body, dict):
        items = body.get("targets")
    result = evaluate_targets(items)
    if request.query_params.get("format") == "md":
        return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")
    return JSONResponse(result)


@router.get("/network/igp-isis-ospfv3-crypt-auth-sec.md")
async def audit_markdown_ui(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    result = evaluate_targets(None)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)
