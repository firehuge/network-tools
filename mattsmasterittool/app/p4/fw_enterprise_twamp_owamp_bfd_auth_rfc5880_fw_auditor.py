"""Enterprise Active Telemetry TWAMP/OWAMP (RFC 5357) & BFD Authentication (RFC 5880) Control-Plane Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_TWAMP_OWAMP_BFD_AUTH_RFC5880_SEC = [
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

_STANDARDS = ['RFC 5357 (TWAMP)', 'RFC 4656 (OWAMP)', 'RFC 5880 (BFD Auth)', 'RFC 5082 (GTSM)']

_CHECKS = [('twamp_authenticated_encrypted_mode', 'TWAMP/OWAMP control and test sessions require authenticated or encrypted mode (unauthenticated mode disabled)', 'CRITICAL', 25, 'Disable TWAMP unauthenticated mode and enforce HMAC-SHA256 authenticated or AES-encrypted test sessions across WAN reflectors.'), ('bfd_meticulous_sha_auth_and_gtsm', 'BFD sessions enforce Meticulous Keyed SHA-1/SHA-256 authentication and RFC 5082 GTSM (TTL=255) on single-hop links', 'CRITICAL', 25, 'Configure BFD meticulous cryptographic authentication and GTSM TTL=255 checks to prevent spoofed BFD Down route-flap attacks.'), ('reflector_source_acl_and_rate_limit', 'TWAMP/OWAMP reflectors restrict UDP/TCP control and test ports to allow-listed probe subnets with strict PPS caps', 'HIGH', 20, 'Bind control-plane ACLs and hardware policers to TWAMP TCP/862 and reflector UDP ranges to prevent reflection/amplification.'), ('bfd_dampening_and_multihop_isolation', 'Multi-hop BFD is isolated per VRF with flap dampening so unstable probes cannot starve router control-plane CPU', 'HIGH', 15, 'Enable BFD dampening and per-VRF session limits, keeping multi-hop BFD off untrusted Internet-facing interfaces.'), ('telemetry_key_rotation_and_siem_alerts', 'TWAMP/BFD authentication key-chains rotate on schedule and auth-mismatch drops alert NOC/SIEM', 'MEDIUM', 15, 'Use overlapping key-chain lifetimes for hitless BFD/TWAMP key rotation and forward auth-failure traps to SIEM.')]

_DEFAULT_ITEMS = [
    {'name': 'wan-core-twamp-bfd-01', 'platform': 'iosxe-arista-junos-bfd-twamp', 'cidr': '198.51.100.173/32', 'twamp_authenticated_encrypted_mode': True, 'bfd_meticulous_sha_auth_and_gtsm': True, 'reflector_source_acl_and_rate_limit': True, 'bfd_dampening_and_multihop_isolation': True, 'telemetry_key_rotation_and_siem_alerts': True},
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
        "title": 'Enterprise Active Telemetry TWAMP/OWAMP (RFC 5357) & BFD Authentication (RFC 5880) Control-Plane Auditor',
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


@router.post("/api/v1/network/twamp-owamp-bfd-auth-sec/audit")
async def audit_endpoint(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    items = body.get("probe_peers") if isinstance(body, dict) else None
    if items is None and isinstance(body, dict):
        items = body.get("targets")
    result = evaluate_targets(items)
    if request.query_params.get("format") == "md":
        return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")
    return JSONResponse(result)


@router.get("/network/twamp-owamp-bfd-auth-sec.md")
async def audit_markdown_ui(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    result = evaluate_targets(None)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)
