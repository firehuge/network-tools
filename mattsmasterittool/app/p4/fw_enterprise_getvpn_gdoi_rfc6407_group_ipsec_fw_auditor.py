"""Enterprise GETVPN / GDOI (RFC 6407) Group-Key IPsec Multicast & Key-Server Failover Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_GETVPN_GDOI_RFC6407_GROUP_IPSEC_SEC = [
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

_STANDARDS = ['RFC 6407 (GDOI)', 'RFC 8263 (G-IKEv2)', 'NIST SP 800-77r1', 'FIPS 140-3']

_CHECKS = [('gdoi_ikev2_aes256gcm_tek_kek_enforced', 'GETVPN Key Servers distribute AES-256-GCM Traffic Encryption Keys (TEKs) over authenticated G-IKEv2 / IKEv2 KEK channels', 'CRITICAL', 25, 'Upgrade GETVPN groups to G-IKEv2 / Suite-B AES-256-GCM TEKs and disable legacy IKEv1/3DES/SHA-1 KEK/TEK transforms.'), ('coop_redundant_key_servers_rsa_signed', 'Cooperative (COOP) Key Server clusters authenticate via PKI RSA/ECDSA certificates and sign all multicast/unicast rekeys', 'CRITICAL', 25, 'Deploy >=2 COOP Key Servers with certificate-based authentication and RSA/ECDSA rekey signatures so rogue nodes cannot inject TEKs.'), ('time_based_anti_replay_tbar_enabled', 'Time-Based Anti-Replay (TBAR) is enabled across all Group Members with synchronized authenticated NTP/NTS clocks', 'HIGH', 20, 'Enable GETVPN Time-Based Anti-Replay (TBAR) with tight pseudo-time drift windows to block replayed group-key ESP packets.'), ('gm_fail_closed_and_acl_policy_locked', 'Group Members enforce fail-closed crypto ACLs during key-server loss and never exempt unencrypted lateral subnets', 'HIGH', 15, 'Configure GETVPN fail-close rules on Group Members and restrict local-exception ACLs strictly to IKE/GDOI/routing control planes.'), ('rekey_ack_and_ks_election_siem_alerts', 'GDOI rekey failures, COOP KS role elections, and TBAR replay drops stream high-priority alerts to central SIEM', 'MEDIUM', 15, 'Forward GETVPN/GDOI rekey-miss, COOP primary election, and TBAR drop telemetry to SIEM for immediate WAN-crypto visibility.')]

_DEFAULT_ITEMS = [
    {'name': 'wan-mpls-getvpn-gdoi-01', 'platform': 'iosxe-asr-c8kv-getvpn', 'cidr': '192.0.2.211/32', 'gdoi_ikev2_aes256gcm_tek_kek_enforced': True, 'coop_redundant_key_servers_rsa_signed': True, 'time_based_anti_replay_tbar_enabled': True, 'gm_fail_closed_and_acl_policy_locked': True, 'rekey_ack_and_ks_election_siem_alerts': True},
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
        "title": 'Enterprise GETVPN / GDOI (RFC 6407) Group-Key IPsec Multicast & Key-Server Failover Auditor',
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


@router.post("/api/v1/network/getvpn-gdoi-group-ipsec-sec/audit")
async def audit_endpoint(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    items = body.get("gdoi_groups") if isinstance(body, dict) else None
    if items is None and isinstance(body, dict):
        items = body.get("targets")
    result = evaluate_targets(items)
    if request.query_params.get("format") == "md":
        return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")
    return JSONResponse(result)


@router.get("/network/getvpn-gdoi-group-ipsec-sec.md")
async def audit_markdown_ui(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    result = evaluate_targets(None)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)
