"""Enterprise WebRTC / TURN-TLS (RFC 8656) & DTLS 1.3 (RFC 9147) Media-Relay Perimeter Firewall Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_WEBRTC_TURN_TLS_DTLS13_RFC9147_SEC = [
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

_STANDARDS = ['RFC 9147 (DTLS 1.3)', 'RFC 8656 (TURN)', 'RFC 8827 (WebRTC Sec)', 'NIST SP 800-52r2']

_CHECKS = [('turn_tls_ephemeral_rest_auth_enforced', 'TURN media relays require TURNS (TLS 1.3) with short-lived HMAC time-limited credentials (static/anonymous TURN disabled)', 'CRITICAL', 25, 'Disable unauthenticated/static TURN allocations and enforce ephemeral HMAC-SHA256 REST credentials over TLS 1.3 (port 5349/443).'), ('turn_peer_rfc1918_metadata_ssrf_blocked', 'TURN servers deny relay allocations to RFC 1918, loopback, link-local, and cloud metadata IPs to prevent SSRF pivoting', 'CRITICAL', 25, 'Configure denied-peer-ip ranges on coturn/SBC relays blocking all internal, loopback, and cloud-metadata destinations.'), ('dtls13_or_dtls12_aead_srtp_enforced', 'WebRTC media sessions enforce DTLS 1.3 (or DTLS 1.2 AEAD) with SRTP-AES-GCM and strict SDP certificate-fingerprint verification', 'HIGH', 20, 'Disable DTLS 1.0/1.1 and CBC/NULL ciphers on SBCs/SFUs, enforcing DTLS 1.3 / AEAD-AES-256-GCM SRTP media encryption.'), ('turn_udp_port_range_and_quota_bounded', 'Perimeter firewalls pin TURN relay allocations to bounded ephemeral UDP ranges with per-user bandwidth and session quotas', 'HIGH', 15, 'Restrict TURN relay UDP port pools in both server config and DMZ firewall policy, capping concurrent allocations per user.'), ('ice_allocation_and_ssrf_deny_siem_logs', 'TURN allocation failures, denied-peer-ip SSRF blocks, and DTLS handshake errors stream to central SIEM', 'MEDIUM', 15, 'Forward TURN/SBC allocation and denied-peer security events to SIEM to catch relay abuse and internal scan attempts.')]

_DEFAULT_ITEMS = [
    {'name': 'dmz-turn-tls-webrtc-sfu-01', 'platform': 'coturn-panos-sbc-webrtc-dmz', 'cidr': '198.51.100.202/32', 'turn_tls_ephemeral_rest_auth_enforced': True, 'turn_peer_rfc1918_metadata_ssrf_blocked': True, 'dtls13_or_dtls12_aead_srtp_enforced': True, 'turn_udp_port_range_and_quota_bounded': True, 'ice_allocation_and_ssrf_deny_siem_logs': True},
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
        "title": 'Enterprise WebRTC / TURN-TLS (RFC 8656) & DTLS 1.3 (RFC 9147) Media-Relay Perimeter Firewall Auditor',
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


@router.post("/api/v1/network/webrtc-turn-tls-dtls13-sec/audit")
async def audit_endpoint(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    items = body.get("media_relays") if isinstance(body, dict) else None
    if items is None and isinstance(body, dict):
        items = body.get("targets")
    result = evaluate_targets(items)
    if request.query_params.get("format") == "md":
        return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")
    return JSONResponse(result)


@router.get("/network/webrtc-turn-tls-dtls13-sec.md")
async def audit_markdown_ui(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    result = evaluate_targets(None)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)
