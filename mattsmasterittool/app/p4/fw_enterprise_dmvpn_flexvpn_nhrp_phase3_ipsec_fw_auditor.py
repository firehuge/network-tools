"""Enterprise DMVPN / FlexVPN NHRP Phase-3 Spoke-to-Spoke IPsec & Routing-Injection Firewall Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_DMVPN_FLEXVPN_NHRP_IPSEC_SEC = [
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

_STANDARDS = ['RFC 7296 (IKEv2)', 'RFC 2332 (NHRP)', 'Cisco IOS-XE FlexVPN/DMVPN Hardening', 'CNSA / FIPS 140-3']

_CHECKS = [('ikev2_pki_aes256gcm_no_psk', 'DMVPN/FlexVPN tunnels enforce IKEv2 with per-spoke X.509 PKI certificates and AES-256-GCM (no global shared PSK)', 'CRITICAL', 25, 'Replace legacy IKEv1/global-PSK DMVPN profiles with IKEv2, per-device PKI certificates, CRL/OCSP checks, and AES-256-GCM/SHA-384.'), ('nhrp_auth_and_reg_spoof_guard', 'NHRP registration/resolution packets authenticated with strict spoke-identity validation (no rogue NBMA injection)', 'CRITICAL', 25, 'Enable NHRP authentication, bind certificate OU/SAN to authorized tunnel IP ranges, and reject spoofed NHRP registrations.'), ('fvrf_ivrf_separation_enforced', 'Front-door VRF (FVRF) underlay strictly isolated from Inside VRF (IVRF) overlay with zero route leaking', 'HIGH', 20, 'Configure dedicated FVRF for internet/MPLS transport interfaces and separate IVRF for encrypted enterprise overlay traffic.'), ('overlay_routing_auth_max_prefix', 'Overlay EIGRP/BGP/OSPF peering enforces cryptographic HMAC auth and per-spoke max-prefix limits', 'HIGH', 15, 'Apply SHA-256/HMAC routing authentication and strict maximum-prefix limits per spoke to prevent rogue route injection.'), ('spoke_shortcut_zbfw_and_siem', 'Phase-3 spoke-to-spoke shortcuts enforce zone-based firewall inspection and log IKEv2/NHRP anomalies to SIEM', 'MEDIUM', 15, 'Apply zone-based firewall policies on spoke tunnel interfaces (or restrict sensitive spokes to hub-inspected paths) and forward IKEv2/NHRP logs to SIEM.')]

_DEFAULT_ITEMS = [
    {'name': 'hub-flexvpn-phase3-us-east', 'platform': 'cisco-iosxe-c8kv-flexvpn', 'cidr': '192.0.2.154/32', 'ikev2_pki_aes256gcm_no_psk': True, 'nhrp_auth_and_reg_spoof_guard': True, 'fvrf_ivrf_separation_enforced': True, 'overlay_routing_auth_max_prefix': True, 'spoke_shortcut_zbfw_and_siem': True},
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
        "auditor": "DMVPN/FlexVPN NHRP IPsec Guard",
        "title": "Enterprise DMVPN / FlexVPN NHRP Phase-3 Spoke-to-Spoke IPsec & Routing-Injection Firewall Auditor",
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


@router.post("/api/v1/network/dmvpn-flexvpn-nhrp-ipsec-fw-sec/audit")
async def audit_endpoint(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    items = body.get("dmvpn_clouds") if isinstance(body, dict) else None
    if items is None and isinstance(body, dict):
        items = body.get("targets")
    result = evaluate_targets(items)
    if request.query_params.get("format") == "md":
        return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")
    return JSONResponse(result)


@router.get("/network/dmvpn-flexvpn-nhrp-ipsec-fw-sec.md")
async def audit_markdown_ui(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    result = evaluate_targets(None)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)
