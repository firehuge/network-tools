"""IPv6 First-Hop Security (RA-Guard, DHCPv6-Guard, NDP Inspection, SAVI & /64 Neighbor-Cache Exhaustion) Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

FRAMEWORK_REFS = "RFC 6105 (RA-Guard), RFC 7113 (RA-Guard Evasion), RFC 7610 (DHCPv6-Shield), RFC 6583 (NDP DoS), RFC 6164 (/127 P2P), NIST SP 800-119"

CHECKS = [('ra_guard_ext_hdr_hardening', 'IPv6 RA-Guard with Extension-Header Fragmentation Hardening (RFC 7113)', 'critical', 'Enable RA-Guard on all host-facing ports and drop fragmented ICMPv6 RA or ambiguous extension-header chains that bypass L2 filters.'), ('dhcpv6_guard_role_enforce', 'DHCPv6-Guard Server / Relay Role Policy Enforcement (RFC 7610)', 'critical', 'Restrict DHCPv6 Server Advertise/Reply packets exclusively to authorized uplink/relay ports to prevent rogue IPv6/DNS injection.'), ('ndp_inspection_savi_binding', 'IPv6 Neighbor Discovery Inspection & SAVI Binding Table', 'high', 'Validate Neighbor Solicitation/Advertisement bindings against Source Address Validation Improvement (SAVI) tables to stop IPv6 MITM spoofing.'), ('ndp_cache_exhaustion_guard', 'NDP Neighbor-Cache Exhaustion Caps & Rate-Limiting (RFC 6583)', 'high', 'Enforce per-interface NDP incomplete-entry caps, glean rate-limits, and /126 or /127 transit prefixes (RFC 6164) to block /64 scanning DoS.'), ('rogue_rdnss_slaac_filter', 'Rogue SLAAC Prefix & RDNSS / DNSSL Option Filtering', 'high', 'Validate advertised RA prefixes and RDNSS resolvers against approved enterprise IPv6 allocations to block DNS hijacking.'), ('ipv6_source_guard_enabled', 'IPv6 Source Guard & DAD-Proxy Enforcement on Access VLANs', 'medium', 'Enable IPv6 Source Guard on access ports to drop spoofed source IPv6 packets not matching DHCPv6/NDP snooping bindings.')]

COLS_IPV6_RAGUARD_DHCPV6_NDP_SEC = [
    ("target", "Audited device or fabric identifier", "text"),
    ("mgmt_ip", "Management IP address (RFC 5737 safe)", "text"),
    ("score", "Overall posture score (0-100)", "int"),
    ("grade", "Letter grade (A-F)", "text"),
    ("passed_checks", "Count of passing security controls", "int"),
    ("failed_checks", "Count of failing security controls", "int"),
    ("critical_findings", "Count of critical severity gaps", "int"),
    ("high_findings", "Count of high severity gaps", "int"),
    ("risk_level", "Aggregated risk level", "enum"),
    ("audited_at", "UTC audit timestamp", "datetime"),
]

DEFAULT_SAMPLE: Dict[str, Any] = {
    "target": "campus-v6-fhs-03.example.net",
    "mgmt_ip": "198.51.100.43",
    "controls": {c[0]: (idx % 3 != 0) for idx, c in enumerate(CHECKS)},
}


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


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    data = payload if isinstance(payload, dict) and payload else DEFAULT_SAMPLE
    target = str(data.get("target") or DEFAULT_SAMPLE["target"]).strip()[:120]
    mgmt_ip = str(data.get("mgmt_ip") or DEFAULT_SAMPLE["mgmt_ip"]).strip()[:64]
    raw_controls = data.get("controls") if isinstance(data.get("controls"), dict) else DEFAULT_SAMPLE["controls"]

    findings: List[Dict[str, Any]] = []
    passed = 0
    failed = 0
    critical_cnt = 0
    high_cnt = 0
    weights = {"critical": 25, "high": 18, "medium": 10, "low": 5}
    max_weight = sum(weights.get(c[2], 10) for c in CHECKS)
    lost_weight = 0

    for key, label, severity, guidance in CHECKS:
        ok = bool(raw_controls.get(key, False))
        if ok:
            passed += 1
        else:
            failed += 1
            lost_weight += weights.get(severity, 10)
            if severity == "critical":
                critical_cnt += 1
            elif severity == "high":
                high_cnt += 1
        findings.append({
            "control": key,
            "title": label,
            "severity": severity,
            "status": "pass" if ok else "fail",
            "remediation": "" if ok else guidance,
        })

    score = max(0, min(100, round(100 * (max_weight - lost_weight) / max_weight))) if max_weight else 100
    risk_level = "critical" if critical_cnt > 0 else ("high" if high_cnt > 0 else ("medium" if failed > 0 else "low"))

    return {
        "ok": True,
        "audit_title": "IPv6 First-Hop Security (RA-Guard, DHCPv6-Guard, NDP & SAVI) Audit",
        "frameworks": FRAMEWORK_REFS,
        "target": target,
        "mgmt_ip": mgmt_ip,
        "score": score,
        "grade": _grade(score),
        "passed_checks": passed,
        "failed_checks": failed,
        "critical_findings": critical_cnt,
        "high_findings": high_cnt,
        "risk_level": risk_level,
        "findings": findings,
        "audited_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def render_markdown(result: Dict[str, Any]) -> str:
    lines = [
        f"# {result['audit_title']}",
        "",
        f"- **Target:** `{result['target']}` (`{result['mgmt_ip']}`)",
        f"- **Score:** `{result['score']}/100` (Grade `{result['grade']}`, Risk `{result['risk_level']}`)",
        f"- **Frameworks:** {result['frameworks']}",
        f"- **Audited At:** {result['audited_at']}",
        "",
        "| Control | Severity | Status | Remediation |",
        "| --- | --- | --- | --- |",
    ]
    for f in result.get("findings", []):
        rem = f.get("remediation") or "Compliant"
        lines.append(f"| `{f['control']}` | {f['severity']} | {f['status']} | {rem} |")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ipv6-raguard-dhcpv6-ndp-exhaustion-sec/audit")
async def audit_posture_api(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    result = evaluate_posture(body if isinstance(body, dict) else {})
    if request.query_params.get("format") == "md":
        return PlainTextResponse(render_markdown(result), media_type="text/markdown")
    return JSONResponse(result)


@router.get("/network/ipv6-raguard-dhcpv6-ndp-exhaustion-sec/report.md")
async def audit_posture_md(request: Request):
    result = evaluate_posture(DEFAULT_SAMPLE)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
