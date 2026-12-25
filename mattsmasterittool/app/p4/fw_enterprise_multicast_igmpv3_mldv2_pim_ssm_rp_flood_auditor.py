"""Enterprise Multicast (IGMPv3 / MLDv2 / PIM-SSM / Anycast-RP / MSDP) Source-Spoofing & Flood-DoS Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

FRAMEWORK_REFS = "RFC 3376 (IGMPv3), RFC 3810 (MLDv2), RFC 4607 (PIM-SSM), RFC 3618 (MSDP), NIST SP 800-53 SC-5 / SC-7"

CHECKS = [('igmp_snooping_querier_acl', 'IGMPv3 / MLDv2 Snooping & Trusted Querier Port ACLs', 'high', 'Require IGMPv3/MLDv2 snooping with explicit mrouter/querier port allowlists so rogue access hosts cannot hijack multicast distribution trees.'), ('pim_ssm_rp_accept_filter', 'PIM-SSM Preference & PIM-SM Accept-RP / Accept-Register Filtering', 'critical', 'Enforce PIM-SSM for 232.0.0.0/8 and ff3x::/32 and lock down ip pim accept-rp / accept-register ACLs to authorized Anycast-RP peers.'), ('bsr_border_rogue_rp_guard', 'PIM BSR Border & Rogue Candidate-RP Boundary Guard', 'high', 'Configure ip pim bsr-border on WAN, DMZ, and partner handoffs to prevent unauthorized BSR election and traffic redirection.'), ('msdp_peer_auth_sa_limit', 'MSDP Peer Authentication (MD5/TCP-AO) & SA-Cache Limit', 'high', 'Authenticate all MSDP peering sessions and enforce per-peer sa-limit caps to stop MSDP Source-Active state exhaustion floods.'), ('access_port_max_groups', 'Access-Port Multicast Group-Limit & Rate-Limiting', 'medium', 'Bound maximum simultaneous IGMP/MLD group memberships per edge port to prevent CAM/MFIB table exhaustion.'), ('edge_mcast_boundary_rpf', 'Strict RPF Check & Perimeter Multicast Boundary ACLs', 'high', 'Enforce strict Reverse Path Forwarding and drop link-local / admin-scoped 239.0.0.0/8 leaks across perimeter and DMZ firewalls.')]

COLS_MULTICAST_IGMP_PIM_SEC = [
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
    "target": "core-mcast-rp-01.example.net",
    "mgmt_ip": "198.51.100.41",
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
        "audit_title": "Enterprise Multicast (IGMPv3 / MLDv2 / PIM-SSM / Anycast-RP / MSDP) Security Audit",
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


@router.post("/api/v1/network/multicast-igmpv3-pim-ssm-rp-sec/audit")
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


@router.get("/network/multicast-igmpv3-pim-ssm-rp-sec/report.md")
async def audit_posture_md(request: Request):
    result = evaluate_posture(DEFAULT_SAMPLE)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
