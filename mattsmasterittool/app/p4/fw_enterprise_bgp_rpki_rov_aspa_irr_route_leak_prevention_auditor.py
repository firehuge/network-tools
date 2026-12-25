"""BGP Routing Security (RPKI ROV Drop-Invalid, ASPA, BGP Roles RFC 9234 & IRR Max-Prefix) Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

FRAMEWORK_REFS = "RFC 6811 (RPKI ROV), RFC 9234 (BGP Roles / OTC), MANRS Network Operator Actions, NIST SP 800-189"

CHECKS = [('rpki_rov_drop_invalid', 'RPKI Route Origin Validation (ROV) Dropping Invalid Prefixes (RFC 6811)', 'critical', 'Configure all internet-facing eBGP border routers to reject RPKI-Invalid prefixes immediately to prevent BGP origin hijacks.'), ('redundant_rtr_tls_validators', 'Redundant RPKI-to-Router (RTR) Validators Over SSH/TLS Transport', 'high', 'Operate at least two independent RPKI Relying Party validators (Routinator/rpki-client) speaking authenticated RTR v1/v2 to edge routers.'), ('bgp_roles_otc_rfc9234', 'BGP Open Role Capability & Only-to-Customer (OTC) Attribute (RFC 9234)', 'critical', 'Enable RFC 9234 BGP Roles (Provider/Customer/Peer) so unintended multi-hop route leaks are automatically detected and dropped.'), ('irr_aspa_published_objects', 'Published RPKI ROAs, IRR Route-Set & ASPA Objects Kept in Sync', 'high', 'Maintain exact-length RPKI ROAs and updated IRR/ASPA records for every enterprise ASN and announced IPv4/IPv6 block.'), ('ebgp_max_prefix_limits', 'Strict Per-Peer eBGP Max-Prefix Limits & Bogon/Martian Prefix Filters', 'high', 'Apply tight per-neighbor maximum-prefix thresholds and strict bogon/RFC 1918 inbound/outbound prefix-lists to stop fat-finger table floods.'), ('ebgp_tcp_ao_gtsm_ttl', 'eBGP Session Hardening with TCP-AO (RFC 5925) & GTSM TTL-Security (RFC 5082)', 'medium', 'Protect direct eBGP peering sessions with TCP-AO/MD5 and GTSM TTL=255 checks to block off-path TCP RST and session-injection attacks.')]

COLS_BGP_RPKI_ROV_ASPA_SEC = [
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
    "target": "border-ebgp-core-01.example.net",
    "mgmt_ip": "198.51.100.72",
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
        "audit_title": "BGP Routing Security (RPKI ROV Drop-Invalid, ASPA & RFC 9234 Roles) Audit",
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


@router.post("/api/v1/network/bgp-rpki-rov-aspa-rfc9234-sec/audit")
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


@router.get("/network/bgp-rpki-rov-aspa-rfc9234-sec/report.md")
async def audit_posture_md(request: Request):
    result = evaluate_posture(DEFAULT_SAMPLE)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
