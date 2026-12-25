"""QUIC / HTTP/3 (RFC 9000) & MASQUE Proxy (RFC 9298) UDP/443 DPI-Evasion & Egress Firewall Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

FRAMEWORK_REFS = "RFC 9000 (QUIC), RFC 9114 (HTTP/3), RFC 9298 (MASQUE CONNECT-UDP), NIST SP 800-53 SC-7 / SI-4"

CHECKS = [('unmanaged_quic_udp443_policy', 'NGFW Policy for Unmanaged QUIC / UDP 443 Bypass vs. TLS Inspection', 'critical', 'Block or decrypt unmanaged outbound UDP/443 QUIC traffic on security-inspected zones so browsers fall back to inspected HTTPS/TLS 1.3.'), ('masque_connect_udp_blocking', 'MASQUE (CONNECT-UDP / CONNECT-IP) Unauthorized Tunnel Blocking', 'critical', 'Detect and block unauthorized MASQUE proxy tunnels (RFC 9298 / RFC 9484) that bypass enterprise egress DLP and URL filtering.'), ('quic_amplification_validation', 'QUIC 3x Anti-Amplification & Initial-Packet Token Validation', 'high', 'Verify edge load balancers and firewalls enforce RFC 9000 3x address-validation amplification limits and Retry tokens under flood.'), ('ech_sni_visibility_governance', 'Encrypted Client Hello (ECH) SNI Governance & Policy Alignment', 'high', 'Enforce enterprise TLS decryption or approved ECH DNS policy so encrypted SNI cannot blind perimeter categorization controls.'), ('doh3_doq_rogue_resolver_block', 'DNS-over-HTTP/3 (DoH3) & DNS-over-QUIC (DoQ, UDP/853) Egress Block', 'high', 'Block outbound UDP/853 (DoQ) and known public DoH3 endpoints from corporate endpoints so all DNS resolves through monitored enterprise resolvers.'), ('quic_conn_id_migration_track', 'QUIC Connection-ID Migration & NAT Rebinding State Tracking', 'medium', 'Configure stateful perimeter firewalls to log and bound rapid QUIC connection-ID migrations used to evade flow-based IDS correlation.')]

COLS_QUIC_HTTP3_MASQUE_FW_SEC = [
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
    "target": "egress-ngfw-cluster-02.example.net",
    "mgmt_ip": "198.51.100.52",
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
        "audit_title": "QUIC / HTTP/3 & MASQUE Proxy UDP/443 DPI-Evasion Egress Firewall Audit",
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


@router.post("/api/v1/network/quic-http3-masque-udp443-fw-sec/audit")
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


@router.get("/network/quic-http3-masque-udp443-fw-sec/report.md")
async def audit_posture_md(request: Request):
    result = evaluate_posture(DEFAULT_SAMPLE)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
