"""Protective DNS (PDNS), RPZ Sinkholing, DGA / DNS-Tunneling Detection & Encrypted-DNS Egress Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

FRAMEWORK_REFS = "NSA/CISA Protective DNS (PDNS) Guidance, RFC 9156 (QNAME Minimization), NIST SP 800-81-2"

CHECKS = [('pdns_rpz_threat_sinkhole', 'Protective DNS (PDNS) Threat Feeds & RPZ Sinkholing Active on All Resolvers', 'critical', 'Enforce CISA/commercial Protective DNS threat feeds and Response Policy Zones (RPZ) across every internal recursive resolver to sinkhole malware/phishing domains.'), ('rogue_dns53_dot_doh_blocked', 'Direct Endpoint UDP/TCP 53, DoT (853) & Public DoH Blocked at Perimeter', 'critical', 'Block direct workstation/server egress to external DNS/DoT/DoH resolvers so 100% of queries flow through monitored internal Protective DNS servers.'), ('dns_tunneling_dga_ml_block', 'Inline DNS-Tunneling (High-Entropy TXT/CNAME) & DGA Detection Blocking', 'high', 'Enable real-time DNS tunneling and Domain Generation Algorithm (DGA) detection on resolvers/NGFWs to sever covert C2 exfiltration channels.'), ('split_horizon_no_ad_leak', 'Split-Horizon DNS Isolation Preventing Internal RFC 1918 / AD SRV Leaks', 'high', 'Separate authoritative external zones from internal AD/RFC 1918 zones so internal hostnames and service records never leak to public resolvers.'), ('qname_minimization_rfc9156', 'QNAME Minimization (RFC 9156) Enabled on Outbound Recursive Resolvers', 'medium', 'Enable RFC 9156 QNAME minimization on upstream resolvers to minimize full-hostname query exposure to root and TLD operators.'), ('full_dns_query_siem_logging', 'Full DNS Query, Response & RPZ-Hit Logging Streamed to SIEM', 'medium', 'Stream structured DNS request/response and sinkhole-hit logs to SIEM with client-IP attribution for rapid threat hunting.')]

COLS_PDNS_RPZ_TUNNELING_DGA_SEC = [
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
    "target": "pdns-rpz-resolver-01.example.net",
    "mgmt_ip": "198.51.100.103",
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
        "audit_title": "Protective DNS (PDNS), RPZ Sinkholing, DGA & DNS-Tunneling Guard Audit",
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


@router.post("/api/v1/network/pdns-rpz-tunneling-dga-egress-sec/audit")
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


@router.get("/network/pdns-rpz-tunneling-dga-egress-sec/report.md")
async def audit_posture_md(request: Request):
    result = evaluate_posture(DEFAULT_SAMPLE)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
