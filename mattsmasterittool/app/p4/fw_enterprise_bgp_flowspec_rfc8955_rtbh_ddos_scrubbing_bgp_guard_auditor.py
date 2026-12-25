"""Automated DDoS Mitigation (BGP Flowspec RFC 8955/8956, RTBH & Scrubbing-Center GRE/BGP Failover) Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

FRAMEWORK_REFS = "RFC 8955 (BGP Flowspec IPv4), RFC 8956 (BGP Flowspec IPv6), RFC 7999 (BLACKHOLE), NIST SP 800-53 SC-5"

CHECKS = [('flowspec_rfc8955_validation', 'BGP Flowspec RFC 8955/8956 Route Validation Enabled (No Redirect Hijack)', 'critical', 'Enforce strict RFC 8955 validation rules on all Flowspec peers so unauthorized neighbors cannot inject traffic-redirection or drop filters.'), ('flowspec_tcam_ceiling_guard', 'Flowspec Hardware TCAM Rule Ceiling & Action Policy Scoping', 'high', 'Bound maximum accepted Flowspec rules per peer and restrict allowed actions to approved rate-limit/drop policies to prevent edge-router TCAM exhaustion.'), ('auto_netflow_scrub_diversion', 'Automated NetFlow/sFlow Anomaly-Triggered BGP Scrubbing Diversion', 'critical', 'Integrate volumetric anomaly detectors with BGP scrubbing diversion (on-prem/cloud) for sub-minute mitigation of L3/L4 floods.'), ('gre_return_path_mss_clamping', 'Symmetric Scrubbing GRE/IPsec Return-Path Routing & TCP MSS Clamping', 'high', 'Verify clean-traffic GRE/IPsec return tunnels enforce symmetric RPF routing and TCP MSS clamping (<=1360) to prevent silent PMTUD fragmentation drops.'), ('rtbh_upstream_peer_verified', 'Upstream Transit RTBH Blackhole Community (65535:666) Tested & Scoped', 'medium', 'Validate upstream ISP RTBH peering policies and prefix-length limits so emergency /32 or /128 blackholing protects unaffected services during saturation.'), ('quarterly_ddos_diversion_drill', 'Quarterly Live DDoS Scrubbing Failover & Failback Verification Drills', 'medium', 'Execute scheduled quarterly BGP diversion drills to confirm zero-drop cutover, TLS cert parity, and clean failback under load.')]

COLS_DDOS_BGP_FLOWSPEC_SCRUB_SEC = [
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
    "target": "edge-flowspec-scrub-01.example.net",
    "mgmt_ip": "198.51.100.84",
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
        "audit_title": "Automated DDoS Mitigation (BGP Flowspec RFC 8955/8956 & Scrubbing Failover) Audit",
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


@router.post("/api/v1/network/ddos-bgp-flowspec-rfc8955-scrub-sec/audit")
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


@router.get("/network/ddos-bgp-flowspec-rfc8955-scrub-sec/report.md")
async def audit_posture_md(request: Request):
    result = evaluate_posture(DEFAULT_SAMPLE)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
