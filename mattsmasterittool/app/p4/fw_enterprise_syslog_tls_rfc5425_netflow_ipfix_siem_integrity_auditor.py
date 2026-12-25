"""Network Logging & Flow-Telemetry Integrity (Syslog-over-TLS RFC 5425, IPFIX/NetFlow v9 & Tamper-Proof SIEM) Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

FRAMEWORK_REFS = "RFC 5424 (Syslog), RFC 5425 (Syslog over TLS), RFC 7011 (IPFIX), NIST SP 800-53 AU-2 / AU-4 / AU-9"

CHECKS = [('syslog_tls_rfc5425_mtls', 'Syslog-over-TLS (TCP/6514, RFC 5425) with Mutual TLS Authentication', 'critical', 'Replace unencrypted UDP/514 syslog with RFC 5425 TLS 1.3 and mutual client certificates to prevent log eavesdropping and spoofed event injection.'), ('dual_collector_disk_spool', 'Dual SIEM Collector Redundancy & Local Disk-Buffer Spooling', 'high', 'Configure active/failover SIEM collectors and local disk-assisted spooling so network blips or SIEM maintenance never drop security audit logs.'), ('ipfix_netflow_encrypted_vrf', 'IPFIX / NetFlow v9 / sFlow Transport Over Encrypted or Isolated OOB VRF', 'high', 'Protect NetFlow/IPFIX flow records with TLS/DTLS/IPsec or dedicated OOB collector VRFs so east-west traffic metadata cannot be sniffed or forged.'), ('fw_deny_config_audit_floor', 'Firewall Deny-Log, Admin Auth & Config-Diff Audit Floor Guaranteed', 'critical', 'Verify default-deny rules, admin logins, privilege escalations, and policy commits log unconditionally at informational/notice severity.'), ('rfc5424_utc_ms_timestamps', 'RFC 5424 Structured Log Format with Millisecond UTC Timestamps', 'medium', 'Standardize all network devices on RFC 5424 structured headers with UTC millisecond precision for accurate cross-device incident timelines.'), ('log_drop_overflow_alerting', 'Log-Drop & Queue-Overflow Telemetry Watchdog Alerting', 'medium', 'Trigger immediate operational alerts when firewall/router syslog queues overflow or drop packets under DDoS or scanning storms.')]

COLS_SYSLOG_TLS_IPFIX_SIEM_SEC = [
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
    "target": "siem-log-relay-01.example.net",
    "mgmt_ip": "198.51.100.64",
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
        "audit_title": "Network Logging & Flow-Telemetry Integrity (Syslog-TLS RFC 5425 & IPFIX) Audit",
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


@router.post("/api/v1/network/syslog-tls-rfc5425-ipfix-siem-sec/audit")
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


@router.get("/network/syslog-tls-rfc5425-ipfix-siem-sec/report.md")
async def audit_posture_md(request: Request):
    result = evaluate_posture(DEFAULT_SAMPLE)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
