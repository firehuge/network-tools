"""Enterprise Time-Sync Security (NTS RFC 8915, Symmetric Auth, PTPv2 IEEE 1588v2.1 & NTP Amplification) Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

FRAMEWORK_REFS = "RFC 8915 (NTS), RFC 8633 (NTP BCP), IEEE 1588-2019 (PTPv2.1), NIST SP 800-53 AU-8 / SC-5"

CHECKS = [('nts_or_sha256_auth_required', 'Network Time Security (NTS, RFC 8915) or SHA-256/AES-CMAC Auth', 'critical', 'Authenticate enterprise time synchronization with NTS (TLS/AEAD) or SHA-256/AES-CMAC keys to stop on-path Kerberos/TLS/TOTP time-skew attacks.'), ('ntp_monlist_mode6_disabled', 'NTP monlist / Mode-6 / Mode-7 (noquery, nopeer) Disabled', 'critical', 'Disable NTP control/private queries on all exposed interfaces to eliminate UDP/123 DRDoS amplification vectors.'), ('multi_source_stratum_quorum', 'Independent Stratum-1/2 Multi-Source Quorum (>=4 Peers)', 'high', 'Configure at least four independent reference clocks/peers so NTP falseticker detection rejects a single compromised or drifted source.'), ('ptpv21_grandmaster_auth', 'PTPv2.1 (IEEE 1588-2019) Grandmaster Auth & Rogue-BMCA Guard', 'high', 'Protect precision-timing VLANs with PTPv2.1 Authentication TLVs and port-role locking so rogue hosts cannot win Best Master Clock Algorithm.'), ('perimeter_udp123_egress_acl', 'Perimeter UDP/123 Egress Restricted to Approved Internal Stratum Servers', 'medium', 'Block direct workstation/server outbound UDP/123 to the internet so all hosts synchronize exclusively with audited internal time servers.'), ('time_drift_siem_alerting', 'Clock-Skew & Stratum-Loss Telemetry Alerting (<50ms SLA)', 'medium', 'Monitor NTP/PTP offset and stratum transitions in SIEM to catch silent time drift before forensic log correlation and Kerberos tickets fail.')]

COLS_TIME_SYNC_NTS_PTPV2_SEC = [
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
    "target": "stratum1-nts-core-01.example.net",
    "mgmt_ip": "198.51.100.62",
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
        "audit_title": "Enterprise Time-Sync Security (NTS RFC 8915, PTPv2.1 & NTP Anti-Spoof) Audit",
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


@router.post("/api/v1/network/time-sync-nts-ptpv2-spoof-sec/audit")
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


@router.get("/network/time-sync-nts-ptpv2-spoof-sec/report.md")
async def audit_posture_md(request: Request):
    result = evaluate_posture(DEFAULT_SAMPLE)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
