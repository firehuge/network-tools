"""SASE / SSE Unified Edge (ZTNA Private Access, SWG, Inline CASB, DLP & Remote Browser Isolation) Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

FRAMEWORK_REFS = "NIST SP 800-207 (Zero Trust), CISA ZTMM, Gartner SSE Reference Architecture, NIST SP 800-53 AC-17 / SC-7"

CHECKS = [('ztna_zero_inbound_vpn_ports', 'Per-App ZTNA Connectors Replacing Exposed Inbound VPN Concentrators', 'critical', 'Migrate remote users from network-level VPNs to outbound-only ZTNA app connectors so zero inbound management or VPN ports remain exposed on DMZ firewalls.'), ('continuous_device_posture_zt', 'Continuous Device-Posture Checks (EDR, Disk Encryption, OS Patch) Per Session', 'critical', 'Require real-time endpoint posture verification before granting ZTNA private-app or SaaS access and revoke sessions immediately on posture drift.'), ('inline_casb_tenant_restrict', 'Inline CASB SaaS Tenant-Restriction Headers Blocking Personal Exfiltration', 'high', 'Inject enterprise tenant-restriction headers at the SWG/CASB proxy so corporate endpoints cannot upload data to personal M365, Google, GitHub, or cloud accounts.'), ('rbi_newly_registered_domains', 'Remote Browser Isolation (RBI) Enforced for Newly-Registered (<30d) Domains', 'high', 'Route uncategorized, newly-registered, and risky web categories through pixel-streaming Remote Browser Isolation to stop zero-day browser exploits.'), ('swg_edm_dlp_https_uploads', 'SWG Exact-Data-Match (EDM) & Sensitive-File DLP Active on HTTPS Uploads', 'high', 'Inspect outbound HTTPS/SaaS uploads with DLP classifiers to block unauthorized exfiltration of PII, source code, and financial records.'), ('sase_client_anti_tamper_lock', 'Anti-Tamper SASE Tunnel Agent Enforcement (Zero Unauthorized Split-Tunnel)', 'medium', 'Lock down SASE/SSE endpoint agents with tamper-protection passwords and block local proxy/tunnel bypass attempts.')]

COLS_SASE_SSE_ZTNA_SWG_CASB_SEC = [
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
    "target": "sase-sse-edge-01.example.net",
    "mgmt_ip": "198.51.100.102",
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
        "audit_title": "SASE / SSE Unified Edge (ZTNA, SWG, Inline CASB, DLP & RBI) Audit",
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


@router.post("/api/v1/network/sase-sse-ztna-swg-casb-rbi-sec/audit")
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


@router.get("/network/sase-sse-ztna-swg-casb-rbi-sec/report.md")
async def audit_posture_md(request: Request):
    result = evaluate_posture(DEFAULT_SAMPLE)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
