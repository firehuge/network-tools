"""Branch SD-WAN Zero-Touch Provisioning (ZTP), Dual-Underlay (MPLS/DIA/5G/LEO) & Local-Breakout FW Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

FRAMEWORK_REFS = "MEF 70 (SD-WAN), NIST SP 800-53 SC-7 / IA-3, PCI DSS 4.0 (Branch Retail), CISA ZTMM"

CHECKS = [('ztp_tpm2_sudi_attestation', 'TPM 2.0 / SUDI Hardware Attestation Required for SD-WAN ZTP Enrollment', 'critical', 'Require hardware TPM 2.0 / IEEE 802.1AR SUDI certificate attestation during Zero-Touch Provisioning so stolen configs cannot enroll rogue virtual edges.'), ('encrypted_overlay_all_wans', 'Encrypted IPsec/DTLS Overlay Enforced Across MPLS, DIA, 5G/LTE & LEO Links', 'critical', 'Verify failover 5G/LTE and LEO satellite underlays maintain identical AES-256-GCM IPsec overlay encryption and never fail open to cleartext routing.'), ('dia_breakout_sse_ngfw_guard', 'Direct-Internet-Access (DIA) Local Breakouts Protected by NGFW / SSE Cloud', 'critical', 'Route all branch Direct-Internet-Access breakouts through integrated NGFW IPS/URL filtering or SSE cloud tunnels with zero uninspected NAT bypass.'), ('branch_micro_vrf_isolation', 'Branch LAN Micro-VRF Isolation (POS / Guest / IoT / Corporate Separated)', 'high', 'Isolate guest Wi-Fi, building IoT, POS terminals, and corporate workstations into distinct SD-WAN VRFs with default-deny inter-VRF policy.'), ('bfd_subsecond_brownout_sla', 'Sub-Second BFD Application-Aware Brownout Steering Verified Across Links', 'medium', 'Configure BFD loss/latency/jitter SLA probes across primary and backup WAN circuits so VoIP and clinical/POS sessions steer smoothly during brownouts.'), ('branch_physical_console_lock', 'Branch Appliance Console-Port Lock, USB Boot Disable & Chassis Tamper Alert', 'medium', 'Disable USB boot recovery, require TACACS+/local strong auth on console ports, and alert SIEM on unexpected branch power/chassis tamper events.')]

COLS_SDWAN_BRANCH_ZTP_5G_LEO_SEC = [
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
    "target": "branch-sdwan-edge-42.example.net",
    "mgmt_ip": "198.51.100.113",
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
        "audit_title": "Branch SD-WAN Zero-Touch Provisioning (ZTP), 5G/LEO Failover & Local-Breakout Audit",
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


@router.post("/api/v1/network/sdwan-branch-ztp-5g-leo-fw-sec/audit")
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


@router.get("/network/sdwan-branch-ztp-5g-leo-fw-sec/report.md")
async def audit_posture_md(request: Request):
    result = evaluate_posture(DEFAULT_SAMPLE)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
