"""Out-of-Band (OOB) Management Plane, Serial Console Server & BMC (iDRAC / iLO / IPMI) Isolation Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

FRAMEWORK_REFS = "NIST SP 800-53 AC-17 / SC-7, CISA Binding Operational Directive 23-02, CIS Server Hardware BMC Guide"

CHECKS = [('oob_dedicated_vrf_no_inet', 'Dedicated Physical / VRF OOB Network with Zero Internet or User-VLAN Route', 'critical', 'Isolate all BMC, iDRAC, iLO, and serial-console interfaces onto a dedicated OOB VRF/VLAN unreachable from corporate user networks or the public internet.'), ('ipmi_v15_cipher0_disabled', 'IPMI v1.5 & Cipher-Zero (RAKP-NONE) Disabled; Redfish HTTPS TLS 1.3 Only', 'critical', 'Disable legacy IPMI-over-LAN and Cipher-Zero on every server BMC and enforce Redfish REST over TLS 1.3 with enterprise PKI certificates.'), ('console_srv_mfa_session_rec', 'Serial Console Servers Requiring MFA Jump-Host & Full Session Recording', 'high', 'Require SSO/MFA authentication via hardened PAM bastion hosts with keystroke/SSH session recording for all Opengear/Avocent serial console access.'), ('cellular_oob_ipsec_allowlist', 'Cellular / LTE OOB Failover Bound to IPsec VPN & Strict Source-IP ACL', 'high', 'Terminate 4G/5G cellular OOB backup modems exclusively inside authenticated IPsec VPN tunnels with zero public management port exposure.'), ('bmc_zero_default_creds', 'Zero Vendor Default BMC Credentials & Automated PAM Password Rotation', 'critical', 'Eliminate factory default BMC/iDRAC/iLO passwords and rotate unique per-host break-glass credentials automatically through PAM.'), ('bmc_console_firmware_patched', 'Automated BMC / Console-Server Firmware CVE Tracking & Patch SLA', 'medium', 'Maintain a live firmware inventory of all BMCs and console servers and patch critical remote-code-execution CVEs within SLA.')]

COLS_OOB_CONSOLE_BMC_IDRAC_SEC = [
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
    "target": "oob-console-core-01.example.net",
    "mgmt_ip": "198.51.100.94",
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
        "audit_title": "Out-of-Band (OOB) Management Plane, Serial Console & BMC (iDRAC/iLO) Audit",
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


@router.post("/api/v1/network/oob-console-bmc-idrac-ilo-sec/audit")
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


@router.get("/network/oob-console-bmc-idrac-ilo-sec/report.md")
async def audit_posture_md(request: Request):
    result = evaluate_posture(DEFAULT_SAMPLE)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
