"""ICS/SCADA Industrial Protocol Deep-Packet Firewall (Modbus/TCP, DNP3-SA, OPC-UA & IEC 60870-5-104) Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

FRAMEWORK_REFS = "NIST SP 800-82 Rev.3, IEC 62443-3-3, IEEE 1815 (DNP3-SA), CISA ICS Advisories"

CHECKS = [('modbus_s7_fc_write_allowlist', 'Industrial DPI Enforcing Read vs. Write Function-Code Allowlists (Modbus/S7)', 'critical', 'Enforce strict industrial DPI function-code policies on OT firewalls so only authorized HMIs/engineering stations can issue Modbus/S7comm write or program-stop commands.'), ('dnp3_secure_auth_enforced', 'DNP3 Secure Authentication (IEEE 1815 SAv5/SAv6) on RTU / Substation Links', 'critical', 'Enable DNP3 Secure Authentication and TLS wrapping on WAN/substation SCADA links to block unauthorized breaker-trip or spoofed telemetry injection.'), ('opcua_sign_and_encrypt', 'OPC-UA SignAndEncrypt (Basic256Sha256+) Replacing Plaintext None Mode', 'high', 'Disable OPC-UA SecurityPolicy None and enforce mutual X.509 certificate SignAndEncrypt across historian and MES data conduits.'), ('purdue_l35_dmz_broker_only', 'Purdue Level 3.5 IDMZ Broker / Data-Diode Hop (Zero Direct L4-to-L1 Routes)', 'critical', 'Terminate all enterprise IT-to-OT data flows in a hardened Level 3.5 IDMZ or hardware unidirectional data diode with zero routed L4-to-L1 paths.'), ('passive_ot_ndr_span_mirror', 'Passive OT NDR Sensor (Nozomi / Claroty / Dragos) Active on L1/L2 Switches', 'high', 'Mirror OT control-network switch traffic to passive industrial anomaly sensors without active scanning that could disrupt sensitive PLCs.'), ('ot_vendor_jump_mfa_record', 'Vendor Remote-Access Jump-Host with MFA, JIT Approval & Video Recording', 'high', 'Require time-bounded JIT approval, MFA, and full session recording for all OEM vendor remote maintenance into OT zones.')]

COLS_ICS_MODBUS_DNP3_OPCUA_SEC = [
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
    "target": "ot-dpi-firewall-01.example.net",
    "mgmt_ip": "198.51.100.111",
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
        "audit_title": "ICS/SCADA Deep-Packet Firewall (Modbus/TCP, DNP3-SA & OPC-UA) Audit",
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


@router.post("/api/v1/network/ics-modbus-dnp3-opcua-dpi-fw-sec/audit")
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


@router.get("/network/ics-modbus-dnp3-opcua-dpi-fw-sec/report.md")
async def audit_posture_md(request: Request):
    result = evaluate_posture(DEFAULT_SAMPLE)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
