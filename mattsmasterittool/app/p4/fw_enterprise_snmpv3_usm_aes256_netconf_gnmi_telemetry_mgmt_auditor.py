"""Network Management Telemetry Security (SNMPv3 AuthPriv AES-256, NETCONF/SSH, RESTCONF & gNMI mTLS) Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

FRAMEWORK_REFS = "RFC 3414/7860 (SNMPv3 USM SHA-2), RFC 6242 (NETCONF/SSH), RFC 8040 (RESTCONF), NIST SP 800-53 AC-17 / SC-8"

CHECKS = [('snmpv1_v2c_fully_disabled', 'SNMPv1 / v2c Community Strings Disabled; SNMPv3 authPriv Mandatory', 'critical', 'Remove all cleartext SNMPv1/v2c community strings and enforce SNMPv3 USM authPriv with SHA-256 and AES-128/256 encryption.'), ('snmp_read_write_disabled', 'SNMP Read-Write (SET) Disabled in Favor of Audited NETCONF / gNMI', 'high', 'Disable SNMP SET write access across routers, switches, and firewalls so configuration changes flow only through RBAC-audited NETCONF/RESTCONF/gNMI.'), ('gnmi_streaming_mtls_tls13', 'gNMI Streaming Telemetry Enforcing TLS 1.3 & mTLS Client Certs', 'high', 'Require mutual TLS 1.3 certificate authentication for all gNMI/gNOI collectors and disable plaintext or insecure-skip-verify gRPC listeners.'), ('netconf_ssh_fips_oob_vrf', 'NETCONF (TCP/830) & RESTCONF Restricted to FIPS Ciphers & OOB VRF', 'high', 'Bind NETCONF/RESTCONF listeners exclusively to dedicated OOB management VRFs with FIPS-approved key exchange and cipher suites.'), ('snmp_mib_view_least_priv', 'SNMPv3 MIB View Scoping (Least-Privilege OID Isolation)', 'medium', 'Restrict SNMPv3 USM groups to minimal read-only MIB views, blocking sensitive routing, ARP, and credential-related OID subtrees.'), ('trap_inform_target_allowlist', 'SNMPv3 Inform/Trap Destination Allowlist & EngineID Pinning', 'medium', 'Pin SNMPv3 EngineIDs and allowlist only authorized NMS trap/inform receivers to prevent telemetry leakage or spoofed alert injection.')]

COLS_MGMT_SNMPV3_NETCONF_GNMI_SEC = [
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
    "target": "oob-telemetry-gw-01.example.net",
    "mgmt_ip": "198.51.100.63",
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
        "audit_title": "Network Management Telemetry (SNMPv3 AuthPriv, NETCONF & gNMI mTLS) Audit",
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


@router.post("/api/v1/network/mgmt-snmpv3-netconf-gnmi-mtls-sec/audit")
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


@router.get("/network/mgmt-snmpv3-netconf-gnmi-mtls-sec/report.md")
async def audit_posture_md(request: Request):
    result = evaluate_posture(DEFAULT_SAMPLE)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
