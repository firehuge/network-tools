"""Telecom & Private-5G Signaling Firewall (SCTP Multi-Homing, Diameter, GTP-U/C & HTTP/2 SEPP Roaming) Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

FRAMEWORK_REFS = "RFC 9260 (SCTP), GSMA FS.19 (Diameter), GSMA FS.20 (GTP), 3GPP TS 33.501 (5G SEPP N32), CISA 5G Security Guidance"

CHECKS = [('sctp_multihoming_init_guard', 'SCTP Multi-Homing IP Validation & INIT-Flood Cookie Guard (RFC 9260)', 'critical', 'Validate all SCTP multi-homed peer endpoints against roaming partner prefixes and enforce stateful INIT cookie protection.'), ('gtp_anti_spoof_teid_sanity', 'GTP-C / GTP-U Anti-Spoofing & Cross-Layer TEID/IMSI Sanity (GSMA FS.20)', 'critical', 'Inspect GTP-C/GTP-U tunnels on N9/S8/GRX interfaces to block GTP-in-GTP encapsulation, spoofed user-plane IPs, and invalid TEID/IMSI pairs.'), ('diameter_avp_origin_tls', 'Diameter AVP Origin-Host/Realm Validation & TLS/IPsec Transport (GSMA FS.19)', 'high', 'Enforce TLS or IPsec transport on S6a/S6d/Cx links and validate Diameter Origin-Host/Origin-Realm AVPs against partner routing tables.'), ('sepp_n32_prins_mtls_guard', '5G SBA HTTP/2 SEPP N32-c/N32-f PRINS & mTLS Roaming Security', 'critical', 'Require mTLS on 5G SEPP N32-c handshakes and JWE/JWS PRINS protection on N32-f JSON patches across IPX roaming exchanges.'), ('roaming_velocity_plausibility', 'Subscriber Location-Update Velocity & Cross-Border Plausibility Checks', 'high', 'Detect impossible subscriber travel velocity and unauthorized SendRoutingInfo/InsertSubscriberData queries indicative of SS7/Diameter tracking.'), ('private_5g_upf_mec_isolation', 'Private-5G UPF / MEC Enterprise Data-Network Segmentation', 'high', 'Enforce strict L4/L7 firewall policy between Private-5G UPF N6 interfaces and corporate OT/IT VLANs with default-deny lateral movement.')]

COLS_TELECOM_SCTP_DIAMETER_GTP_SEC = [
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
    "target": "p5g-sepp-sigfw-01.example.net",
    "mgmt_ip": "198.51.100.44",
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
        "audit_title": "Telecom & Private-5G Signaling Firewall (SCTP / Diameter / GTP / SEPP) Audit",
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


@router.post("/api/v1/network/telecom-sctp-diameter-gtp-sepp-fw-sec/audit")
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


@router.get("/network/telecom-sctp-diameter-gtp-sepp-fw-sec/report.md")
async def audit_posture_md(request: Request):
    result = evaluate_posture(DEFAULT_SAMPLE)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
