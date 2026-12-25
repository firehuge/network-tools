"""Enterprise TLS 1.3 Inspection, HSM Keyless-SSL, JA4+ Fingerprinting & Certificate-Pinning Bypass Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

FRAMEWORK_REFS = "RFC 8446 (TLS 1.3), NIST SP 800-52 Rev.2, NSA TLS Inspection Guidance, CISA ZTMM"

CHECKS = [('hsm_backed_subca_decryption', 'HSM-Backed Subordinate CA for TLS 1.3 Decryption (No Keys on Flash)', 'critical', 'Store outbound TLS inspection subordinate CA keys in FIPS 140-3 Level 3 HSMs or keyless-SSL vaults rather than extractable firewall flash storage.'), ('legacy_tls10_11_cbc_dropped', 'TLS 1.0 / 1.1, RSA Key-Exchange & Weak CBC Ciphers Unconditionally Dropped', 'critical', 'Enforce TLS 1.2+ (ECDHE/AEAD) and TLS 1.3 across both inbound reverse-proxy VIPs and outbound firewall decryption profiles.'), ('ja4_plus_c2_fingerprinting', 'JA4 / JA4S / JA4X TLS Fingerprinting Correlated Against Threat-Intel Feeds', 'high', 'Deploy JA4+ client/server/certificate fingerprinting on perimeter NGFWs and NDR sensors to detect C2 beacons even inside un-decrypted pinned flows.'), ('decryption_bypass_minimized', 'Privacy & Certificate-Pinned Decryption Bypass Lists Audited & Minimized', 'high', 'Review SSL decryption exemption lists quarterly so attackers cannot abuse overly broad wildcard bypasses to smuggle C2 or ransomware payloads.'), ('ocsp_stapling_ct_sct_check', 'OCSP Stapling & Certificate Transparency (CT) SCT Validation Enforced', 'medium', 'Verify inbound TLS edge proxies staple OCSP responses and outbound inspection rejects revoked or non-CT-logged rogue leaf certificates.'), ('inspect_cert_expiry_alert', 'Automated TLS Inspection CA & Edge Leaf Certificate Expiry Watchdog (>=30d)', 'medium', 'Monitor expiration of all firewall decryption CAs and edge VIP certificates with automated renewal alerts at least 30 days ahead.')]

COLS_TLS13_SSL_INSPECT_JA4_HSM_SEC = [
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
    "target": "ngfw-tls-inspect-01.example.net",
    "mgmt_ip": "198.51.100.101",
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
        "audit_title": "Enterprise TLS 1.3 Inspection, HSM Keyless-SSL & JA4+ Fingerprinting Audit",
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


@router.post("/api/v1/network/tls13-ssl-inspect-ja4-hsm-sec/audit")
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


@router.get("/network/tls13-ssl-inspect-ja4-hsm-sec/report.md")
async def audit_posture_md(request: Request):
    result = evaluate_posture(DEFAULT_SAMPLE)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
