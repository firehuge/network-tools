"""Enterprise Wi-Fi 802.1X / RadSec (RFC 6614), Passpoint (Hotspot 2.0) & Rogue Evil-Twin WIPS Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

FRAMEWORK_REFS = "RFC 6614 (RadSec), CVE-2024-3596 (Blast-RADIUS), IEEE 802.11w (PMF), WPA3-Enterprise 192-bit, NIST SP 800-153"

CHECKS = [('radsec_tls_blast_radius_fix', 'RadSec (RADIUS over TLS, TCP/2083, RFC 6614) & Blast-RADIUS Mitigation', 'critical', 'Migrate RADIUS/UDP to RadSec (TLS 1.3) or enforce Message-Authenticator on all Access-Request/Response packets to eliminate CVE-2024-3596.'), ('eap_tls13_peap_deprecated', 'EAP-TLS 1.3 Certificate Auth & Legacy PEAP/MSCHAPv2 Deprecation', 'critical', 'Require mutual certificate EAP-TLS with live OCSP/CRL checks and disable password-based PEAP/MSCHAPv2 vulnerable to Evil-Twin credential capture.'), ('wpa3_enterprise_pmf_required', 'WPA3-Enterprise (192-bit CNSA) & Mandatory 802.11w PMF', 'high', 'Require Protected Management Frames (802.11w) and WPA3-Enterprise on corporate SSIDs to prevent deauthentication floods and downgrade attacks.'), ('passpoint_hs20_roaming_iso', 'Passpoint (Hotspot 2.0) OSU & Roaming Consortium VLAN Isolation', 'high', 'Isolate Passpoint/eduroam roaming and Online Sign-Up traffic into dedicated DMZ/guest VRFs with zero route to corporate RFC 1918 networks.'), ('wips_evil_twin_containment', 'Active WIPS Evil-Twin, Rogue AP & Karma/MANA Attack Detection', 'high', 'Operate dedicated WIPS sensors/AP radio scanning to detect and alert on rogue SSIDs, MAC-spoofed BSSIDs, and unauthorized wired rogue APs.'), ('coa_dynamic_vlan_quarantine', 'RADIUS CoA (RFC 5176) Dynamic VLAN / dACL Quarantine Enforcement', 'medium', 'Verify NAC/RADIUS Change-of-Authorization (CoA) works end-to-end with WLCs to drop or quarantine non-compliant wireless endpoints in real time.')]

COLS_WIFI_8021X_RADSEC_WIPS_SEC = [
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
    "target": "wlan-nac-radsec-01.example.net",
    "mgmt_ip": "198.51.100.54",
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
        "audit_title": "Enterprise Wi-Fi 802.1X / RadSec (RFC 6614), Passpoint & Rogue WIPS Audit",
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


@router.post("/api/v1/network/wifi-8021x-radsec-passpoint-wips-sec/audit")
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


@router.get("/network/wifi-8021x-radsec-passpoint-wips-sec/report.md")
async def audit_posture_md(request: Request):
    result = evaluate_posture(DEFAULT_SAMPLE)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
