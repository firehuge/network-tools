"""MACsec (IEEE 802.1AE) & MKA (802.1X-2010) GCM-AES-XPN-256 Line-Rate L2 Link Encryption Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

FRAMEWORK_REFS = "IEEE 802.1AE-2018 (MACsec), IEEE 802.1X-2020 (MKA), NSA CNSA 2.0, NIST SP 800-53 SC-8"

CHECKS = [('gcm_aes_xpn_256_enforced', 'GCM-AES-XPN-256 Cipher Suite Enforced on High-Speed (>=10G) DCI Links', 'critical', 'Mandate GCM-AES-XPN-256 with 64-bit Extended Packet Numbering on 10G/40G/100G/400G DCI and dark-fiber links to prevent 32-bit PN wrap.'), ('must_secure_no_cleartext', 'MACsec must-secure Policy Enforced (Zero Cleartext Fallback)', 'critical', 'Configure security-policy must-secure instead of should-secure so MKA negotiation failures never silently downgrade inter-DC links to plaintext.'), ('zero_confidentiality_offset', 'Zero-Byte Confidentiality Offset (Full L2 Payload Encryption)', 'high', 'Set confidentiality-offset 0 so inner IP/TCP/UDP headers and tenant payloads are fully encrypted on dark-fiber and carrier E-Line circuits.'), ('mka_cak_sak_hitless_rotation', 'Automated MKA CAK/SAK Key Rotation & Dual-Key Hitless Rollover', 'high', 'Rotate MKA Connectivity Association Keys via automated key-chain/EAP-TLS with hitless SAK rollover to preserve forward secrecy without packet loss.'), ('macsec_replay_protect_window', 'Strict MACsec Replay Protection Window Enforced', 'medium', 'Enable hardware replay-protection with tight window bounds to stop frame replay attacks across metro optical circuits.'), ('wan_macsec_eapol_traversal', 'WAN-MACsec Custom EAPoL Ethertype & Carrier E-Line L2CP Verification', 'medium', 'Verify carrier E-Line circuits transparently forward configured MKA EAPoL frames without dropping keepalives during failover.')]

COLS_MACSEC_8021AE_MKA_LINK_SEC = [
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
    "target": "dci-macsec-core-01.example.net",
    "mgmt_ip": "198.51.100.81",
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
        "audit_title": "MACsec (IEEE 802.1AE) & MKA GCM-AES-XPN-256 Line-Rate Link Encryption Audit",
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


@router.post("/api/v1/network/macsec-8021ae-mka-gcm256-link-sec/audit")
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


@router.get("/network/macsec-8021ae-mka-gcm256-link-sec/report.md")
async def audit_posture_md(request: Request):
    result = evaluate_posture(DEFAULT_SAMPLE)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
