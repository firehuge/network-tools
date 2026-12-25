"""Post-Quantum IPsec / IKEv2 PPK (RFC 8784 & ML-KEM-1024 RFC 9370) & SD-WAN Overlay Crypto Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

FRAMEWORK_REFS = "RFC 8784 (IKEv2 PPK), RFC 9370 (IKEv2 Multiple Key Exchanges / ML-KEM), NSA CNSA 2.0, NIST SP 800-77 Rev.1"

CHECKS = [('ikev2_ppk_or_mlkem_hybrid', 'IKEv2 Post-Quantum PPK (RFC 8784) or Hybrid ML-KEM-1024 (RFC 9370)', 'critical', 'Enable IKEv2 Post-Quantum Pre-Shared Keys (RFC 8784) or hybrid ML-KEM key exchange (RFC 9370) on WAN/site-to-site tunnels to defeat harvest-now-decrypt-later.'), ('legacy_ikev1_weak_crypto_off', 'IKEv1, 3DES, SHA-1 & Weak DH Groups (2 / 5 / 14) Fully Purged', 'critical', 'Remove all IKEv1 proposals and weak legacy ciphers/hashes across firewalls, routers, and SD-WAN hubs.'), ('aes256_gcm_ecp384_pfs', 'AES-256-GCM-16 AEAD, ECP-384 (DH Group 20+) & Mandatory PFS', 'high', 'Standardize Phase-1 and Phase-2 transforms on AES-256-GCM-16 with SHA-384/512, DH Group 20/21, and Perfect Forward Secrecy (PFS) enabled.'), ('short_sa_rekey_lifetimes', 'Tight IPsec Child-SA Rekey Lifetimes (<=3600s / <=4.6GB Data Volume)', 'medium', 'Enforce time- and volume-based Child-SA rekeying so compromised session keys expose minimal traffic and nonce reuse is impossible.'), ('x509_cert_auth_ocsp_crl', 'X.509 Mutual Certificate Peer Auth with Live OCSP / CRL Revocation', 'high', 'Authenticate IPsec/SD-WAN peers using enterprise PKI certificates with live revocation checks instead of static shared secrets.'), ('esp_antireplay_dpd_liveness', 'ESP Anti-Replay Window (>=64) & Dead-Peer-Detection (DPD) Liveness', 'medium', 'Enforce ESP anti-replay protection and aggressive DPD timers to block packet replay attacks and prevent blackholed stale tunnels.')]

COLS_IPSEC_PQC_IKEV2_PPK_SEC = [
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
    "target": "wan-pqc-ipsec-hub-01.example.net",
    "mgmt_ip": "198.51.100.74",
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
        "audit_title": "Post-Quantum IPsec / IKEv2 PPK (RFC 8784 / RFC 9370) & SD-WAN Crypto Audit",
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


@router.post("/api/v1/network/ipsec-pqc-ikev2-ppk-rfc8784-sec/audit")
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


@router.get("/network/ipsec-pqc-ikev2-ppk-rfc8784-sec/report.md")
async def audit_posture_md(request: Request):
    result = evaluate_posture(DEFAULT_SAMPLE)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
