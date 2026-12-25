"""DNSSEC Key-Rollover (KSK/ZSK), NSEC3 Zone-Walking & DANE/TLSA (RFC 6698) Integrity Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

FRAMEWORK_REFS = "RFC 7583 (DNSSEC Key Timing), RFC 9276 (NSEC3 Guidance), RFC 6698 (DANE/TLSA), NIST SP 800-81-2"

CHECKS = [('dnssec_ecdsa_ed25519_alg', 'Modern DNSSEC Signing Algorithm (ECDSA P-256 Alg 13 / Ed25519 Alg 15)', 'critical', 'Migrate authoritative DNS zones off legacy RSA-SHA1/1024-bit keys to ECDSA P-256 (Algorithm 13) or Ed25519 (Algorithm 15) for compact, quantum-transitional signatures.'), ('ksk_zsk_automated_rollover', 'Automated KSK/ZSK Key Rollover & Parent-Zone DS Record Sync (RFC 7583)', 'high', 'Automate ZSK/KSK rollover with CDS/CDNSKEY verification so parent DS mismatches never cause full-domain DNSSEC validation blackouts.'), ('nsec3_anti_zone_walking', 'NSEC3 Minimal-Covering / RFC 9276 Parameters Against Zone Enumeration', 'medium', 'Configure NSEC3 with 0 additional iterations and empty/minimal salt (RFC 9276) to prevent offline zone-walking without enabling CPU-exhaustion DoS.'), ('recursive_dnssec_validation', 'Enterprise Recursive Resolvers Enforcing Strict DNSSEC Validation', 'critical', 'Enable DNSSEC signature validation on all internal recursive resolvers and alert on stale Negative Trust Anchors (NTAs).'), ('dane_tlsa_smtp_integrity', 'DANE / TLSA Records Published for External SMTP MX & Critical TLS Endpoints', 'high', 'Publish valid DANE TLSA (3 1 1 / 2 1 1) records on DNSSEC-signed domains to bind mail-server TLS certificates cryptographically against rogue CAs.'), ('rrsig_expiry_buffer_alert', 'RRSIG Expiration-Window Monitoring (>=7 Days Remaining Buffer)', 'high', 'Continuously monitor RRSIG inception/expiration timestamps across all primaries and secondaries to catch stalled zone resigning before outage.')]

COLS_DNSSEC_KSK_ZSK_NSEC3_DANE_SEC = [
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
    "target": "auth-dnssec-primary-01.example.net",
    "mgmt_ip": "198.51.100.71",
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
        "audit_title": "DNSSEC Key-Rollover (KSK/ZSK), NSEC3 & DANE/TLSA Integrity Audit",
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


@router.post("/api/v1/network/dnssec-ksk-zsk-nsec3-dane-sec/audit")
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


@router.get("/network/dnssec-ksk-zsk-nsec3-dane-sec/report.md")
async def audit_posture_md(request: Request):
    result = evaluate_posture(DEFAULT_SAMPLE)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
