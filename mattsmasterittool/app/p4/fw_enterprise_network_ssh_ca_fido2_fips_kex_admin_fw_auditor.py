"""Enterprise Network Device SSH-CA Short-Lived Certificates, FIDO2/SK & FIPS KEX/Cipher Firewall Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_NETWORK_SSH_CA_FIDO2_FIPS_SEC = [
    ("target_name", "Audited target identifier", "text"),
    ("platform", "Target platform or technology", "text"),
    ("cidr", "RFC 5737 / network CIDR scope", "text"),
    ("score", "Posture score 0-100", "int"),
    ("grade", "Letter grade A-F", "text"),
    ("status", "PASS / WARN / FAIL compliance state", "text"),
    ("critical_findings", "Count of CRITICAL findings", "int"),
    ("high_findings", "Count of HIGH findings", "int"),
    ("findings", "Detailed failed control findings", "list"),
]

_STANDARDS = ['FIPS 140-3 SSH', 'OpenSSH Certificate Authority', 'FIDO2 / WebAuthn SK', 'DISA Network Device STIG']

_CHECKS = [('short_lived_ssh_ca_certs_only', 'Network jump hosts and appliances authenticate admins via short-lived SSH-CA certs (<=8h TTL, no static authorized_keys)', 'CRITICAL', 25, 'Replace static SSH public keys and local passwords with short-lived (<=8h) SSH-CA certificates minted after OIDC/MFA login.'), ('fips_kex_and_aead_ciphers_only', 'SSH daemon restricted to FIPS 140-3 KEX/MAC/AEAD ciphers (SHA1, CBC, 3DES, arcfour, diffie-hellman-group1 disabled)', 'CRITICAL', 25, 'Configure SSHv2 to permit only ecdh-sha2-nistp384/521 or curve25519 KEX and aes256-gcm/chacha20-poly1305 AEAD ciphers.'), ('fido2_sk_hardware_key_enforced', 'Hardware-backed FIDO2/PIV keys (sk-ecdsa/sk-ed25519 or smartcard) required for Tier-0 firewall/router admin logins', 'HIGH', 20, 'Mandate hardware-resident FIDO2/PIV keys with touch verification for all privileged firewall, core router, and bastion logins.'), ('ssh_port_and_agent_fwd_disabled', 'TCP port forwarding, X11 forwarding, and SSH agent forwarding disabled on network management planes', 'HIGH', 15, 'Set AllowTcpForwarding no, AllowAgentForwarding no, and X11Forwarding no across network jump hosts and device management planes.'), ('ssh_session_cmd_audit_siem', 'Full SSH command transcripts, cert principal IDs, and failed auth bursts streamed real-time to SIEM', 'MEDIUM', 15, 'Log SSH certificate principal/serial IDs and full interactive CLI command transcripts to immutable SIEM storage.')]

_DEFAULT_ITEMS = [
    {'name': 'netops-ssh-ca-bastion-01', 'platform': 'openssh9-fips-ca', 'cidr': '192.0.2.163/32', 'short_lived_ssh_ca_certs_only': True, 'fips_kex_and_aead_ciphers_only': True, 'fido2_sk_hardware_key_enforced': True, 'ssh_port_and_agent_fwd_disabled': True, 'ssh_session_cmd_audit_siem': True},
]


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


def evaluate_targets(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Evaluate target posture against enterprise firewall/network security controls."""
    records = items if isinstance(items, list) and len(items) > 0 else _DEFAULT_ITEMS
    rows: list[dict[str, Any]] = []
    total_score = 0
    total_crit = 0
    total_high = 0

    for idx, raw in enumerate(records, start=1):
        item = raw if isinstance(raw, dict) else {}
        name = str(item.get("name") or f"target-{idx}")
        platform = str(item.get("platform") or "enterprise-network")
        cidr = str(item.get("cidr") or "192.0.2.1/32")
        score = 100
        findings: list[dict[str, Any]] = []
        crit_cnt = 0
        high_cnt = 0

        for field, desc, severity, weight, remediation in _CHECKS:
            passed = bool(item.get(field, False))
            if not passed:
                score = max(0, score - weight)
                if severity == "CRITICAL":
                    crit_cnt += 1
                elif severity == "HIGH":
                    high_cnt += 1
                findings.append({
                    "control": field,
                    "severity": severity,
                    "weight": weight,
                    "description": desc,
                    "remediation": remediation,
                })

        status = "PASS" if score >= 85 and crit_cnt == 0 else ("WARN" if score >= 65 and crit_cnt == 0 else "FAIL")
        total_score += score
        total_crit += crit_cnt
        total_high += high_cnt
        rows.append({
            "target_name": name,
            "platform": platform,
            "cidr": cidr,
            "score": score,
            "grade": _grade(score),
            "status": status,
            "critical_findings": crit_cnt,
            "high_findings": high_cnt,
            "findings": findings,
        })

    avg_score = round(total_score / max(1, len(rows)))
    overall_status = "PASS" if avg_score >= 85 and total_crit == 0 else ("WARN" if avg_score >= 65 and total_crit == 0 else "FAIL")
    return {
        "auditor": "Network SSH-CA/FIDO2/FIPS Guard",
        "title": "Enterprise Network Device SSH-CA Short-Lived Certificates, FIDO2/SK & FIPS KEX/Cipher Firewall Auditor",
        "standards": _STANDARDS,
        "evaluated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "target_count": len(rows),
        "average_score": avg_score,
        "overall_grade": _grade(avg_score),
        "overall_status": overall_status,
        "critical_findings": total_crit,
        "high_findings": total_high,
        "rows": rows,
    }


def render_markdown(report: dict[str, Any]) -> str:
    """Render audit report as Markdown."""
    lines = [
        f"# {report['title']}",
        "",
        f"- **Overall Score:** {report['average_score']}/100 ({report['overall_grade']}) — **{report['overall_status']}**",
        f"- **Targets Evaluated:** {report['target_count']} | **Critical:** {report['critical_findings']} | **High:** {report['high_findings']}",
        f"- **Standards:** {', '.join(report['standards'])}",
        "",
        "| Target | Platform | CIDR | Score | Grade | Status | Critical | High |",
        "| --- | --- | --- | ---: | :---: | :---: | ---: | ---: |",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['target_name']} | {r['platform']} | `{r['cidr']}` | {r['score']} | {r['grade']} | {r['status']} | {r['critical_findings']} | {r['high_findings']} |"
        )
    for r in report["rows"]:
        if r["findings"]:
            lines.append("")
            lines.append(f"## Findings: {r['target_name']}")
            for f in r["findings"]:
                lines.append(f"- **[{f['severity']}]** `{f['control']}`: {f['description']} — *Remediation:* {f['remediation']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/network-ssh-ca-fido2-fips-sec/audit")
async def audit_endpoint(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    items = body.get("ssh_planes") if isinstance(body, dict) else None
    if items is None and isinstance(body, dict):
        items = body.get("targets")
    result = evaluate_targets(items)
    if request.query_params.get("format") == "md":
        return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")
    return JSONResponse(result)


@router.get("/network/network-ssh-ca-fido2-fips-sec.md")
async def audit_markdown_ui(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    result = evaluate_targets(None)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)
