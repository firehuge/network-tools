"""Enterprise DNS Security, DNSSEC Validation, RPZ Sinkhole & Split-Horizon Auditor.

Audits recursive and authoritative DNS servers against NIST SP 800-81r2 and
CISA Protective DNS guidance for:
- Open recursion exposed to untrusted networks
- Disabled DNSSEC validation
- Missing RPZ (Response Policy Zone) malware/C2 sinkhole feeds
- Unrestricted AXFR/IXFR zone transfers lacking TSIG authentication
- Missing SIEM DNS query logging and QNAME minimization (RFC 9156).
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_DNS_SECURITY = [
    ("resolvers_evaluated", "Total DNS servers/resolvers audited", "int"),
    ("dns_security_score", "Enterprise DNS security score (0-100)", "int"),
    ("open_recursion_exposed", "Resolvers allowing untrusted open recursion", "int"),
    ("missing_dnssec_validation", "Resolvers without DNSSEC validation", "int"),
    ("missing_rpz_sinkhole", "Resolvers without RPZ threat-feed sinkholing", "int"),
    ("dns_hardened", "True when score >= 85 and zero open-recursion criticals", "bool"),
]


def audit_dns_security(resolvers: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = list(resolvers or [])
    findings: list[dict[str, Any]] = []
    open_rec = 0
    no_dnssec = 0
    no_rpz = 0
    penalties = 0

    for r in items:
        name = str(r.get("name", "unnamed-dns"))
        dnssec = bool(r.get("dnssec_validation", False))
        rpz = bool(r.get("rpz_threat_feeds", False))
        no_open_rec = bool(r.get("open_recursion_blocked", False))
        tsig = bool(r.get("zone_transfer_tsig_restricted", False))
        siem = bool(r.get("query_logging_siem", False))
        qname = bool(r.get("qname_minimization", False))

        issues: list[str] = []
        sev = "low"

        if not no_open_rec:
            open_rec += 1
            penalties += 35
            sev = "critical"
            issues.append("Open DNS recursion not restricted (amplification & cache-poisoning risk)")
        if not dnssec:
            no_dnssec += 1
            penalties += 20
            if sev != "critical":
                sev = "high"
            issues.append("DNSSEC validation disabled (NIST SP 800-81r2)")
        if not rpz:
            no_rpz += 1
            penalties += 15
            if sev == "low":
                sev = "high"
            issues.append("Protective DNS RPZ malware/C2 sinkhole feeds missing")
        if not tsig:
            penalties += 15
            if sev == "low":
                sev = "medium"
            issues.append("AXFR/IXFR zone transfers lack TSIG key & ACL restriction")
        if not siem:
            penalties += 10
            if sev == "low":
                sev = "medium"
            issues.append("DNS query/response logging not forwarded to SIEM")
        if not qname:
            penalties += 5
            issues.append("QNAME minimization (RFC 9156) disabled")

        if issues:
            findings.append({"resolver": name, "severity": sev, "issues": issues})

    score = max(0, 100 - min(100, penalties)) if items else 100
    return {
        "resolvers_evaluated": len(items),
        "dns_security_score": score,
        "open_recursion_exposed": open_rec,
        "missing_dnssec_validation": no_dnssec,
        "missing_rpz_sinkhole": no_rpz,
        "dns_hardened": score >= 85 and open_rec == 0,
        "findings": findings,
    }


def render_dns_security_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Enterprise DNS Security, DNSSEC & Protective RPZ Audit",
        f"- **Resolvers Audited:** `{res['resolvers_evaluated']}` | **DNS Security Score:** `{res['dns_security_score']}/100` (Hardened: `{res['dns_hardened']}`)",
        f"- **Open Recursion:** `{res['open_recursion_exposed']}` | **Missing DNSSEC:** `{res['missing_dnssec_validation']}` | **Missing RPZ:** `{res['missing_rpz_sinkhole']}`",
        "",
    ]
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] `{f['resolver']}`**: {'; '.join(f['issues'])}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/dns-security-dnssec-rpz/audit")
async def api_audit_dns_security(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_dns_security(body.get("resolvers"))
    return JSONResponse(res)


@router.post("/network/dns-security-dnssec-rpz/audit.md")
async def ui_audit_dns_security_md(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_dns_security(body.get("resolvers"))
    return PlainTextResponse(render_dns_security_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
