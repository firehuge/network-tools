"""Enterprise Automated Network-Device PKI Enrollment (EST RFC 7030 / ACME-EAB RFC 8555 / SCEP Sunset) Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_EST_RFC7030_ACME_EAB_ENROLL_SEC = [
    ("target_name", "Audited target identifier", "text"),
    ("platform", "Target platform or technology", "text"),
    ("cidr", "RFC 5737 / RFC 3849 network CIDR scope", "text"),
    ("score", "Posture score 0-100", "int"),
    ("grade", "Letter grade A-F", "text"),
    ("status", "PASS / WARN / FAIL compliance state", "text"),
    ("critical_findings", "Count of CRITICAL findings", "int"),
    ("high_findings", "Count of HIGH findings", "int"),
    ("findings", "Detailed failed control findings", "list"),
]

_STANDARDS = ['RFC 7030 (EST)', 'RFC 8555 (ACME-EAB)', 'IEEE 802.1AR (IDevID)', 'NIST SP 800-57']

_CHECKS = [('est_rfc7030_or_acme_eab_over_tls13_only', 'Network device certificate enrollment uses EST (RFC 7030) or ACME with External Account Binding (RFC 8555) over TLS 1.2+/1.3', 'CRITICAL', 25, 'Migrate router, switch, and firewall certificate enrollment from legacy HTTP SCEP to EST (RFC 7030) or ACME-EAB over TLS.'), ('legacy_http_scep_md5_des_retired', 'Legacy cleartext HTTP SCEP (RFC 8894) with static shared challenge passwords and weak MD5/3DES/SHA-1 algorithms is disabled', 'CRITICAL', 25, 'Retire unauthenticated HTTP SCEP endpoints and eliminate static reusable challenge passwords across network PKI profiles.'), ('idevid_mtls_or_ephemeral_eab_bootstrap', 'Initial device enrollment authenticates via hardware TPM IEEE 802.1AR IDevID mTLS or single-use short-lived ACME-EAB tokens', 'HIGH', 20, 'Bind automated device enrollment to hardware TPM/IDevID certificates or single-use EAB tokens expiring within 15 minutes.'), ('ra_enrollment_acl_oob_and_san_pinned', 'EST/ACME Registration Authority endpoints are restricted to OOB management VRFs and enforce strict DNS/IP SAN allow-lists', 'HIGH', 15, 'Place EST/ACME RAs behind management-VRF firewalls and validate CSR Subject Alternative Names against CMDB/NetBox inventory.'), ('auto_renew_lead_time_and_enroll_siem', 'Automated renewal triggers at <=33% remaining lifetime with failed enrollment/re-enrollment attempts alerting central SIEM', 'MEDIUM', 15, 'Configure automated EST/ACME re-enrollment at 30 days before expiry and forward RA issuance/denial logs to SIEM.')]

_DEFAULT_ITEMS = [
    {'name': 'oob-pki-est-acme-ra-01', 'platform': 'iosxe-panos-fortios-stepca-adcs', 'cidr': '192.0.2.234/32', 'est_rfc7030_or_acme_eab_over_tls13_only': True, 'legacy_http_scep_md5_des_retired': True, 'idevid_mtls_or_ephemeral_eab_bootstrap': True, 'ra_enrollment_acl_oob_and_san_pinned': True, 'auto_renew_lead_time_and_enroll_siem': True},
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
    """Evaluate target posture against security controls."""
    records = items if isinstance(items, list) and items else _DEFAULT_ITEMS
    rows: list[dict[str, Any]] = []
    total_crit = 0
    total_high = 0
    for idx, raw in enumerate(records, start=1):
        item = raw if isinstance(raw, dict) else {}
        name = str(item.get("name") or item.get("target_name") or f"target-{idx}")
        platform = str(item.get("platform") or "enterprise-network")
        cidr = str(item.get("cidr") or "192.0.2.0/24")
        score = 100
        crit = 0
        high = 0
        findings: list[dict[str, Any]] = []
        for key, desc, sev, penalty, rem in _CHECKS:
            passed = bool(item.get(key, False))
            if not passed:
                score = max(0, score - penalty)
                if sev == "CRITICAL":
                    crit += 1
                elif sev == "HIGH":
                    high += 1
                findings.append({
                    "control": key,
                    "severity": sev,
                    "description": desc,
                    "penalty": penalty,
                    "remediation": rem,
                })
        status = "PASS" if score >= 85 and crit == 0 else ("WARN" if score >= 65 and crit == 0 else "FAIL")
        total_crit += crit
        total_high += high
        rows.append({
            "target_name": name,
            "platform": platform,
            "cidr": cidr,
            "score": score,
            "grade": _grade(score),
            "status": status,
            "critical_findings": crit,
            "high_findings": high,
            "findings": findings,
        })
    avg_score = round(sum(r["score"] for r in rows) / len(rows)) if rows else 0
    overall_status = "PASS" if avg_score >= 85 and total_crit == 0 else ("WARN" if avg_score >= 65 and total_crit == 0 else "FAIL")
    return {
        "title": 'Enterprise Automated Network-Device PKI Enrollment (EST RFC 7030 / ACME-EAB RFC 8555 / SCEP Sunset) Auditor',
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "standards": list(_STANDARDS),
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


@router.post("/api/v1/network/est-acme-eab-device-enroll-sec/audit")
async def audit_endpoint(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    items = body.get("pki_enrollers") if isinstance(body, dict) else None
    if items is None and isinstance(body, dict):
        items = body.get("targets")
    result = evaluate_targets(items)
    if request.query_params.get("format") == "md":
        return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")
    return JSONResponse(result)


@router.get("/network/est-acme-eab-device-enroll-sec.md")
async def audit_markdown_ui(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    result = evaluate_targets(None)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)
