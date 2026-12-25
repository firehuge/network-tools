"""Zero Trust Network Access (ZTNA) & Identity-Aware Proxy (IAP) Per-App Authorization Auditor.

Evaluates ZPA, Cloudflare Access, Prisma Access, and BeyondCorp policies
against CISA ZTMM 2.0 and NIST SP 800-207.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_ZTNA_IAP = [
    ("app_policy_id", "ZTNA/IAP application policy identifier", "text"),
    ("provider", "ZTNA/IAP provider (ZPA/Cloudflare/Prisma/BeyondCorp)", "text"),
    ("per_app_scoped", "Access scoped to single FQDN/port rather than broad CIDR subnet", "bool"),
    ("device_cert_attested", "Managed device mTLS certificate attestation enforced", "bool"),
    ("session_ttl_hours", "Continuous re-authentication session TTL in hours", "int"),
    ("scim_instant_revoke", "IdP SCIM instant session revocation enabled", "bool"),
    ("score", "ZTNA/IAP Zero Trust score (0-100)", "int"),
    ("status", "Compliance status (PASS/WARN/FAIL)", "enum"),
    ("findings", "Identified ZTNA/IAP gaps", "list"),
]

_SAMPLE_ZTNA: list[dict[str, Any]] = [
    {
        "app_policy_id": "ztna-erp-finance-01",
        "provider": "Prisma Access",
        "per_app_scoped": True,
        "device_cert_attested": True,
        "session_ttl_hours": 8,
        "scim_instant_revoke": True,
    },
    {
        "app_policy_id": "ztna-eng-staging-02",
        "provider": "Cloudflare Access",
        "per_app_scoped": True,
        "device_cert_attested": False,
        "session_ttl_hours": 24,
        "scim_instant_revoke": True,
    },
    {
        "app_policy_id": "ztna-contractor-subnet-03",
        "provider": "ZPA",
        "per_app_scoped": False,
        "device_cert_attested": False,
        "session_ttl_hours": 168,
        "scim_instant_revoke": False,
    },
]


def audit_ztna_iap(policies: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = policies if isinstance(policies, list) and policies else _SAMPLE_ZTNA
    rows: list[dict[str, Any]] = []
    fail_count = 0
    total_score = 0

    for idx, p in enumerate(items):
        pid = str(p.get("app_policy_id") or f"ztna-{idx + 1}")
        prov = str(p.get("provider") or "unknown")
        per_app = bool(p.get("per_app_scoped", False))
        dev_cert = bool(p.get("device_cert_attested", False))
        ttl_h = int(p.get("session_ttl_hours", 24))
        scim = bool(p.get("scim_instant_revoke", False))

        score = 100
        findings: list[str] = []

        if not per_app:
            score -= 35
            findings.append("Policy grants broad CIDR subnet access instead of per-app FQDN/port least privilege")
        if not dev_cert:
            score -= 25
            findings.append("Unmanaged devices permitted without mTLS device certificate attestation")
        if ttl_h > 12:
            score -= 20 if ttl_h > 48 else 10
            findings.append(f"Session TTL ({ttl_h}h) exceeds 12h continuous re-authentication target")
        if not scim:
            score -= 20
            findings.append("IdP SCIM instant revocation disabled (orphaned active sessions on offboarding)")

        score = max(0, min(100, score))
        status = "PASS" if score >= 85 else ("WARN" if score >= 60 else "FAIL")
        if status == "FAIL":
            fail_count += 1
        total_score += score

        rows.append(
            {
                "app_policy_id": pid,
                "provider": prov,
                "per_app_scoped": per_app,
                "device_cert_attested": dev_cert,
                "session_ttl_hours": ttl_h,
                "scim_instant_revoke": scim,
                "score": score,
                "status": status,
                "findings": findings,
            }
        )

    avg_score = round(total_score / len(rows), 1) if rows else 0.0
    return {
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "framework": "CISA ZTMM 2.0 / NIST SP 800-207",
        "policies_audited": len(rows),
        "critical_fail_count": fail_count,
        "overall_score": avg_score,
        "overall_status": "PASS" if avg_score >= 85 and fail_count == 0 else ("WARN" if avg_score >= 60 else "FAIL"),
        "rows": rows,
    }


def render_ztna_iap_md(report: dict[str, Any]) -> str:
    lines = [
        "# ZTNA & Identity-Aware Proxy (IAP) Per-App Authorization Audit",
        f"- **Framework:** {report['framework']}",
        f"- **Overall Score:** {report['overall_score']} / 100 ({report['overall_status']})",
        "",
        "| Policy | Provider | Per-App | Device mTLS | TTL (h) | SCIM Revoke | Score | Status |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['app_policy_id']} | {r['provider']} | {r['per_app_scoped']} | {r['device_cert_attested']} | "
            f"{r['session_ttl_hours']} | {r['scim_instant_revoke']} | {r['score']} | {r['status']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ztna-iap-device-trust/audit")
async def api_audit_ztna_iap(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return JSONResponse(audit_ztna_iap(body.get("policies")))


@router.post("/network/ztna-iap-device-trust/audit.md")
async def ui_audit_ztna_iap_md(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return PlainTextResponse(render_ztna_iap_md(audit_ztna_iap(body.get("policies"))), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
