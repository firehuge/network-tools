"""FWV249B: AWS SES Identity DKIM Signing & Verification Auditor (sandbox-verified).

Audits AWS SES verified identities for disabled DKIM signing
(``DkimEnabled == False``) or unverified DKIM status
(``DkimVerificationStatus != "Success"``).
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("identities_audited", "Total SES identities inspected", "int"),
    ("dkim_disabled_identities", "SES identities with DkimEnabled=False", "int"),
    ("dkim_unverified_identities", "SES identities with DkimVerificationStatus != Success", "int"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def audit_ses_dkim_posture(
    dkim_attrs: dict[str, dict[str, Any]],
    region: str = "us-east-1",
    verification_tier: str = "sandbox",
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    disabled = 0
    unverified = 0

    for ident, attr in sorted(dkim_attrs.items()):
        if not isinstance(attr, dict):
            continue
        if not bool(attr.get("DkimEnabled")):
            disabled += 1
            findings.append({
                "resource": ident,
                "code": "SES_DKIM_DISABLED",
                "severity": "high",
                "detail": f"SES identity {ident} has DKIM signing disabled.",
                "remediation": "Enable Easy DKIM (RSA 2048-bit) on every SES sending domain.",
            })
        if str(attr.get("DkimVerificationStatus") or "Pending").lower() != "success":
            unverified += 1
            findings.append({
                "resource": ident,
                "code": "SES_DKIM_UNVERIFIED",
                "severity": "medium",
                "detail": f"SES identity {ident} DKIM status is {attr.get('DkimVerificationStatus', 'Pending')}.",
                "remediation": "Publish all SES DKIM CNAME records in DNS and confirm Success status.",
            })

    if disabled > 0:
        sev = "high"
    elif unverified > 0:
        sev = "medium"
    else:
        sev = "pass"

    return {
        "schema": "mmit.fw.aws_ses_dkim_perimeter.v1",
        "verification_tier": verification_tier,
        "region": region,
        "identities_audited": len(dkim_attrs),
        "dkim_disabled_identities": disabled,
        "dkim_unverified_identities": unverified,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def collect_ses_from_boto3(ses_client: Any, region: str = "us-east-1") -> dict[str, Any]:
    idents = ses_client.list_identities().get("Identities", [])
    raw_attrs = ses_client.get_identity_dkim_attributes(Identities=idents).get("DkimAttributes", {}) if idents else {}
    attrs = {
        ident: raw_attrs.get(ident, {"DkimEnabled": False, "DkimVerificationStatus": "NotStarted"})
        for ident in idents
    }
    return audit_ses_dkim_posture(attrs, region=region, verification_tier="sandbox")


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# AWS SES DKIM Perimeter Audit ({report['region']})",
        "",
        f"- **Verification Tier:** {report['verification_tier']}",
        f"- **Severity:** {report['severity']}",
        f"- **Identities Audited:** {report['identities_audited']} | **DKIM Disabled:** {report['dkim_disabled_identities']} | **Unverified:** {report['dkim_unverified_identities']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean SES DKIM posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}** ({f['resource']}): {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-ses-dkim-perimeter/audit")
async def api_audit_ses_dkim(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    attrs = payload.get("dkim_attributes") if isinstance(payload.get("dkim_attributes"), dict) else {}
    region = str(payload.get("region") or "us-east-1")
    return JSONResponse(audit_ses_dkim_posture(attrs, region=region))


@router.post("/network/aws-ses-dkim-perimeter/audit.md")
async def ui_audit_ses_dkim_md(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    attrs = payload.get("dkim_attributes") if isinstance(payload.get("dkim_attributes"), dict) else {}
    region = str(payload.get("region") or "us-east-1")
    return PlainTextResponse(render_markdown(audit_ses_dkim_posture(attrs, region=region)), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
