"""FWV246B: AWS Athena WorkGroup Enforcement & Result-Encryption Auditor (sandbox-verified).

Audits AWS Athena WorkGroups for disabled ``EnforceWorkGroupConfiguration`` and
missing ``ResultConfiguration.EncryptionConfiguration``.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("workgroups_audited", "Total Athena workgroups inspected", "int"),
    ("unenforced_workgroups", "Workgroups with EnforceWorkGroupConfiguration=False", "int"),
    ("unencrypted_workgroups", "Workgroups missing ResultConfiguration EncryptionConfiguration", "int"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def audit_athena_workgroups_posture(
    workgroups: list[dict[str, Any]],
    region: str = "us-east-1",
    verification_tier: str = "sandbox",
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    unenforced = 0
    unencrypted = 0

    for wg in workgroups:
        wname = str(wg.get("Name") or "unnamed-wg")
        cfg = wg.get("Configuration") if isinstance(wg.get("Configuration"), dict) else {}
        if not bool(cfg.get("EnforceWorkGroupConfiguration")):
            unenforced += 1
            findings.append({
                "resource": wname,
                "code": "ATHENA_WORKGROUP_NOT_ENFORCED",
                "severity": "high",
                "detail": f"Athena workgroup {wname} does not enforce workgroup configuration over client overrides.",
                "remediation": "Enable EnforceWorkGroupConfiguration=True on all Athena workgroups.",
            })
        rc = cfg.get("ResultConfiguration") if isinstance(cfg.get("ResultConfiguration"), dict) else {}
        enc = rc.get("EncryptionConfiguration") if isinstance(rc.get("EncryptionConfiguration"), dict) else {}
        if not str(enc.get("EncryptionOption") or "").strip():
            unencrypted += 1
            findings.append({
                "resource": wname,
                "code": "ATHENA_RESULTS_UNENCRYPTED",
                "severity": "high",
                "detail": f"Athena workgroup {wname} has no query result encryption configured.",
                "remediation": "Configure SSE_KMS or CSE_KMS EncryptionConfiguration on Athena workgroups.",
            })

    sev = "high" if (unenforced > 0 or unencrypted > 0) else "pass"
    return {
        "schema": "mmit.fw.aws_athena_workgroup_perimeter.v1",
        "verification_tier": verification_tier,
        "region": region,
        "workgroups_audited": len(workgroups),
        "unenforced_workgroups": unenforced,
        "unencrypted_workgroups": unencrypted,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def collect_athena_from_boto3(ath_client: Any, region: str = "us-east-1") -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for item in ath_client.list_work_groups().get("WorkGroups", []):
        rows.append(ath_client.get_work_group(WorkGroup=item["Name"])["WorkGroup"])
    return audit_athena_workgroups_posture(rows, region=region, verification_tier="sandbox")


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# AWS Athena WorkGroup Perimeter Audit ({report['region']})",
        "",
        f"- **Verification Tier:** {report['verification_tier']}",
        f"- **Severity:** {report['severity']}",
        f"- **WorkGroups Audited:** {report['workgroups_audited']}",
        f"- **Unenforced:** {report['unenforced_workgroups']} | **Unencrypted:** {report['unencrypted_workgroups']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean Athena workgroup posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}** ({f['resource']}): {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-athena-workgroup-perimeter/audit")
async def api_audit_athena_perimeter(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    wgs = payload.get("workgroups") if isinstance(payload.get("workgroups"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return JSONResponse(audit_athena_workgroups_posture(wgs, region=region))


@router.post("/network/aws-athena-workgroup-perimeter/audit.md")
async def ui_audit_athena_perimeter_md(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    wgs = payload.get("workgroups") if isinstance(payload.get("workgroups"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return PlainTextResponse(render_markdown(audit_athena_workgroups_posture(wgs, region=region)), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
