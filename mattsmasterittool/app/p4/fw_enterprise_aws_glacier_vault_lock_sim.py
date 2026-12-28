"""FWV244B: AWS S3 Glacier Vault Access Policy & Lock Perimeter Auditor (sandbox-verified).

Audits AWS S3 Glacier vaults for wildcard access policies (``Principal: "*"``)
and missing/unlocked Vault Lock immutability policies.
"""
from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("vaults_audited", "Total Glacier vaults inspected", "int"),
    ("wildcard_policy_vaults", "Vaults with wildcard access policy principal", "int"),
    ("unlocked_vaults", "Vaults without a Locked vault-lock policy", "int"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def audit_glacier_vaults_posture(
    vaults: list[dict[str, Any]],
    region: str = "us-east-1",
    verification_tier: str = "sandbox",
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    wc_vaults = 0
    unlocked = 0

    for v in vaults:
        vname = str(v.get("VaultName") or "unnamed-vault")
        raw_pol = v.get("AccessPolicy")
        if raw_pol:
            doc = json.loads(raw_pol) if isinstance(raw_pol, str) else raw_pol
            if isinstance(doc, dict):
                stmts = doc.get("Statement") or []
                if isinstance(stmts, dict):
                    stmts = [stmts]
                for st in stmts:
                    if not isinstance(st, dict) or str(st.get("Effect") or "").lower() != "allow":
                        continue
                    princ = st.get("Principal")
                    if princ == "*" or (isinstance(princ, dict) and princ.get("AWS") == "*"):
                        wc_vaults += 1
                        findings.append({
                            "resource": vname,
                            "code": "GLACIER_WILDCARD_ACCESS_POLICY",
                            "severity": "critical",
                            "detail": f"Glacier vault {vname} access policy allows wildcard principal '*'.",
                            "remediation": "Restrict Glacier vault access policy principals to explicit IAM roles.",
                        })
                        break
        if str(v.get("LockState") or "").lower() != "locked":
            unlocked += 1
            findings.append({
                "resource": vname,
                "code": "GLACIER_VAULT_UNLOCKED",
                "severity": "high",
                "detail": f"Glacier vault {vname} does not have a Locked Vault Lock policy.",
                "remediation": "Complete a Glacier Vault Lock policy for WORM compliance retention.",
            })

    if wc_vaults > 0:
        sev = "critical"
    elif unlocked > 0:
        sev = "high"
    else:
        sev = "pass"

    return {
        "schema": "mmit.fw.aws_glacier_vault_lock.v1",
        "verification_tier": verification_tier,
        "region": region,
        "vaults_audited": len(vaults),
        "wildcard_policy_vaults": wc_vaults,
        "unlocked_vaults": unlocked,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def collect_glacier_from_boto3(glacier_client: Any, region: str = "us-east-1") -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for v in glacier_client.list_vaults().get("VaultList", []):
        item = dict(v)
        vname = v["VaultName"]
        try:
            pol = glacier_client.get_vault_access_policy(vaultName=vname)
            if pol.get("policy", {}).get("Policy"):
                item["AccessPolicy"] = pol["policy"]["Policy"]
        except Exception:
            pass
        try:
            lk = glacier_client.get_vault_lock(vaultName=vname)
            item["LockState"] = lk.get("State", "")
        except Exception:
            item["LockState"] = ""
        rows.append(item)
    return audit_glacier_vaults_posture(rows, region=region, verification_tier="sandbox")


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# AWS S3 Glacier Vault Perimeter Audit ({report['region']})",
        "",
        f"- **Verification Tier:** {report['verification_tier']}",
        f"- **Severity:** {report['severity']}",
        f"- **Vaults Audited:** {report['vaults_audited']}",
        f"- **Wildcard Policy:** {report['wildcard_policy_vaults']} | **Unlocked:** {report['unlocked_vaults']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean Glacier vault posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}** ({f['resource']}): {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-glacier-vault-lock/audit")
async def api_audit_glacier_perimeter(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    vs = payload.get("vaults") if isinstance(payload.get("vaults"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return JSONResponse(audit_glacier_vaults_posture(vs, region=region))


@router.post("/network/aws-glacier-vault-lock/audit.md")
async def ui_audit_glacier_perimeter_md(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    vs = payload.get("vaults") if isinstance(payload.get("vaults"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return PlainTextResponse(render_markdown(audit_glacier_vaults_posture(vs, region=region)), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
