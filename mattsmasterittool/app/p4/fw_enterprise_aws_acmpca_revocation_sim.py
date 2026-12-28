"""FWV248D: AWS Private CA (ACM-PCA) Revocation & Key-Algorithm Auditor (sandbox-verified).

Audits AWS Private Certificate Authorities (ACM-PCA) for disabled CRL/OCSP
revocation configuration and weak/legacy key algorithms.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

_STRONG_ALGS = {"RSA_2048", "RSA_3072", "RSA_4096", "EC_prime256v1", "EC_secp384r1", "EC_secp521r1"}

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("cas_audited", "Total ACM Private CAs inspected", "int"),
    ("no_revocation_cas", "Private CAs with neither CRL nor OCSP enabled", "int"),
    ("weak_key_cas", "Private CAs using non-approved key algorithms", "int"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def audit_acmpca_posture(
    cas: list[dict[str, Any]],
    region: str = "us-east-1",
    verification_tier: str = "sandbox",
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    no_rev = 0
    weak_key = 0

    for ca in cas:
        arn = str(ca.get("Arn") or "unnamed-ca")
        rev = ca.get("RevocationConfiguration") if isinstance(ca.get("RevocationConfiguration"), dict) else {}
        crl_en = bool((rev.get("CrlConfiguration") or {}).get("Enabled"))
        ocsp_en = bool((rev.get("OcspConfiguration") or {}).get("Enabled"))
        if not crl_en and not ocsp_en:
            no_rev += 1
            findings.append({
                "resource": arn,
                "code": "ACMPCA_REVOCATION_DISABLED",
                "severity": "high",
                "detail": f"Private CA {arn} has neither CRL nor OCSP revocation enabled.",
                "remediation": "Enable CRL or OCSP revocation on ACM Private CAs so compromised certs can be revoked.",
            })
        cfg = ca.get("CertificateAuthorityConfiguration") if isinstance(ca.get("CertificateAuthorityConfiguration"), dict) else {}
        alg = str(cfg.get("KeyAlgorithm") or "UNKNOWN")
        if alg not in _STRONG_ALGS:
            weak_key += 1
            findings.append({
                "resource": arn,
                "code": "ACMPCA_WEAK_KEY_ALGORITHM",
                "severity": "high",
                "detail": f"Private CA {arn} uses non-approved key algorithm {alg}.",
                "remediation": "Provision Private CAs with RSA_2048+, EC_prime256v1, or EC_secp384r1.",
            })

    sev = "high" if (no_rev > 0 or weak_key > 0) else "pass"
    return {
        "schema": "mmit.fw.aws_acmpca_revocation.v1",
        "verification_tier": verification_tier,
        "region": region,
        "cas_audited": len(cas),
        "no_revocation_cas": no_rev,
        "weak_key_cas": weak_key,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def collect_acmpca_from_boto3(pca_client: Any, region: str = "us-east-1") -> dict[str, Any]:
    cas = pca_client.list_certificate_authorities().get("CertificateAuthorities", [])
    return audit_acmpca_posture(cas, region=region, verification_tier="sandbox")


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# AWS Private CA (ACM-PCA) Revocation Audit ({report['region']})",
        "",
        f"- **Verification Tier:** {report['verification_tier']}",
        f"- **Severity:** {report['severity']}",
        f"- **CAs Audited:** {report['cas_audited']} | **No Revocation:** {report['no_revocation_cas']} | **Weak Key:** {report['weak_key_cas']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean ACM-PCA posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}** ({f['resource']}): {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-acmpca-revocation/audit")
async def api_audit_acmpca(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    cas = payload.get("cas") if isinstance(payload.get("cas"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return JSONResponse(audit_acmpca_posture(cas, region=region))


@router.post("/network/aws-acmpca-revocation/audit.md")
async def ui_audit_acmpca_md(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    cas = payload.get("cas") if isinstance(payload.get("cas"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return PlainTextResponse(render_markdown(audit_acmpca_posture(cas, region=region)), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
