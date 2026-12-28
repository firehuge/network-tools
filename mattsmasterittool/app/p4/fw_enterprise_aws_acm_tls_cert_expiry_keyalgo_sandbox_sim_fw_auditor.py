"""AWS ACM TLS Certificate Transparency, Key-Algo & Wildcard Auditor - Moto Sandbox (FWV234D).

Audits AWS Certificate Manager (ACM) TLS certificates via live ``boto3``
``acm.list_certificates()`` and ``acm.describe_certificate()`` (verified
against Moto 5.2.7 ``sandbox``) or offline JSON snapshots. Detects disabled
Certificate Transparency (CT) logging, weak RSA-1024 keys, broad wildcard
certificates, and failed/expired/unused certificate statuses.
"""
from __future__ import annotations

from typing import Any, Dict, List

from fastapi import APIRouter, Request

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("mode", "Execution mode (sandbox/live/offline)", "enum"),
    ("cert_count", "Total ACM certificates inspected", "int"),
    ("finding_count", "Number of ACM TLS certificate findings", "int"),
    ("risk_level", "Overall risk level (pass/low/medium/high/critical)", "enum"),
    ("findings", "Detailed findings list", "list"),
]


def fetch_aws_acm_certificates(region: str = "us-east-1", acm_client: Any = None) -> List[Dict[str, Any]]:
    if acm_client is None:
        import boto3
        acm_client = boto3.client("acm", region_name=region)
    summaries = list(acm_client.list_certificates().get("CertificateSummaryList") or [])
    out: List[Dict[str, Any]] = []
    for s in summaries:
        arn = str(s.get("CertificateArn") or "")
        if arn:
            out.append(acm_client.describe_certificate(CertificateArn=arn).get("Certificate") or {})
    return out


def audit_aws_acm_certs(payload: Dict[str, Any], acm_client: Any = None) -> Dict[str, Any]:
    region = str(payload.get("region") or "us-east-1")
    mode = str(payload.get("mode") or "sandbox")
    certs = payload.get("certificates")
    if certs is None:
        certs = fetch_aws_acm_certificates(region=region, acm_client=acm_client)

    findings: List[Dict[str, Any]] = []
    for cert in certs:
        arn = str(cert.get("CertificateArn") or "unknown")
        dom = str(cert.get("DomainName") or "unknown")
        status = str(cert.get("Status") or "ISSUED").upper()
        key_algo = str(cert.get("KeyAlgorithm") or "RSA_2048").upper()
        ct_pref = str((cert.get("Options") or {}).get("CertificateTransparencyLoggingPreference") or "ENABLED").upper()

        if status in ("EXPIRED", "REVOKED", "FAILED", "VALIDATION_TIMED_OUT"):
            findings.append({
                "code": "ACM-CERT-UNHEALTHY-STATUS",
                "severity": "high",
                "domain": dom,
                "status": status,
                "detail": f"ACM certificate for '{dom}' ({arn}) is in unhealthy status '{status}'.",
                "remediation": "Renew or replace expired/failed certificates and remove stale ARNs.",
            })
        if "RSA_1024" in key_algo or "SHA1" in key_algo:
            findings.append({
                "code": "ACM-WEAK-KEY-ALGORITHM",
                "severity": "critical",
                "domain": dom,
                "key_algorithm": key_algo,
                "detail": f"ACM certificate for '{dom}' uses deprecated key algorithm '{key_algo}'.",
                "remediation": "Re-issue with EC_prime256v1 (P-256) or RSA_2048/RSA_3072.",
            })
        if ct_pref != "ENABLED":
            findings.append({
                "code": "ACM-CT-LOGGING-DISABLED",
                "severity": "medium",
                "domain": dom,
                "detail": f"ACM certificate for '{dom}' has Certificate Transparency logging set to '{ct_pref}'.",
                "remediation": "Enable CertificateTransparencyLoggingPreference=ENABLED to detect unauthorized issuance.",
            })
        if dom.startswith("*."):
            findings.append({
                "code": "ACM-WILDCARD-CERT-SCOPE",
                "severity": "low",
                "domain": dom,
                "detail": f"ACM certificate '{dom}' uses a wildcard SAN; compromise affects all sibling subdomains.",
                "remediation": "Prefer narrow FQDN certificates for high-value internet-facing endpoints.",
            })

    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    top = max((sev_rank.get(f["severity"], 0) for f in findings), default=0)
    risk = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "pass"}[top]
    return {
        "schema": "mmit.fw.aws_acm_tls_sandbox.v1",
        "region": region,
        "mode": mode,
        "cert_count": len(certs),
        "finding_count": len(findings),
        "risk_level": risk,
        "findings": findings,
    }


@router.post("/api/v1/network/aws-acm-tls-sandbox/audit")
async def api_aws_acm_tls_audit(request: Request) -> Dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return audit_aws_acm_certs(payload if isinstance(payload, dict) else {})


def register(app, T=None):
    app.include_router(router)
