"""Enterprise Secrets Vault & KMS Network Perimeter Auditor.

Evaluates HashiCorp Vault, CyberArk Conjur, and Cloud KMS network perimeters
for zero public exposure, mandatory TLS 1.3/mTLS on API and replication ports,
PrivateLink workload access, private auto-unseal KMS endpoints, and SIEM audit
streaming.
Aligned with NIST SP 800-53 SC-12, CISA Zero Trust, and CIS Cloud Benchmarks.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_VAULT_NET = [
    ("vault_cluster", "Secrets vault or KMS cluster name", "text"),
    ("platform", "Secrets platform (HashiCorp Vault, Conjur, Cloud KMS)", "text"),
    ("private_no_public_ip", "Zero public IP exposure; reachable only via private VPC/LAN", "bool"),
    ("mtls_tls13_enforced", "TLS 1.3 and mTLS enforced on API and Raft/cluster ports", "bool"),
    ("privatelink_per_vpc", "Workload VPCs consume secrets via scoped PrivateLink endpoints", "bool"),
    ("private_autounseal_kms", "Auto-unseal KMS traffic traverses private endpoint only", "bool"),
    ("audit_stream_to_siem", "Immutable Vault audit device streams every lease/read to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified secrets-vault perimeter findings", "text"),
]

_DEMO_VAULTS = [
    {
        "vault_cluster": "prod-hcp-vault-enterprise",
        "platform": "HashiCorp Vault Enterprise",
        "private_no_public_ip": True,
        "mtls_tls13_enforced": True,
        "privatelink_per_vpc": True,
        "private_autounseal_kms": True,
        "audit_stream_to_siem": True,
    },
    {
        "vault_cluster": "dev-shared-vault-exposed",
        "platform": "Self-Hosted Vault OSS",
        "private_no_public_ip": False,
        "mtls_tls13_enforced": False,
        "privatelink_per_vpc": False,
        "private_autounseal_kms": False,
        "audit_stream_to_siem": False,
    },
]


def _grade(score: int) -> str:
    if score <= 10:
        return "A"
    if score <= 25:
        return "B"
    if score <= 45:
        return "C"
    if score <= 70:
        return "D"
    return "F"


def audit_secrets_vault_perimeter(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_VAULTS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("private_no_public_ip", False):
            risk += 30
            notes.append("Secrets vault API has public internet exposure")
        if not item.get("mtls_tls13_enforced", False):
            risk += 25
            notes.append("Missing TLS 1.3 or mTLS on Vault API/replication ports")
        if not item.get("privatelink_per_vpc", False):
            risk += 15
            notes.append("Workloads access secrets over flat peering instead of scoped PrivateLink")
        if not item.get("private_autounseal_kms", False):
            risk += 15
            notes.append("Auto-unseal KMS traverses public cloud endpoint")
        if not item.get("audit_stream_to_siem", False):
            risk += 15
            notes.append("Vault secret-access audit log not streamed to immutable SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "vault_cluster": str(item.get("vault_cluster", "unknown")),
            "platform": str(item.get("platform", "unknown")),
            "private_no_public_ip": bool(item.get("private_no_public_ip", False)),
            "mtls_tls13_enforced": bool(item.get("mtls_tls13_enforced", False)),
            "privatelink_per_vpc": bool(item.get("privatelink_per_vpc", False)),
            "private_autounseal_kms": bool(item.get("private_autounseal_kms", False)),
            "audit_stream_to_siem": bool(item.get("audit_stream_to_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_secrets_vault_kms_network_perimeter_auditor",
        "standards": ["NIST SP 800-53 SC-12", "CISA Zero Trust", "CIS Cloud Benchmarks"],
        "total_clusters": len(results),
        "critical_clusters": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Secrets Vault & KMS Network Perimeter Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Clusters Audited:** {report['total_clusters']} ({report['critical_clusters']} critical)",
        "",
        "| Cluster | Platform | Private Only | mTLS/TLS1.3 | PrivateLink | SIEM Audit | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['vault_cluster']} | {r['platform']} | "
            f"{'Yes' if r['private_no_public_ip'] else 'No'} | "
            f"{'Yes' if r['mtls_tls13_enforced'] else 'No'} | "
            f"{'Yes' if r['privatelink_per_vpc'] else 'No'} | "
            f"{'Yes' if r['audit_stream_to_siem'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/secrets-vault-kms-perimeter/audit")
async def api_audit_vault_net(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_secrets_vault_perimeter(body.get("items"))


@router.post("/network/secrets-vault-kms-perimeter.md", response_class=PlainTextResponse)
async def md_audit_vault_net(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_secrets_vault_perimeter(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
