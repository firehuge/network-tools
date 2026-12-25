"""Software Supply-Chain & Artifact Registry Egress Firewall Auditor.

Evaluates build and production VPC egress controls for internal-proxy-only
package pulls (blocking direct public PyPI/npm/DockerHub), signed artifact
gates, TLS 1.3 private registry endpoints, blocked paste/tunnel egress, and
immutable pull-audit logging.
Aligned with NIST SSDF SP 800-218, SLSA Level 3, and EO 14028.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_ARTIFACT_EGRESS = [
    ("registry_zone", "Artifact registry or build VPC zone name", "text"),
    ("registry_platform", "Registry (Artifactory, Harbor, ECR/ACR, Nexus)", "text"),
    ("internal_proxy_only", "Direct public PyPI/npm/DockerHub blocked; internal proxy only", "bool"),
    ("signed_artifact_gate", "Cosign/Notary signature and SBOM gate enforced before pull", "bool"),
    ("tls13_private_endpoint", "Registry reachable only over TLS 1.3 private VPC endpoint", "bool"),
    ("paste_tunnel_egress_blocked", "Paste sites, raw-code hosts and reverse tunnels blocked", "bool"),
    ("immutable_pull_audit_log", "All artifact pulls and publishes logged immutably to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified software supply-chain egress findings", "text"),
]

_DEMO_REGISTRIES = [
    {
        "registry_zone": "prod-harbor-artifactory-vpc",
        "registry_platform": "JFrog Artifactory + Harbor",
        "internal_proxy_only": True,
        "signed_artifact_gate": True,
        "tls13_private_endpoint": True,
        "paste_tunnel_egress_blocked": True,
        "immutable_pull_audit_log": True,
    },
    {
        "registry_zone": "dev-unfiltered-build-subnet",
        "registry_platform": "Direct Public Registries",
        "internal_proxy_only": False,
        "signed_artifact_gate": False,
        "tls13_private_endpoint": False,
        "paste_tunnel_egress_blocked": False,
        "immutable_pull_audit_log": False,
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


def audit_artifact_registry_egress(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_REGISTRIES
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("internal_proxy_only", False):
            risk += 25
            notes.append("Direct egress to public PyPI/npm/DockerHub allowed (dependency confusion risk)")
        if not item.get("signed_artifact_gate", False):
            risk += 25
            notes.append("Unsigned container images or packages can be pulled without Cosign/SBOM gate")
        if not item.get("tls13_private_endpoint", False):
            risk += 15
            notes.append("Artifact registry lacks TLS 1.3 private VPC endpoint")
        if not item.get("paste_tunnel_egress_blocked", False):
            risk += 20
            notes.append("Build egress allows paste sites and reverse-tunnel domains")
        if not item.get("immutable_pull_audit_log", False):
            risk += 15
            notes.append("Registry pull/publish audit events not forwarded to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "registry_zone": str(item.get("registry_zone", "unknown")),
            "registry_platform": str(item.get("registry_platform", "unknown")),
            "internal_proxy_only": bool(item.get("internal_proxy_only", False)),
            "signed_artifact_gate": bool(item.get("signed_artifact_gate", False)),
            "tls13_private_endpoint": bool(item.get("tls13_private_endpoint", False)),
            "paste_tunnel_egress_blocked": bool(item.get("paste_tunnel_egress_blocked", False)),
            "immutable_pull_audit_log": bool(item.get("immutable_pull_audit_log", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_supply_chain_artifact_registry_egress_auditor",
        "standards": ["NIST SSDF SP 800-218", "SLSA Level 3", "EO 14028"],
        "total_zones": len(results),
        "critical_zones": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Software Supply-Chain & Artifact Registry Egress Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Registry Zones Audited:** {report['total_zones']} ({report['critical_zones']} critical)",
        "",
        "| Zone | Platform | Proxy Only | Signed Gate | Private TLS1.3 | Block Tunnels | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['registry_zone']} | {r['registry_platform']} | "
            f"{'Yes' if r['internal_proxy_only'] else 'No'} | "
            f"{'Yes' if r['signed_artifact_gate'] else 'No'} | "
            f"{'Yes' if r['tls13_private_endpoint'] else 'No'} | "
            f"{'Yes' if r['paste_tunnel_egress_blocked'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/artifact-registry-supply-chain-egress/audit")
async def api_audit_artifact_egress(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_artifact_registry_egress(body.get("items"))


@router.post("/network/artifact-registry-supply-chain-egress.md", response_class=PlainTextResponse)
async def md_audit_artifact_egress(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_artifact_registry_egress(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
