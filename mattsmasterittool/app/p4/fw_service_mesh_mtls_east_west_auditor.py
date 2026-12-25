"""Service Mesh (Istio/Linkerd/Cilium) Strict mTLS & SPIFFE East-West Auditor.

Audits microservice mesh control planes against NIST SP 800-204B for:
- Strict mTLS enforcement (no plaintext/permissive fallback)
- Short-lived SPIFFE/SVID workload certificate rotation (<= 24 hours)
- Default-deny L7 AuthorizationPolicy enforcement
- Centralized egress gateway mediation for outbound mesh calls.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_SERVICE_MESH_MTLS = [
    ("meshes_evaluated", "Total service-mesh clusters/namespaces audited", "int"),
    ("mesh_mtls_score", "NIST SP 800-204B service-mesh east-west score (0-100)", "int"),
    ("permissive_mtls_meshes", "Meshes allowing permissive/plaintext mTLS fallback", "int"),
    ("stale_svid_rotation", "Meshes with SPIFFE/SVID cert lifetimes > 24 hours", "int"),
    ("missing_l7_default_deny", "Meshes without L7 default-deny AuthorizationPolicy", "int"),
    ("nist_800_204b_ready", "True when score >= 85 and zero permissive-mTLS criticals", "bool"),
]


def audit_service_mesh_mtls(meshes: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = list(meshes or [])
    findings: list[dict[str, Any]] = []
    perm = 0
    stale_svid = 0
    no_l7 = 0
    penalties = 0

    for m in items:
        name = str(m.get("name", "unnamed-mesh"))
        strict = bool(m.get("strict_mtls_enforced", False))
        rot_hrs = int(m.get("spiffe_id_rotation_hours", 72))
        l7_deny = bool(m.get("l7_authz_default_deny", False))
        egress_gw = bool(m.get("egress_gateway_enforced", False))
        no_perm = bool(m.get("permissive_fallback_disabled", False))

        issues: list[str] = []
        sev = "low"

        if not strict or not no_perm:
            perm += 1
            penalties += 35
            sev = "critical"
            issues.append("Strict mTLS not enforced or permissive plaintext fallback allowed")
        if not l7_deny:
            no_l7 += 1
            penalties += 25
            if sev != "critical":
                sev = "high"
            issues.append("L7 default-deny AuthorizationPolicy missing (NIST SP 800-204B)")
        if rot_hrs > 24:
            stale_svid += 1
            penalties += 15
            if sev == "low":
                sev = "medium"
            issues.append(f"SPIFFE/SVID workload cert rotation ({rot_hrs}h) exceeds 24h target")
        if not egress_gw:
            penalties += 15
            if sev == "low":
                sev = "medium"
            issues.append("Mesh outbound traffic bypasses centralized egress gateway")

        if issues:
            findings.append({"mesh": name, "severity": sev, "issues": issues})

    score = max(0, 100 - min(100, penalties)) if items else 100
    return {
        "meshes_evaluated": len(items),
        "mesh_mtls_score": score,
        "permissive_mtls_meshes": perm,
        "stale_svid_rotation": stale_svid,
        "missing_l7_default_deny": no_l7,
        "nist_800_204b_ready": score >= 85 and perm == 0,
        "findings": findings,
    }


def render_service_mesh_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Service Mesh Strict mTLS & SPIFFE East-West Audit (NIST SP 800-204B)",
        f"- **Meshes Audited:** `{res['meshes_evaluated']}` | **Score:** `{res['mesh_mtls_score']}/100` (800-204B Ready: `{res['nist_800_204b_ready']}`)",
        f"- **Permissive mTLS:** `{res['permissive_mtls_meshes']}` | **Missing L7 Deny:** `{res['missing_l7_default_deny']}` | **SVID >24h:** `{res['stale_svid_rotation']}`",
        "",
    ]
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] `{f['mesh']}`**: {'; '.join(f['issues'])}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/service-mesh-mtls-east-west/audit")
async def api_audit_service_mesh(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_service_mesh_mtls(body.get("meshes"))
    return JSONResponse(res)


@router.post("/network/service-mesh-mtls-east-west/audit.md")
async def ui_audit_service_mesh_md(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_service_mesh_mtls(body.get("meshes"))
    return PlainTextResponse(render_service_mesh_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
