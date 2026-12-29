"""AWS App Mesh Egress Filter Auditor (sandbox Moto).

Audits App Mesh meshes via appmesh.list_meshes and appmesh.describe_mesh for
meshes whose egress filter is ALLOW_ALL, which permits traffic to any
destination outside the mesh.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("mesh_name", "App Mesh mesh name", "text"),
    ("egress_filter", "Mesh egress filter type", "text"),
    ("egress_restricted", "Whether egress is restricted to DROP_ALL", "bool"),
    ("risk_level", "Overall App Mesh egress filter risk level", "enum"),
    ("findings", "List of App Mesh egress filter findings", "list"),
]


def evaluate_appmesh_egress(meshes: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for mesh in meshes:
        if not isinstance(mesh, dict):
            continue
        name = str(mesh.get("meshName") or mesh.get("mesh_name") or "")
        spec = mesh.get("spec") if isinstance(mesh.get("spec"), dict) else {}
        egress = spec.get("egressFilter") if isinstance(spec.get("egressFilter"), dict) else {}
        kind = str(egress.get("type") or mesh.get("egress_filter") or "ALLOW_ALL").upper()
        restricted = kind == "DROP_ALL"
        findings: list[str] = []
        if not restricted:
            findings.append(f"App Mesh '{name}' egress filter is '{kind}', allowing traffic to destinations outside the mesh")
        rows.append({
            "mesh_name": name,
            "egress_filter": kind,
            "egress_restricted": restricted,
            "risk_level": "pass" if restricted else "medium",
            "findings": findings,
        })
    return {
        "auditor": "fw_enterprise_aws_appmesh_egress_sim",
        "mode": "sandbox",
        "mesh_count": len(rows),
        "unrestricted_egress_count": sum(1 for r in rows if not r["egress_restricted"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_appmesh_egress(appmesh_client: Any) -> dict[str, Any]:
    detailed: list[dict[str, Any]] = []
    for mesh in appmesh_client.list_meshes().get("meshes", []):
        name = mesh.get("meshName")
        spec: dict[str, Any] = {}
        if name:
            spec = appmesh_client.describe_mesh(meshName=name).get("mesh", {}).get("spec", {})
        detailed.append({**mesh, "spec": spec})
    return evaluate_appmesh_egress(detailed)


@router.post("/api/v1/network/aws-appmesh-egress/audit")
async def api_aws_appmesh_egress_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    meshes = payload.get("meshes") if isinstance(payload, dict) and isinstance(payload.get("meshes"), list) else []
    return JSONResponse(evaluate_appmesh_egress(meshes))


@router.get("/network/aws-appmesh-egress/report.md")
async def ui_aws_appmesh_egress_markdown() -> PlainTextResponse:
    sample = evaluate_appmesh_egress([{"meshName": "mesh-drop", "spec": {"egressFilter": {"type": "DROP_ALL"}}}])
    lines = ["# AWS App Mesh Egress Filter Audit (sandbox)", "", "| Mesh | Egress Filter | Restricted | Risk |", "| --- | --- | --- | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['mesh_name']} | {r['egress_filter']} | {r['egress_restricted']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
