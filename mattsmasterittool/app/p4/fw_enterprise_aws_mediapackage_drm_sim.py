"""AWS Elemental MediaPackage Origin Endpoint DRM Encryption Auditor (sandbox Moto).

Audits MediaPackage origin endpoints via mediapackage.list_origin_endpoints for
endpoints whose HLS, DASH, MSS or CMAF package has no DRM encryption configured.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

PACKAGE_KEYS = ("HlsPackage", "DashPackage", "MssPackage", "CmafPackage")

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("endpoint_id", "MediaPackage origin endpoint ID", "text"),
    ("channel_id", "MediaPackage channel ID", "text"),
    ("package_types", "Package types configured on the endpoint", "text"),
    ("drm_encrypted", "Whether at least one package has DRM encryption", "bool"),
    ("risk_level", "Overall MediaPackage endpoint encryption risk level", "enum"),
    ("findings", "List of MediaPackage endpoint encryption findings", "list"),
]


def evaluate_mediapackage_endpoints(endpoints: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for ep in endpoints:
        if not isinstance(ep, dict):
            continue
        eid = str(ep.get("Id") or ep.get("endpoint_id") or "")
        chan = str(ep.get("ChannelId") or "")
        present: list[str] = []
        drm = False
        for key in PACKAGE_KEYS:
            pkg = ep.get(key)
            if isinstance(pkg, dict):
                present.append(key.replace("Package", ""))
                if isinstance(pkg.get("Encryption"), dict) and pkg.get("Encryption"):
                    drm = True

        findings: list[str] = []
        if not drm:
            findings.append(f"MediaPackage origin endpoint '{eid}' has no DRM encryption on its package")

        rows.append({
            "endpoint_id": eid,
            "channel_id": chan,
            "package_types": ",".join(present),
            "drm_encrypted": drm,
            "risk_level": "pass" if drm else "medium",
            "findings": findings,
        })

    return {
        "auditor": "fw_enterprise_aws_mediapackage_drm_sim",
        "mode": "sandbox",
        "endpoint_count": len(rows),
        "unencrypted_count": sum(1 for r in rows if not r["drm_encrypted"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_mediapackage_endpoints(mediapackage_client: Any) -> dict[str, Any]:
    endpoints: list[dict[str, Any]] = []
    token: str | None = None
    while True:
        kwargs = {"NextToken": token} if token else {}
        page = mediapackage_client.list_origin_endpoints(**kwargs)
        endpoints.extend(page.get("OriginEndpoints", []))
        token = page.get("NextToken")
        if not token:
            break
    return evaluate_mediapackage_endpoints(endpoints)


@router.post("/api/v1/network/aws-mediapackage-drm/audit")
async def api_aws_mediapackage_drm_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    endpoints = payload.get("endpoints") if isinstance(payload, dict) and isinstance(payload.get("endpoints"), list) else []
    return JSONResponse(evaluate_mediapackage_endpoints(endpoints))


@router.get("/network/aws-mediapackage-drm/report.md")
async def ui_aws_mediapackage_drm_markdown() -> PlainTextResponse:
    sample = evaluate_mediapackage_endpoints([
        {"Id": "ep-drm", "ChannelId": "chan1", "HlsPackage": {"Encryption": {"SpekeKeyProvider": {"ResourceId": "r1"}}}}
    ])
    lines = ["# AWS MediaPackage DRM Audit (sandbox)", "", "| Endpoint | Channel | Packages | DRM | Risk |", "| --- | --- | --- | --- | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['endpoint_id']} | {r['channel_id']} | {r['package_types']} | {r['drm_encrypted']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
