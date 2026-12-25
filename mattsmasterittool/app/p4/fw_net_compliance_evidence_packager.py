"""FedRAMP / CMMC 2.0 / PCI-DSS 4.0 Network Auditor Evidence Packager.

Synthesizes a tamper-evident SHA-256-fingerprinted auditor evidence manifest
combining the 100-domain Enterprise Network Posture Index, CISA ZTMM 2.0
maturity stage, and executive readiness summary for external assessors
(3PAO / C3PAO / QSA).
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_EVIDENCE_PACKAGER = [
    ("device_name", "Target firewall or network device identifier", "text"),
    ("framework", "Target audit framework (FedRAMP-High / CMMC-2.0-L2 / PCI-DSS-4.0)", "text"),
    ("domains_attested", "Total network posture domains attested in evidence bundle", "int"),
    ("overall_score", "Overall 100-domain network posture score (0-100)", "int"),
    ("ztmm_stage", "CISA ZTMM 2.0 Network Pillar maturity stage", "text"),
    ("manifest_sha256", "Deterministic SHA-256 fingerprint of the evidence manifest", "text"),
]


def generate_network_evidence_package(
    config_text: str,
    device_name: str = "edge-fw-01",
    framework: str = "FedRAMP-High",
    vendor: str = "auto",
) -> dict[str, Any]:
    from .fw_enterprise_posture_v2 import build_enterprise_network_posture
    from .fw_zero_trust_segmentation_maturity import assess_ztmm_network_maturity

    posture = build_enterprise_network_posture(config_text or "", vendor=vendor)
    ztmm = assess_ztmm_network_maturity(config_text or "", vendor=vendor)

    core_payload = {
        "device_name": device_name or "edge-fw-01",
        "framework": framework or "FedRAMP-High",
        "domains_attested": int(posture.get("domains_evaluated", 100)),
        "overall_score": int(posture.get("overall_score", 0)),
        "overall_grade": str(posture.get("overall_grade", "F")),
        "ready_domains": int(posture.get("ready_domains", 0)),
        "at_risk_domains": int(posture.get("at_risk_domains", 0)),
        "ztmm_stage": str(ztmm.get("overall_stage", "Traditional")),
        "ztmm_score": int(ztmm.get("overall_score", 0)),
        "config_sha256": hashlib.sha256((config_text or "").encode("utf-8")).hexdigest(),
    }
    digest = hashlib.sha256(
        json.dumps(core_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    return {
        **core_payload,
        "manifest_sha256": digest,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "top_gaps": list(posture.get("top_recommendations", []))[:10],
        "ztmm_sub_pillars": ztmm.get("sub_pillars", []),
    }


def render_evidence_package_markdown(pkg: dict[str, Any]) -> str:
    lines = [
        f"# Network Compliance Evidence Package — `{pkg['device_name']}` ({pkg['framework']})",
        f"- **Generated (UTC):** `{pkg['generated_at']}`",
        f"- **Manifest SHA-256:** `{pkg['manifest_sha256']}`",
        f"- **Config SHA-256:** `{pkg['config_sha256']}`",
        f"- **100-Domain Posture:** `{pkg['overall_score']}/100` (Grade `{pkg['overall_grade']}`, Ready `{pkg['ready_domains']}`, At-Risk `{pkg['at_risk_domains']}`)",
        f"- **CISA ZTMM 2.0 Network Stage:** `{pkg['ztmm_stage']}` (`{pkg['ztmm_score']}/100`)",
        "",
        "## Priority Remediation Gaps",
    ]
    for g in pkg["top_gaps"]:
        lines.append(f"- {g}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/compliance-evidence-packager/generate")
async def api_generate_evidence_pkg(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    pkg = generate_network_evidence_package(
        body.get("config_text", ""),
        body.get("device_name", "edge-fw-01"),
        body.get("framework", "FedRAMP-High"),
        body.get("vendor", "auto"),
    )
    return JSONResponse(pkg)


@router.post("/network/compliance-evidence-packager/generate.md")
async def ui_generate_evidence_pkg_md(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    pkg = generate_network_evidence_package(
        body.get("config_text", ""),
        body.get("device_name", "edge-fw-01"),
        body.get("framework", "FedRAMP-High"),
        body.get("vendor", "auto"),
    )
    return PlainTextResponse(render_evidence_package_markdown(pkg), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
