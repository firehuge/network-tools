"""Siemens Teamcenter / Dassault ENOVIA / PTC Windchill PLM-PDM IP-Vault FW Auditor (FWV228C).

Audits firewall enclave isolation for engineering Product Lifecycle Management
(PLM/PDM) CAD vaults holding export-controlled IP: TLS 1.3 file-cache sync,
ITAR/EAR enclave VLAN isolation, VDI-only CAD client ingress ACL, bulk-export
egress DLP inspection, and zero direct internet egress from vault servers.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("plm_vendor", "PLM/PDM vault vendor platform", "text"),
    ("cad_cache_tls13_enforced", "PLM file-cache and vault sync locked to TLS 1.3", "bool"),
    ("enclave_vlan_segmented", "PLM vault isolated in export-controlled IP enclave", "bool"),
    ("vdi_only_ingress_acl", "CAD client ingress restricted to hardened VDI pool", "bool"),
    ("bulk_export_dlp_inspected", "Bulk CAD/STEP export inspected by egress DLP", "bool"),
    ("vault_internet_egress_denied", "Direct internet egress from PLM vault servers denied", "bool"),
    ("posture_grade", "Computed posture grade (A-F)", "text"),
    ("finding_count", "Number of security findings", "int"),
    ("findings", "Detailed findings list", "list"),
]


def _evaluate_plm_vault(payload: dict[str, Any]) -> dict[str, Any]:
    vendor = str(payload.get("plm_vendor") or "siemens_teamcenter").strip().lower()
    tls13 = bool(payload.get("cad_cache_tls13_enforced", False))
    enclave = bool(payload.get("enclave_vlan_segmented", False))
    vdi_acl = bool(payload.get("vdi_only_ingress_acl", False))
    dlp_insp = bool(payload.get("bulk_export_dlp_inspected", False))
    no_inet = bool(payload.get("vault_internet_egress_denied", False))

    findings: list[str] = []
    if not tls13:
        findings.append("plm_cad_file_cache_sync_not_tls13")
    if not enclave:
        findings.append("plm_ip_vault_not_segmented_in_enclave")
    if not vdi_acl:
        findings.append("plm_vault_ingress_not_restricted_to_vdi")
    if not dlp_insp:
        findings.append("plm_bulk_cad_export_lacks_egress_dlp")
    if not no_inet:
        findings.append("plm_vault_servers_have_direct_internet_egress")

    fc = len(findings)
    grade = "A" if fc == 0 else ("B" if fc == 1 else ("C" if fc == 2 else ("D" if fc == 3 else "F")))
    return {
        "plm_vendor": vendor,
        "cad_cache_tls13_enforced": tls13,
        "enclave_vlan_segmented": enclave,
        "vdi_only_ingress_acl": vdi_acl,
        "bulk_export_dlp_inspected": dlp_insp,
        "vault_internet_egress_denied": no_inet,
        "posture_grade": grade,
        "finding_count": fc,
        "findings": findings,
    }


@router.post("/api/v1/network/teamcenter-enovia-windchill-plm-vault/audit")
async def api_audit_plm_vault(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(_evaluate_plm_vault(payload))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
