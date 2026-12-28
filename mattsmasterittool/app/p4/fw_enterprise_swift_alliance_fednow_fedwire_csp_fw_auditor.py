"""SWIFT Alliance Access / FedNow / Fedwire ISO 20022 CSP Treasury FW Auditor (FWV229C).

Audits firewall enclave isolation for SWIFT Customer Security Programme (CSP)
and US real-time payment rails (FedNow / Fedwire ISO 20022): dedicated
secure-zone firewall boundary, dual-vendor/jump-host operator access only,
HSM-signed mTLS payment-gateway link, strict back-office ERP-to-gateway
allowlist, and zero general-internet or email reachability.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("payment_rail", "Treasury or interbank payment rail", "text"),
    ("csp_secure_zone_isolated", "Payment servers isolated in dedicated CSP secure zone", "bool"),
    ("operator_jump_host_only", "Operator access restricted to hardened jump hosts with MFA", "bool"),
    ("gateway_hsm_mtls_enforced", "Payment gateway link uses HSM-backed mTLS", "bool"),
    ("erp_handoff_allowlisted", "Back-office ERP handoff strictly port/IP allowlisted", "bool"),
    ("internet_mail_blocked", "General internet and corporate email reachability denied", "bool"),
    ("posture_grade", "Computed posture grade (A-F)", "text"),
    ("finding_count", "Number of security findings", "int"),
    ("findings", "Detailed findings list", "list"),
]


def _evaluate_swift_fednow_csp(payload: dict[str, Any]) -> dict[str, Any]:
    rail = str(payload.get("payment_rail") or "swift_alliance").strip().lower()
    zone = bool(payload.get("csp_secure_zone_isolated", False))
    jump = bool(payload.get("operator_jump_host_only", False))
    hsm_mtls = bool(payload.get("gateway_hsm_mtls_enforced", False))
    erp_acl = bool(payload.get("erp_handoff_allowlisted", False))
    no_inet = bool(payload.get("internet_mail_blocked", False))

    findings: list[str] = []
    if not zone:
        findings.append("swift_csp_secure_zone_firewall_boundary_missing")
    if not jump:
        findings.append("payment_rail_operator_access_not_restricted_to_jump_host")
    if not hsm_mtls:
        findings.append("payment_gateway_hsm_backed_mtls_not_enforced")
    if not erp_acl:
        findings.append("backoffice_erp_to_payment_gateway_acl_unrestricted")
    if not no_inet:
        findings.append("payment_secure_zone_general_internet_not_blocked")

    fc = len(findings)
    grade = "A" if fc == 0 else ("B" if fc == 1 else ("C" if fc == 2 else ("D" if fc == 3 else "F")))
    return {
        "payment_rail": rail,
        "csp_secure_zone_isolated": zone,
        "operator_jump_host_only": jump,
        "gateway_hsm_mtls_enforced": hsm_mtls,
        "erp_handoff_allowlisted": erp_acl,
        "internet_mail_blocked": no_inet,
        "posture_grade": grade,
        "finding_count": fc,
        "findings": findings,
    }


@router.post("/api/v1/network/swift-alliance-fednow-fedwire-csp/audit")
async def api_audit_swift_fednow_csp(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(_evaluate_swift_fednow_csp(payload))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
