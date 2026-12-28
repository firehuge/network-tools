"""Thales payShield 10K / Futurex Excrypt / Atalla PCI-PIN Payment HSM FW Auditor (FWV227D).

Audits firewall enclave isolation for PCI-PIN / ISO 8583 payment Hardware
Security Modules (HSMs): TLS 1.3 mTLS host-command channels, dedicated PCI-CDE
HSM VLAN isolation, out-of-band dual-control management console restriction,
acquiring-switch source allowlist, and zero internet or clear-key egress.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("hsm_vendor", "Payment HSM vendor platform", "text"),
    ("host_cmd_tls13_mtls", "Host-command channel enforced over TLS 1.3 mTLS", "bool"),
    ("pci_cde_vlan_isolated", "Payment HSMs isolated in dedicated PCI-CDE VLAN", "bool"),
    ("mgmt_console_oob_only", "Dual-control HSM management console OOB-only", "bool"),
    ("acquirer_switch_allowlisted", "ISO 8583 host ingress restricted to payment switch", "bool"),
    ("internet_egress_denied", "All internet and non-CDE egress explicitly denied", "bool"),
    ("posture_grade", "Computed posture grade (A-F)", "text"),
    ("finding_count", "Number of security findings", "int"),
    ("findings", "Detailed findings list", "list"),
]


def _evaluate_payment_hsm(payload: dict[str, Any]) -> dict[str, Any]:
    vendor = str(payload.get("hsm_vendor") or "thales_payshield_10k").strip().lower()
    host_mtls = bool(payload.get("host_cmd_tls13_mtls", False))
    cde_vlan = bool(payload.get("pci_cde_vlan_isolated", False))
    oob_mgmt = bool(payload.get("mgmt_console_oob_only", False))
    acq_acl = bool(payload.get("acquirer_switch_allowlisted", False))
    no_inet = bool(payload.get("internet_egress_denied", False))

    findings: list[str] = []
    if not host_mtls:
        findings.append("payment_hsm_host_command_channel_not_tls13_mtls")
    if not cde_vlan:
        findings.append("payment_hsm_not_isolated_in_pci_cde_vlan")
    if not oob_mgmt:
        findings.append("payment_hsm_mgmt_console_exposed_inband")
    if not acq_acl:
        findings.append("payment_hsm_ingress_not_pinned_to_iso8583_switch")
    if not no_inet:
        findings.append("payment_hsm_enclave_internet_egress_not_denied")

    fc = len(findings)
    grade = "A" if fc == 0 else ("B" if fc == 1 else ("C" if fc == 2 else ("D" if fc == 3 else "F")))
    return {
        "hsm_vendor": vendor,
        "host_cmd_tls13_mtls": host_mtls,
        "pci_cde_vlan_isolated": cde_vlan,
        "mgmt_console_oob_only": oob_mgmt,
        "acquirer_switch_allowlisted": acq_acl,
        "internet_egress_denied": no_inet,
        "posture_grade": grade,
        "finding_count": fc,
        "findings": findings,
    }


@router.post("/api/v1/network/payshield-futurex-atalla-payment-hsm/audit")
async def api_audit_payment_hsm(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(_evaluate_payment_hsm(payload))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
