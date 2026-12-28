"""Enterprise Cisco Catalyst Center / Juniper Apstra / Aruba NetEdit Fabric-Controller Firewall Auditor (FWV224B).

Audits firewall segmentation and transport encryption for intent-based network fabric
controllers (Cisco Catalyst Center / DNA Center, Juniper Apstra, HPE Aruba NetEdit):
- Southbound NETCONF/830, gNMI/57400, RESTCONF/443 restricted to controller source IPs
- Controller OOB management-plane isolation from user/server VLANs
- Encrypted telemetry ingestion with mTLS certificate pinning
- Northbound intent API access restricted to PAW/CI jump hosts and backup-store isolation
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("controller", "Fabric controller (catalyst_center, juniper_apstra, aruba_netedit)", "text"),
    ("southbound_acl_strict", "Whether NETCONF/gNMI/RESTCONF only allows controller IPs", "bool"),
    ("oob_mgmt_isolated", "Whether controller management UI/API is on isolated OOB VLAN", "bool"),
    ("telemetry_mtls_enforced", "Whether switch telemetry streams enforce mTLS", "bool"),
    ("northbound_api_restricted", "Whether northbound intent APIs restrict to PAW/CI CIDRs", "bool"),
    ("finding_count", "Total findings detected", "int"),
    ("risk_score", "Composite risk score (0-100)", "int"),
    ("posture_grade", "A-F posture grade", "text"),
]


def _evaluate_fabric_ctrl(payload: dict[str, Any]) -> dict[str, Any]:
    controller = str(payload.get("controller") or "catalyst_center").strip().lower()
    southbound_acl_strict = bool(payload.get("southbound_acl_strict", False))
    oob_mgmt_isolated = bool(payload.get("oob_mgmt_isolated", False))
    telemetry_mtls_enforced = bool(payload.get("telemetry_mtls_enforced", False))
    northbound_api_restricted = bool(payload.get("northbound_api_restricted", False))
    backup_target_isolated = bool(payload.get("backup_target_isolated", False))

    findings: list[dict[str, Any]] = []
    if not southbound_acl_strict:
        findings.append({
            "id": "FWV224B-001",
            "severity": "critical",
            "title": "Southbound NETCONF/gNMI/RESTCONF open beyond fabric controller IPs",
            "detail": f"Restrict TCP/830, 57400, and 443 on fabric switches strictly to {controller} cluster IPs.",
        })
    if not oob_mgmt_isolated:
        findings.append({
            "id": "FWV224B-002",
            "severity": "critical",
            "title": "Intent-based fabric controller reachable from production user VLANs",
            "detail": f"Isolate {controller} web/CLI management strictly to dedicated OOB network-admin VLAN.",
        })
    if not telemetry_mtls_enforced:
        findings.append({
            "id": "FWV224B-003",
            "severity": "high",
            "title": "Fabric streaming telemetry lacks mTLS certificate authentication",
            "detail": "Enforce mutual TLS on gNMI/gRPC telemetry streams between switches and controller.",
        })
    if not northbound_api_restricted:
        findings.append({
            "id": "FWV224B-004",
            "severity": "high",
            "title": "Northbound automation API exposed without source CIDR allowlist",
            "detail": "Restrict northbound REST/GraphQL intent APIs strictly to authorized CI/NetOps runners.",
        })
    if not backup_target_isolated:
        findings.append({
            "id": "FWV224B-005",
            "severity": "medium",
            "title": "Fabric controller config/credential backups lack encrypted isolated destination",
            "detail": "Restrict backup SFTP/HTTPS egress strictly to immutable backup enclave.",
        })

    sev_weight = {"critical": 35, "high": 25, "medium": 12, "low": 5}
    risk_score = min(100, sum(sev_weight.get(f["severity"], 10) for f in findings))
    grade = "A" if risk_score == 0 else ("B" if risk_score <= 20 else ("C" if risk_score <= 45 else ("D" if risk_score <= 70 else "F")))

    return {
        "schema": "mmit.fw.catalyst_apstra_netedit_fabric_ctrl.v1",
        "controller": controller,
        "southbound_acl_strict": southbound_acl_strict,
        "oob_mgmt_isolated": oob_mgmt_isolated,
        "telemetry_mtls_enforced": telemetry_mtls_enforced,
        "northbound_api_restricted": northbound_api_restricted,
        "findings": findings,
        "finding_count": len(findings),
        "risk_score": risk_score,
        "posture_grade": grade,
    }


@router.post("/api/v1/network/catalyst-apstra-netedit-fabric-ctrl/audit")
async def api_audit_fabric_ctrl(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(_evaluate_fabric_ctrl(payload))


@router.get("/network/catalyst-apstra-netedit-fabric-ctrl/report.md")
async def md_report_fabric_ctrl(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    res = _evaluate_fabric_ctrl({"controller": "catalyst_center", "southbound_acl_strict": True, "oob_mgmt_isolated": True, "telemetry_mtls_enforced": True, "northbound_api_restricted": True, "backup_target_isolated": True})
    lines = [
        "# Intent-Based Fabric-Controller Firewall Audit Report",
        f"- Controller: `{res['controller']}`",
        f"- Posture Grade: **{res['posture_grade']}** (Risk {res['risk_score']}/100)",
        f"- Findings: {res['finding_count']}",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
