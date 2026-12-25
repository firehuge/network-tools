"""Multi-Cloud VPC, Security Group, NACL & NSG Firewall Posture Auditor (NIST SP 800-53 SC-7 / CIS Cloud Benchmarks).

Audits cloud perimeter and micro-segmentation firewall policies across AWS Security Groups/NACLs,
Azure NSGs/Azure Firewall, GCP VPC Firewall Rules, and OCI VCN Security Lists (JSON, Terraform HCL,
or CLI exports):
- No unrestricted internet ingress to administrative ports (SSH 22, RDP 3389, WinRM 5985/5986, SMB 445, Telnet 23).
- No unrestricted internet ingress to database/cache ports (3306, 5432, 1433, 1521, 6379, 27017, 9200).
- No allow-all wildcard ingress (protocol -1/all/any or port 0-65535 from the public internet).
- Constrained outbound egress (no blind allow-all egress without justification).
- VPC Flow Logs / NSG Flow Logs / Firewall Rules Logging enabled (NIST AU-12 / OMB M-21-31).
- Default Security Group / fallback rule hygiene (no permissive default SG rules).
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response

from ..db import now
from ..main import audit, user
from . import apiq
from .apiq import ApiError

router = APIRouter()

_ANY_V4_CIDR = f"{ipaddress.IPv4Address(0)}/0"
_ANY_V6_CIDR = "::/0"

COLS_CLOUD_VPC_SG = (
    ("provider", "Detected or specified cloud provider (aws, azure, gcp, oci, generic)"),
    ("cloud_fw_score", "CIS Cloud & NIST SC-7 VPC/SG/NSG security score (0-100)", "int"),
    ("cloud_fw_grade", "Cloud firewall posture letter grade (A-F)"),
    ("cis_cloud_ready", "Whether the cloud firewall policy meets CIS/NIST SC-7 baseline", "bool"),
    ("checks", "Per-control multi-cloud firewall check outcomes", "list"),
    ("recommendations", "Prioritized cloud firewall hardening actions", "list"),
    ("generated_at", "UTC ISO timestamp of evaluation"),
)

_ADMIN_PORTS = ("22", "23", "445", "3389", "5985", "5986")
_DB_PORTS = ("1433", "1521", "3306", "5432", "6379", "9200", "27017")


def _grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def _detect_provider(text: str, hint: str = "") -> str:
    h = (hint or "").strip().lower()
    if h:
        return h
    low = text.lower()
    if any(k in low for k in ("aws_security_group", "aws_network_acl", "ippermissions", "cidrblocks", "groupid")):
        return "aws"
    if any(k in low for k in ("azurerm_network_security_group", "securityrules", "sourceaddressprefix", "destinationportrange")):
        return "azure"
    if any(k in low for k in ("google_compute_firewall", "sourceranges", "source_ranges", "logconfig", "targettags")):
        return "gcp"
    if any(k in low for k in ("oci_core_security_list", "ingress_security_rules", "egress_security_rules", "vcn_id")):
        return "oci"
    return "generic"


def _has_public_source(low: str) -> bool:
    if _ANY_V4_CIDR in low or _ANY_V6_CIDR in low:
        return True
    if re.search(r'(?:sourceaddressprefix|source_address_prefix|source)["\']?\s*[:=]\s*["\']?(?:\*|internet|any)["\']?', low):
        return True
    return False


def _port_exposed(low: str, ports: tuple[str, ...]) -> bool:
    if not _has_public_source(low):
        return False
    # Check if any risky port appears in an ingress/allow context (not explicitly denied)
    for p in ports:
        if re.search(rf'(?:fromport|from_port|toport|to_port|port|ports|destinationportrange|destination_port_range|min|max)["\']?\s*[:=\[]\s*["\']?{p}\b', low):
            if not re.search(rf'(?:deny|drop|reject)\b[^\n]{{0,80}}\b{p}\b', low):
                return True
    return False


def audit_cloud_vpc_sg(config_text: str, *, provider: str = "") -> dict[str, Any]:
    """Audit multi-cloud VPC/Security Group/NACL/NSG firewall configuration."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty cloud VPC/SG/NSG firewall configuration text or JSON")
    p_used = _detect_provider(text, provider)
    low = text.lower()

    public_src = _has_public_source(low)
    admin_exposed = _port_exposed(low, _ADMIN_PORTS)
    db_exposed = _port_exposed(low, _DB_PORTS)
    wildcard_ingress = public_src and bool(
        re.search(
            r'(?:ipprotocol|protocol)["\']?\s*[:=]\s*["\']?(?:-1|all|\*)["\']?'
            r'|(?:destinationportrange|destination_port_range|ports)["\']?\s*[:=\[]\s*["\']?(?:\*|0-65535)["\']?',
            low,
        )
    ) and not bool(re.search(r'\b(?:access|action|rule_action)["\']?\s*[:=]\s*["\']?(?:deny|drop)["\']?', low))

    egress_wide = bool(
        re.search(r'\b(?:egress|outbound|ippermissionsegress|egress_security_rules)\b', low)
        and (_ANY_V4_CIDR in low or _ANY_V6_CIDR in low or re.search(r'destinationaddressprefix["\']?\s*[:=]\s*["\']?(?:\*|internet)["\']?', low))
        and re.search(r'(?:ipprotocol|protocol)["\']?\s*[:=]\s*["\']?(?:-1|all|\*)["\']?', low)
    )
    egress_ok = not egress_wide

    flow_logs = bool(
        re.search(
            r'\b(?:aws_flow_log|flow_log|flowlogs|nsg_flow_log|log_config|logconfig|enable_logging|metadata["\']?\s*[:=]\s*["\']?include_all_metadata|traffic_type["\']?\s*[:=]\s*["\']?all)\b',
            low,
        )
    )

    default_sg_bad = bool(
        re.search(r'(?:groupname|name)["\']?\s*[:=]\s*["\']?default["\']?', low)
        and (public_src or bool(re.search(r'\b(?:ingress|ippermissions|allow)\b', low)))
        and not bool(re.search(r'\b(?:default_sg_restricted|ingress\s*=\s*\[\s*\]|ippermissions\s*[:=]\s*\[\s*\])\b', low))
    )
    default_sg_ok = not default_sg_bad

    checks: list[dict[str, Any]] = [
        {
            "check": "no_internet_admin_ports",
            "status": "fail" if admin_exposed else "pass",
            "detail": (
                "Administrative ports (SSH/RDP/WinRM/SMB/Telnet) exposed to public internet"
                if admin_exposed
                else "No administrative ports exposed to public internet"
            ),
        },
        {
            "check": "no_internet_database_ports",
            "status": "fail" if db_exposed else "pass",
            "detail": (
                "Database or cache ports exposed to public internet"
                if db_exposed
                else "No database/cache ports exposed to public internet"
            ),
        },
        {
            "check": "no_wildcard_ingress_any_port",
            "status": "fail" if wildcard_ingress else "pass",
            "detail": (
                "Unrestricted allow-all protocol/port ingress from public internet detected"
                if wildcard_ingress
                else "No unrestricted allow-all wildcard ingress detected"
            ),
        },
        {
            "check": "egress_restricted",
            "status": "pass" if egress_ok else "warn",
            "detail": (
                "Outbound egress rules are scoped (no blind allow-all egress)"
                if egress_ok
                else "Wildcard allow-all outbound egress detected; restrict to required destinations/ports"
            ),
        },
        {
            "check": "vpc_flow_logs_enabled",
            "status": "pass" if flow_logs else "warn",
            "detail": (
                "VPC / NSG Flow Logs or firewall rule logging enabled"
                if flow_logs
                else "VPC / NSG Flow Logs or firewall logging not detected in policy export"
            ),
        },
        {
            "check": "default_sg_restricted",
            "status": "pass" if default_sg_ok else "warn",
            "detail": (
                "Default security group has no permissive ingress rules"
                if default_sg_ok
                else "Permissive rules detected on default security group (CIS 5.4 / NIST SC-7)"
            ),
        },
    ]

    weights = {
        "no_internet_admin_ports": (30, "Remove public internet ingress to SSH/RDP/WinRM/SMB; enforce bastion, SSM, or ZTNA access (CIS / NIST SC-7)."),
        "no_internet_database_ports": (25, "Restrict database and cache ports to private subnet CIDRs or application security groups only."),
        "no_wildcard_ingress_any_port": (20, "Eliminate allow-all (-1 / 0-65535) public ingress rules and scope to explicit service ports."),
        "egress_restricted": (10, "Replace wildcard allow-all outbound egress with explicit port/CIDR or egress proxy rules."),
        "vpc_flow_logs_enabled": (10, "Enable VPC/NSG Flow Logs and firewall rule logging for all traffic (OMB M-21-31 / NIST AU-12)."),
        "default_sg_restricted": (5, "Strip all ingress/egress rules from the default security group so unused workloads stay isolated."),
    }

    penalty = 0
    recs: list[str] = []
    for chk in checks:
        if chk["status"] != "pass":
            pen, rec = weights[chk["check"]]
            penalty += pen
            recs.append(rec)

    score = max(0, 100 - min(100, penalty))
    return {
        "provider": p_used,
        "cloud_fw_score": score,
        "cloud_fw_grade": _grade(score),
        "cis_cloud_ready": (not admin_exposed) and (not db_exposed) and (not wildcard_ingress) and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_cloud_vpc_sg_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Multi-Cloud VPC, Security Group & NSG Firewall Audit (CIS / NIST SP 800-53 SC-7)",
        "",
        f"- **Cloud Provider:** `{res['provider']}` | **Cloud Firewall Score:** **{res['cloud_fw_score']} / 100 ({res['cloud_fw_grade']})**",
        f"- **CIS / NIST SC-7 Ready:** `{'YES' if res['cis_cloud_ready'] else 'NO'}`",
        "",
        "| Check | Status | Detail |",
        "| --- | --- | --- |",
    ]
    for c in res.get("checks") or []:
        lines.append(f"| `{c['check']}` | {str(c['status']).upper()} | {c['detail']} |")
    if res.get("recommendations"):
        lines.extend(["", "## Hardening Recommendations", ""])
        for r in res["recommendations"]:
            lines.append(f"- {r}")
    lines.append("")
    return "\n".join(lines)


@router.post("/api/v1/network/cloud-vpc-sg/audit")
async def api_network_cloud_vpc_sg_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_cloud_vpc_sg(
            str(body.get("config_text") or ""),
            provider=str(body.get("provider") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/cloud-vpc-sg/audit.md")
async def ui_network_cloud_vpc_sg_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_cloud_vpc_sg(
        str(form.get("config_text") or ""),
        provider=str(form.get("provider") or ""),
    )
    audit(u, f"Exported Multi-Cloud VPC/SG/NSG audit ({res['provider']}, {res['cloud_fw_score']}/100)")
    return Response(
        render_cloud_vpc_sg_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-cloud-vpc-sg-audit.md"'},
    )
