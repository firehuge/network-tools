"""Cloud Egress Firewall, FQDN-Allowlist NAT Gateway & C2 Exfiltration Prevention Auditor.

Audits AWS Network Firewall, Azure Firewall Premium, GCP Cloud NGFW, and Aviatrix
egress gateways against CISA Cloud TRA and NIST SP 800-53 SC-7(5):
- CEGR-001 (critical): Unrestricted 0.0.0.0/0 outbound NAT/IGW egress with no default-deny firewall
- CEGR-002 (high): Missing FQDN/SNI domain allowlisting for workload outbound egress
- CEGR-003 (high): Missing outbound TLS inspection or threat-intel C2 IP/domain blocking
- CEGR-004 (medium): Missing IMDSv2 / cloud-metadata SSRF egress block & DNS resolver pinning
- CEGR-005 (medium): Missing asymmetric-routing / direct-IGW bypass prevention on private subnets
- CEGR-006 (low): Missing VPC flow-log & egress firewall SIEM forwarding
"""
from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse


router = APIRouter()

COLS_CLOUD_EGRESS = [
    ("vendor_detected", "Detected cloud egress firewall platform", "text"),
    ("score", "Cloud egress FQDN & C2-prevention score (0-100)", "int"),
    ("cloud_egress_hardened", "True when score >= 85 with zero critical/high findings", "bool"),
    ("findings_total", "Total cloud egress findings", "int"),
    ("critical_count", "Critical findings count", "int"),
    ("high_count", "High findings count", "int"),
]

_SEV_PENALTY = {"critical": 30, "high": 20, "medium": 10, "low": 5}


def _detect_vendor(text: str, vendor: str = "auto") -> str:
    if vendor and vendor != "auto":
        return vendor
    low = text.lower()
    if "network-firewall" in low or "aws_networkfirewall" in low or "nat-gateway" in low:
        return "aws_network_firewall"
    if "azure-firewall" in low or "azurerm_firewall" in low:
        return "azure_firewall_premium"
    if "cloud-ngfw" in low or "google_compute_firewall" in low:
        return "gcp_cloud_ngfw"
    if "aviatrix" in low:
        return "aviatrix_egress"
    return "generic_cloud_egress"


def audit_cloud_egress_fqdn_nat_gateway(text: str, vendor: str = "auto") -> dict[str, Any]:
    v = _detect_vendor(text, vendor)
    low = text.lower()
    findings: list[dict[str, Any]] = []

    if re.search(r"egress\s+0\.0\.0\.0/0\s+allow-all|direct-igw\s+allow|default-egress\s+allow", low):
        findings.append({
            "id": "CEGR-001",
            "severity": "critical",
            "title": "Unrestricted outbound internet egress allowed without default-deny firewall",
            "framework": "CISA Cloud TRA / NIST SC-7(5)",
            "remediation": "Route all private-subnet egress through a centralized stateful egress firewall with explicit default-deny.",
        })

    if not re.search(r"fqdn-allowlist|domain-list|target-fqdns|sni-allowlist|egress-fqdn", low):
        findings.append({
            "id": "CEGR-002",
            "severity": "high",
            "title": "FQDN/SNI outbound domain allowlisting not enforced",
            "framework": "NIST SC-7(5) / CIS Cloud Benchmark",
            "remediation": "Restrict workload outbound HTTPS traffic to explicitly approved FQDN/SNI allowlists.",
        })

    if not re.search(r"tls-inspection|threat-intel|suricata-ids|c2-block|idps\s+deny", low):
        findings.append({
            "id": "CEGR-003",
            "severity": "high",
            "title": "Outbound TLS inspection or C2 threat-intelligence blocking missing",
            "framework": "CISA TIC 3.0 / NIST SI-4",
            "remediation": "Enable IDS/IPS C2 threat-intel blocking and outbound TLS inspection where policy permits.",
        })

    if not re.search(r"imdsv2|metadata-block|dns-resolver-pin|block-direct-dns", low):
        findings.append({
            "id": "CEGR-004",
            "severity": "medium",
            "title": "Cloud metadata SSRF protection (IMDSv2) or DNS resolver pinning missing",
            "framework": "CISA Cloud Security / NIST SC-7",
            "remediation": "Enforce IMDSv2 hop-limit=1 and pin all workload DNS queries to inspected cloud resolvers.",
        })

    if not re.search(r"no-public-ip|private-subnet-only|transit-gateway-egress|centralized-egress", low):
        findings.append({
            "id": "CEGR-005",
            "severity": "medium",
            "title": "Direct public-IP / IGW bypass prevention not verified on private subnets",
            "framework": "NIST SC-7(8) / FedRAMP SC-7",
            "remediation": "Forbid public IP assignment on workload subnets and enforce centralized Transit/Hub egress routing.",
        })

    if not re.search(r"flow-log|syslog|siem|cloudwatch-logs|log-analytics", low):
        findings.append({
            "id": "CEGR-006",
            "severity": "low",
            "title": "Cloud egress firewall and VPC flow logs not forwarded to SIEM",
            "framework": "NIST AU-6 / FedRAMP AU-12",
            "remediation": "Stream egress firewall allow/deny logs and VPC flow logs to centralized SIEM.",
        })

    score = max(0, 100 - sum(_SEV_PENALTY[f["severity"]] for f in findings))
    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    return {
        "vendor_detected": v,
        "score": score,
        "cloud_egress_hardened": score >= 85 and crit == 0 and high == 0,
        "findings_total": len(findings),
        "critical_count": crit,
        "high_count": high,
        "findings": findings,
    }


def render_cloud_egress_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Cloud Egress Firewall & FQDN NAT Gateway Audit",
        f"- **Platform:** `{res['vendor_detected']}`",
        f"- **Score:** `{res['score']}/100` (Hardened: `{res['cloud_egress_hardened']}`)",
        f"- **Findings:** `{res['findings_total']}` (Critical: `{res['critical_count']}`, High: `{res['high_count']}`)",
        "",
    ]
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] {f['id']}** — {f['title']} (*{f['framework']}*): {f['remediation']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/cloud-egress-fqdn-nat-gateway/audit")
async def api_audit_cloud_egress(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_cloud_egress_fqdn_nat_gateway(str(body.get("config_text", "")), str(body.get("vendor", "auto")))
    return JSONResponse(res)


@router.post("/network/cloud-egress-fqdn-nat-gateway/audit.md")
async def ui_audit_cloud_egress_md(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_cloud_egress_fqdn_nat_gateway(str(body.get("config_text", "")), str(body.get("vendor", "auto")))
    return PlainTextResponse(render_cloud_egress_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
