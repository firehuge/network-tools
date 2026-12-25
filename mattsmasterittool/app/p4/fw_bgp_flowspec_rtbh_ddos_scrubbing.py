"""BGP FlowSpec (RFC 8955/8956), RTBH & Automated Volumetric DDoS Scrubbing Auditor.

Audits Cisco IOS-XR, Juniper Junos, Arista EOS, and Arbor/Cloudflare Magic Transit
peering edges against RFC 8955, RFC 7999 (BLACKHOLE community), and CISA DDoS Guidance:
- DDOS-001 (critical): Unvalidated FlowSpec routes accepted without RFC 8955 origin validation
- DDOS-002 (high): Missing BGP FlowSpec max-prefix caps (TCAM exhaustion risk)
- DDOS-003 (high): Missing RFC 7999 RTBH (65535:666) / scrubbing-center trigger policy with /32-/24 guardrails
- DDOS-004 (medium): Missing uRPF / BCP 38 anti-spoofing on transit edge interfaces
- DDOS-005 (medium): Missing NetFlow/sFlow/IPFIX anomaly detector integration
- DDOS-006 (low): Missing SIEM logging for FlowSpec/RTBH mitigation activations
"""
from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse


router = APIRouter()

COLS_BGP_FLOWSPEC = [
    ("vendor_detected", "Detected BGP FlowSpec / DDoS edge platform", "text"),
    ("score", "BGP FlowSpec, RTBH & DDoS scrubbing score (0-100)", "int"),
    ("ddos_edge_hardened", "True when score >= 85 with zero critical/high findings", "bool"),
    ("findings_total", "Total FlowSpec / RTBH / DDoS findings", "int"),
    ("critical_count", "Critical findings count", "int"),
    ("high_count", "High findings count", "int"),
]

_SEV_PENALTY = {"critical": 30, "high": 20, "medium": 10, "low": 5}


def _detect_vendor(text: str, vendor: str = "auto") -> str:
    if vendor and vendor != "auto":
        return vendor
    low = text.lower()
    if "flowspec" in low and ("ios-xr" in low or "address-family ipv4 flowspec" in low):
        return "cisco_ios_xr"
    if "flow-route" in low or "routing-options flow" in low:
        return "juniper_junos"
    if "arista" in low or "eos" in low:
        return "arista_eos"
    if "arbor" in low or "netscout" in low or "magic-transit" in low:
        return "scrubbing_center"
    return "generic_flowspec_edge"


def audit_bgp_flowspec_rtbh_ddos(text: str, vendor: str = "auto") -> dict[str, Any]:
    v = _detect_vendor(text, vendor)
    low = text.lower()
    findings: list[dict[str, Any]] = []

    if re.search(r"validation\s+disable|no-validate|flowspec-validate\s+off|accept-any-flowspec", low):
        findings.append({
            "id": "DDOS-001",
            "severity": "critical",
            "title": "BGP FlowSpec RFC 8955 origin validation disabled",
            "framework": "RFC 8955 / CISA DDoS Guidance",
            "remediation": "Keep RFC 8955 FlowSpec validation enabled so peers can only filter prefixes for which they are the best-path origin.",
        })

    if not re.search(r"maximum-prefix|prefix-limit|tcam-limit|flowspec-limit", low):
        findings.append({
            "id": "DDOS-002",
            "severity": "high",
            "title": "BGP FlowSpec maximum-prefix / TCAM exhaustion cap not configured",
            "framework": "RFC 8955 / NIST SC-5",
            "remediation": "Configure strict maximum-prefix limits on FlowSpec BGP neighbors to prevent edge router TCAM exhaustion.",
        })

    if not re.search(r"65535:666|rtbh|blackhole-community|scrubbing-center|magic-transit", low):
        findings.append({
            "id": "DDOS-003",
            "severity": "high",
            "title": "RFC 7999 RTBH blackhole or automated DDoS scrubbing-center policy missing",
            "framework": "RFC 7999 / CISA DDoS Resilience",
            "remediation": "Implement RFC 7999 (65535:666) RTBH with strict /32 prefix guardrails and automated scrubbing-center BGP diversion.",
        })

    if not re.search(r"urpf|bcp38|verify unicast source reachable-via|rpf-check", low):
        findings.append({
            "id": "DDOS-004",
            "severity": "medium",
            "title": "uRPF / BCP 38 source-address anti-spoofing not configured on edge interfaces",
            "framework": "BCP 38 / RFC 2827 / NIST SC-7",
            "remediation": "Enable loose or strict uRPF and edge ingress ACLs per BCP 38 to drop spoofed source packets.",
        })

    if not re.search(r"netflow|sflow|ipfix|flow-telemetry|anomaly-detector", low):
        findings.append({
            "id": "DDOS-005",
            "severity": "medium",
            "title": "NetFlow/sFlow/IPFIX volumetric anomaly detection telemetry missing",
            "framework": "NIST SI-4 / CISA DDoS Guidance",
            "remediation": "Export sampled NetFlow/sFlow/IPFIX telemetry from all peering edges to an automated DDoS anomaly detector.",
        })

    if not re.search(r"syslog|siem|mitigation-log|bgp-log", low):
        findings.append({
            "id": "DDOS-006",
            "severity": "low",
            "title": "FlowSpec/RTBH mitigation activations not logged to SIEM",
            "framework": "NIST AU-6 / IR-4",
            "remediation": "Forward FlowSpec rule injections, RTBH triggers, and scrubbing diversions to centralized SIEM.",
        })

    score = max(0, 100 - sum(_SEV_PENALTY[f["severity"]] for f in findings))
    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    return {
        "vendor_detected": v,
        "score": score,
        "ddos_edge_hardened": score >= 85 and crit == 0 and high == 0,
        "findings_total": len(findings),
        "critical_count": crit,
        "high_count": high,
        "findings": findings,
    }


def render_bgp_flowspec_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# BGP FlowSpec, RTBH & DDoS Scrubbing Edge Audit",
        f"- **Platform:** `{res['vendor_detected']}`",
        f"- **Score:** `{res['score']}/100` (Hardened: `{res['ddos_edge_hardened']}`)",
        f"- **Findings:** `{res['findings_total']}` (Critical: `{res['critical_count']}`, High: `{res['high_count']}`)",
        "",
    ]
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] {f['id']}** — {f['title']} (*{f['framework']}*): {f['remediation']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/bgp-flowspec-rtbh-ddos/audit")
async def api_audit_bgp_flowspec(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_bgp_flowspec_rtbh_ddos(str(body.get("config_text", "")), str(body.get("vendor", "auto")))
    return JSONResponse(res)


@router.post("/network/bgp-flowspec-rtbh-ddos/audit.md")
async def ui_audit_bgp_flowspec_md(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_bgp_flowspec_rtbh_ddos(str(body.get("config_text", "")), str(body.get("vendor", "auto")))
    return PlainTextResponse(render_bgp_flowspec_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
