"""Data-Center Interconnect (DCI) & Multi-Site EVPN/VXLAN Stretch Security Auditor.

Audits multi-site DCI fabrics (Cisco NX-OS EVPN Multi-Site BGW, Arista EVPN-DCI,
Juniper EVPN Type-5 DCI, VMware NSX Federation, OTV) against RFC 9014 (EVPN Interconnect),
NIST SP 800-53 (SC-7, SC-8, CP-7), and enterprise L2/L3 fault-domain isolation baselines.
"""
from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response

from ..db import now
from ..main import audit, user
from . import apiq
from .apiq import ApiError

router = APIRouter()

COLS_DCI_MULTISITE = (
    ("score", "0-100 Data-Center Interconnect (DCI) & Multi-Site Stretch posture score", "int"),
    ("grade", "Executive letter grade (A-F)"),
    ("dci_hardened", "Whether DCI fabric meets RFC 9014 & NIST SC-7/SC-8 baseline", "bool"),
    ("vendor_detected", "Detected DCI / EVPN fabric vendor"),
    ("findings_count", "Total security findings detected", "int"),
    ("critical_count", "Count of critical severity findings", "int"),
    ("high_count", "Count of high severity findings", "int"),
)

_PENALTY = {"critical": 22, "high": 14, "medium": 8, "low": 4}

_VENDOR_PATTERNS = (
    ("cisco_nxos_bgw", re.compile(r"\b(evpn\s+multisite\s+border-gateway|dci-tracking|fabric-tracking|nve1)\b", re.I)),
    ("arista_evpn_dci", re.compile(r"\b(evpn\s+domain|vxlan\s+source-interface|arista.*dci)\b", re.I)),
    ("juniper_evpn_dci", re.compile(r"\b(interconnect\s+vrf-target|esi-lag|evpn-dci|type-5)\b", re.I)),
    ("nsx_federation", re.compile(r"\b(nsx-federation|global-manager|rtep|stretched-tier0)\b", re.I)),
)


def _detect_vendor(text: str) -> str:
    for name, pat in _VENDOR_PATTERNS:
        if pat.search(text):
            return name
    return "generic"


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


def audit_dci_multisite_stretch(config_text: str, *, vendor: str | None = None) -> dict[str, Any]:
    """Audit Data-Center Interconnect (DCI) and multi-site EVPN/VXLAN stretch security."""
    text = config_text or ""
    detected = (vendor or "").strip().lower() or _detect_vendor(text)
    findings: list[dict[str, str]] = []

    def _add(fid: str, sev: str, title: str, control: str, remediation: str) -> None:
        findings.append({
            "id": fid,
            "severity": sev,
            "title": title,
            "control": control,
            "remediation": remediation,
        })

    # 1. Unencrypted DCI underlay across WAN / dark fiber
    has_enc = bool(re.search(r"\b(macsec|ipsec|dwdm-encrypt|aes-256-gcm|ikev2|cloudsec|tunnel-encryption)\b", text, re.I))
    plain_dci = bool(re.search(r"\b(dci\s+unencrypted|no\s+macsec|no\s+ipsec|plaintext-dci)\b", text, re.I))
    if plain_dci or not has_enc:
        _add(
            "DCI-001",
            "critical",
            "DCI inter-site underlay lacks MACsec, IPsec, or Layer-1 DWDM encryption",
            "NIST SC-8 / RFC 9014",
            "Encrypt all inter-datacenter VXLAN/EVPN DCI links using MACsec (AES-256-GCM), IPsec, or FIPS Layer-1 DWDM.",
        )

    # 2. Missing BUM storm-control & ARP/ND suppression on stretched L2 domains
    has_bum = bool(re.search(r"\b(storm-control|suppress-arp|arp-suppression|bum-rate-limit|unknown-unicast-suppression)\b", text, re.I))
    if not has_bum:
        _add(
            "DCI-002",
            "high",
            "Stretched L2 DCI domains lack BUM storm-control and EVPN ARP/ND suppression",
            "RFC 9014 / NIST SC-5",
            "Enable EVPN ARP/ND suppression and strict BUM storm-control thresholds on all Border Gateways.",
        )

    # 3. Missing Border Gateway (BGW) route-target / VNI boundary filtering
    has_bgw_filter = bool(re.search(r"\b(route-map|prefix-list|vni-filter|rt-filter|interconnect\s+vrf-target|multisite\s+border-gateway|export-map)\b", text, re.I))
    if not has_bgw_filter:
        _add(
            "DCI-003",
            "critical",
            "DCI Border Gateway lacks explicit VNI and Route-Target boundary filtering between sites",
            "NIST SC-7 / AC-4",
            "Enforce explicit VNI and BGP EVPN route-target export/import filters at every DCI Border Gateway.",
        )

    # 4. Missing STP BPDU isolation / loop prevention across DCI edge
    has_bpdu = bool(re.search(r"\b(bpdufilter|bpduguard|root-guard|stp-isolation|loop-detection|esi-loop-protect)\b", text, re.I))
    if not has_bpdu:
        _add(
            "DCI-004",
            "high",
            "DCI edge lacks BPDU filtering or EVPN loop-protection against cross-site STP storms",
            "NIST SC-5 / CP-7",
            "Block STP BPDUs at DCI handoffs and enable EVPN MAC-mobility / loop-protection dampening.",
        )

    # 5. Missing BGP EVPN DCI peering authentication (TCP-AO / keychain / MD5)
    has_bgp_auth = bool(re.search(r"\b(tcp-ao|authentication\s+keychain|bgp\s+.*password|md5|hmac-sha-256)\b", text, re.I))
    if not has_bgp_auth:
        _add(
            "DCI-005",
            "high",
            "Inter-site BGP EVPN DCI peering lacks TCP-AO or keychain authentication",
            "RFC 7454 / NIST SC-8",
            "Configure TCP-AO or rotating BGP keychains on all inter-site EVPN eBGP/iBGP DCI sessions.",
        )

    # 6. Missing DCI tracking / split-brain failover guardrails
    has_track = bool(re.search(r"\b(dci-tracking|fabric-tracking|bfd|split-brain|delay-restore|multi-site-ha)\b", text, re.I))
    if not has_track:
        _add(
            "DCI-006",
            "medium",
            "DCI lacks BFD / fabric-tracking / delay-restore protection against inter-site split-brain",
            "NIST CP-10 / SC-5",
            "Enable BFD, DCI/fabric-tracking, and delay-restore timers on all redundant Border Gateways.",
        )

    # 7. Missing centralized DCI telemetry & MAC-move audit logging
    has_log = bool(re.search(r"\b(syslog|telemetry|mac-move-log|audit-log|siem|netflow)\b", text, re.I))
    if not has_log:
        _add(
            "DCI-007",
            "low",
            "DCI Border Gateway MAC-mobility, route-churn, and failover events lack centralized logging",
            "NIST AU-2 / SI-4",
            "Stream EVPN MAC-move, BGP peer-state, and DCI-tracking alerts to centralized SIEM/NDR.",
        )

    penalty = sum(_PENALTY.get(f["severity"], 5) for f in findings)
    score = max(0, min(100, 100 - penalty))
    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")

    return {
        "score": score,
        "grade": _grade(score),
        "dci_hardened": score >= 80 and crit == 0,
        "vendor_detected": detected,
        "findings_count": len(findings),
        "critical_count": crit,
        "high_count": high,
        "findings": findings,
        "evaluated_at": now(),
    }


def render_dci_multisite_markdown(result: dict[str, Any]) -> str:
    """Render DCI & Multi-Site EVPN/VXLAN Stretch Security audit as Markdown."""
    lines = [
        "# Data-Center Interconnect (DCI) & Multi-Site Stretch Security Audit",
        "",
        f"- **Score:** {result['score']}/100 (Grade **{result['grade']}**)",
        f"- **DCI Hardened:** {'YES' if result['dci_hardened'] else 'NO'}",
        f"- **Vendor Detected:** `{result['vendor_detected']}`",
        f"- **Findings:** {result['findings_count']} ({result['critical_count']} critical, {result['high_count']} high)",
        "",
        "## Findings",
        "",
    ]
    if not result["findings"]:
        lines.append("No DCI security findings detected. Configuration meets RFC 9014 & NIST SC-7/SC-8 baseline.")
    else:
        lines.append("| ID | Severity | Finding | Control | Remediation |")
        lines.append("| --- | --- | --- | --- | --- |")
        for f in result["findings"]:
            lines.append(
                f"| `{f['id']}` | {f['severity'].upper()} | {f['title']} | {f['control']} | {f['remediation']} |"
            )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/dci-multisite-stretch/audit")
async def api_dci_multisite_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    cfg = str(body.get("config_text") or "")
    if not cfg.strip():
        raise ApiError(400, "invalid_parameter", "config_text is required")
    res = audit_dci_multisite_stretch(cfg, vendor=body.get("vendor"))
    return JSONResponse(res)


@router.post("/network/dci-multisite-stretch/audit.md")
async def ui_dci_multisite_audit_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_dci_multisite_stretch(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported DCI & Multi-Site Stretch Security Audit ({res['score']}/100)")
    return Response(
        render_dci_multisite_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-dci-multisite-stretch-audit.md"'},
    )
