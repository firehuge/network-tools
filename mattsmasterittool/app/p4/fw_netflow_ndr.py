"""Network Telemetry, NetFlow/IPFIX, sFlow, SPAN/TAP & NDR Readiness Auditor (OMB M-21-31 / NIST SI-4).

Audits network flow telemetry and passive NDR packet-capture readiness across Cisco IOS-XE/NX-OS,
Palo Alto PAN-OS, FortiGate, Juniper Junos, MikroTik, and VyOS/Linux:
- Modern NetFlow v9, IPFIX (RFC 7011), or sFlow v5 export (flagging legacy v5-only or absent flow export).
- Bidirectional (ingress + egress) flow capture on perimeter and core interfaces.
- Passive SPAN / RSPAN / ERSPAN / TAP mirroring or NDR sensor integration (Zeek, Suricata, Corelight, ExtraHop).
- Tuned active & inactive flow cache timeouts for timely C2 / exfiltration visibility.
- Dedicated collector destination & pinned source interface/VRF for forensic attribution.
- Protected transport (DTLS/TLS/IPsec) or periodic IPFIX template refresh & synchronized timestamps.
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

COLS_NETFLOW_NDR = (
    ("vendor", "Detected or specified network device vendor"),
    ("telemetry_score", "OMB M-21-31 & NIST SI-4 network telemetry/NDR score (0-100)", "int"),
    ("telemetry_grade", "Network telemetry readiness letter grade (A-F)"),
    ("ndr_visibility_ready", "Whether the device meets OMB M-21-31 EL2/EL3 flow & NDR baseline", "bool"),
    ("checks", "Per-control NetFlow/IPFIX & NDR check outcomes", "list"),
    ("recommendations", "Prioritized network telemetry hardening actions", "list"),
    ("generated_at", "UTC ISO timestamp of evaluation"),
)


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


def _detect_vendor(text: str, hint: str = "") -> str:
    h = (hint or "").strip().lower()
    if h:
        return h
    low = text.lower()
    if any(k in low for k in ("flow exporter", "flow monitor", "monitor session", "ip flow monitor", "cisco")):
        return "cisco"
    if any(k in low for k in ("config system netflow", "config system sflow", "fortigate")):
        return "fortigate"
    if any(k in low for k in ("set deviceconfig setting netflow", "netflow-profile", "pan-os")):
        return "panos"
    if any(k in low for k in ("forwarding-options sampling", "port-mirroring", "junos", "juniper")):
        return "junos"
    if any(k in low for k in ("set system flow-accounting", "vyos", "sflow")):
        return "vyos"
    if any(k in low for k in ("/ip traffic-flow", "mikrotik")):
        return "mikrotik"
    return "generic"


def audit_netflow_ndr(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit NetFlow/IPFIX, sFlow, SPAN/TAP & NDR sensor readiness against OMB M-21-31 & NIST SI-4."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty network telemetry / NetFlow / SPAN configuration text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    v5_only = bool(re.search(r"\b(?:export-protocol\s+netflow-v5|ip\s+flow-export\s+version\s+5|version\s+5)\b", low)) and not bool(
        re.search(r"\b(?:ipfix|netflow-v9|version\s+9|sflow)\b", low)
    )
    modern_flow = (
        bool(re.search(r"\b(?:ipfix|netflow-v9|version\s+9|sflow|flow\s+exporter|config\s+system\s+netflow|netflow-profile|flow-accounting|traffic-flow)\b", low))
        and not v5_only
    )

    bidir_flow = bool(
        re.search(r"\b(?:input\b.{0,120}\boutput|ingress.{0,120}\begress|direction\s+both|monitor.{0,40}\bboth\b|netflow-sampler\s+both)\b", low, re.DOTALL)
    )

    ndr_span = bool(
        re.search(
            r"\b(?:monitor\s+session|erspan|rspan|port-mirroring|span\b|network\s+tap|zeek|suricata|corelight|extrahop|darktrace|vectra|ndr[-_]?sensor)\b",
            low,
        )
    )

    timeouts_ok = bool(
        re.search(
            r"\b(?:cache\s+timeout\s+active|active[-_]?flow[-_]?timeout|active[-_]?timeout|inactive[-_]?timeout|flow[-_]?active[-_]?timeout)\b",
            low,
        )
    )

    collector_src = bool(
        re.search(
            r"\b(?:source\s+loopback|source-ip|source-interface|collector-ip|destination\s+\d+\.\d+\.\d+\.\d+|set\s+collector-ip|vrf\s+\S+)\b",
            low,
        )
    )

    transport_sec = bool(
        re.search(
            r"\b(?:dtls|tls|ipsec|template\s+data\s+timeout|template-tx-timeout|option\s+exporter-stats|ntp\s+authenticate)\b",
            low,
        )
    )

    checks: list[dict[str, Any]] = [
        {
            "check": "ipfix_or_netflow_v9_enabled",
            "status": "pass" if modern_flow else "fail",
            "detail": (
                "Modern IPFIX (RFC 7011), NetFlow v9, or sFlow v5 telemetry export enabled"
                if modern_flow
                else "Legacy NetFlow v5-only or missing IPFIX/NetFlow v9/sFlow telemetry exporter"
            ),
        },
        {
            "check": "ingress_and_egress_flow_capture",
            "status": "pass" if bidir_flow else "fail",
            "detail": (
                "Bidirectional (ingress + egress) flow capture configured for full lateral/exfil visibility"
                if bidir_flow
                else "Bidirectional (ingress + egress) flow monitoring not detected"
            ),
        },
        {
            "check": "span_erspan_tap_ndr_mirror",
            "status": "pass" if ndr_span else "warn",
            "detail": (
                "Passive SPAN/ERSPAN/TAP mirroring or NDR sensor (Zeek/Suricata/Corelight) configured"
                if ndr_span
                else "No passive SPAN/ERSPAN/TAP packet mirroring or NDR sensor integration detected"
            ),
        },
        {
            "check": "active_inactive_flow_timeouts",
            "status": "pass" if timeouts_ok else "warn",
            "detail": (
                "Tuned active/inactive flow cache timeouts configured for timely C2 session reporting"
                if timeouts_ok
                else "Active/inactive flow cache timeouts not explicitly tuned"
            ),
        },
        {
            "check": "dedicated_collector_source_interface",
            "status": "pass" if collector_src else "warn",
            "detail": (
                "Dedicated flow collector IP and pinned source interface/VRF configured"
                if collector_src
                else "Dedicated collector destination or pinned source Loopback/VRF not detected"
            ),
        },
        {
            "check": "encrypted_or_tamper_evident_transport",
            "status": "pass" if transport_sec else "warn",
            "detail": (
                "Protected telemetry transport (DTLS/TLS/IPsec) or periodic IPFIX template refresh configured"
                if transport_sec
                else "No DTLS/TLS/IPsec transport protection or IPFIX template refresh timeout detected"
            ),
        },
    ]

    weights = {
        "ipfix_or_netflow_v9_enabled": (25, "Upgrade from legacy NetFlow v5 to IPFIX (RFC 7011) or NetFlow v9 for IPv6, VRF, and L7 visibility (OMB M-21-31)."),
        "ingress_and_egress_flow_capture": (20, "Enable both ingress and egress flow monitoring on perimeter and core interfaces to detect exfiltration."),
        "span_erspan_tap_ndr_mirror": (20, "Configure SPAN/ERSPAN or optical TAP mirroring to a passive NDR sensor (Zeek/Suricata/Corelight)."),
        "active_inactive_flow_timeouts": (15, "Set active flow cache timeout to 60s and inactive timeout to 15s so long-lived C2 beacons report promptly."),
        "dedicated_collector_source_interface": (10, "Pin flow export to a dedicated Loopback/OOB source interface and management VRF for clean collector attribution."),
        "encrypted_or_tamper_evident_transport": (10, "Protect telemetry export over IPsec/DTLS/TLS and configure periodic IPFIX template refreshes."),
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
        "vendor": v_used,
        "telemetry_score": score,
        "telemetry_grade": _grade(score),
        "ndr_visibility_ready": modern_flow and bidir_flow and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_netflow_ndr_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Network Telemetry, NetFlow/IPFIX & NDR Readiness Audit (OMB M-21-31 / NIST SP 800-53 SI-4)",
        "",
        f"- **Vendor:** `{res['vendor']}` | **Telemetry Score:** **{res['telemetry_score']} / 100 ({res['telemetry_grade']})**",
        f"- **OMB M-21-31 / NDR Visibility Ready:** `{'YES' if res['ndr_visibility_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/netflow-ndr/audit")
async def api_network_netflow_ndr_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_netflow_ndr(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/netflow-ndr/audit.md")
async def ui_network_netflow_ndr_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_netflow_ndr(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported NetFlow/IPFIX & NDR audit ({res['vendor']}, {res['telemetry_score']}/100)")
    return Response(
        render_netflow_ndr_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-netflow-ndr-audit.md"'},
    )
