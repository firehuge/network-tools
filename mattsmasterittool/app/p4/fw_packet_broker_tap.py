"""Network Packet Broker (NPB), Passive TAP/SPAN & Visibility Fabric Auditor (NIST SI-4 / TIC 3.0).

Audits Gigamon GigaVUE, Arista DANZ, Keysight/Ixia Vision, and Cisco SPAN/ERSPAN configs:
- Active passive-TAP / SPAN / ERSPAN mirroring covering critical network chokepoints.
- Deduplication, packet slicing & tool-farm load balancing preventing IDS/NDR drop-blindness.
- Out-of-band TLS decryption offload & PII/PCI payload masking on sensitive segments.
- Receive-only / unidirectional tool ports blocking injection back into production traffic.
- Dedicated OOB management & TACACS+/RBAC access control on packet brokers.
- TAP link-down, buffer-drop, and policy-tamper syslog forwarding to SIEM.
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

COLS_PACKET_BROKER_TAP = (
    ("vendor", "Detected or specified NPB / TAP / SPAN platform"),
    ("visibility_score", "NIST SI-4 / CISA TIC 3.0 visibility fabric security score (0-100)", "int"),
    ("visibility_grade", "Visibility fabric security letter grade (A-F)"),
    ("tic3_visibility_ready", "Whether NPB/TAP/SPAN visibility meets NIST SI-4 & TIC 3.0 baseline", "bool"),
    ("checks", "Per-control NPB, TAP, masking & tool-port check outcomes", "list"),
    ("recommendations", "Prioritized visibility fabric hardening actions", "list"),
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
    if any(k in low for k in ("gigavue", "gigamon", "gsop", "port-group")):
        return "gigamon_gigavue"
    if any(k in low for k in ("tap aggregation", "danz", "arista")):
        return "arista_danz"
    if any(k in low for k in ("monitor session", "erspan", "span")):
        return "cisco_span_erspan"
    if any(k in low for k in ("ixia", "keysight", "vision-one")):
        return "keysight_vision"
    return "generic"


def audit_packet_broker_tap(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit NPB, passive TAP/SPAN mirroring, dedup, masking, rx-only ports, and SIEM logs."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty NPB / TAP / SPAN visibility configuration text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    span_disabled = bool(re.search(r"\bno\s+monitor\s+session\b|\bspan\s+disable\b", low))
    tap_mirroring = (
        bool(
            re.search(
                r"\b(?:monitor\s+session|erspan|optical-tap|passive-tap|tap\s+aggregation|network-port)\b",
                low,
            )
        )
        and not span_disabled
    )

    dedup_and_lb = bool(
        re.search(r"\b(?:dedup|deduplication|load-balance|port-group|tool-group|packet-slicing)\b", low)
    )

    tls_and_masking = bool(
        re.search(r"\b(?:ssl-decrypt|tls-decrypt|payload-mask|pii-mask|data-masking|header-strip)\b", low)
    )

    unidirectional_ports = bool(
        re.search(r"\b(?:rx-only|tx-disable|unidirectional|receive-only|tool-port)\b", low)
    )

    oob_rbac = bool(
        re.search(r"\b(?:tacacs|radius|oob-mgmt|vrf\s+mgmt|rbac|mfa)\b", low)
    )

    visibility_logging = bool(
        re.search(r"\b(?:syslog|siem|logging\s+host|drop-alert|link-down-trap)\b", low)
    )

    checks: list[dict[str, Any]] = [
        {
            "check": "passive_tap_or_erspan_chokepoint_mirroring",
            "status": "pass" if tap_mirroring else "fail",
            "detail": (
                "Passive TAP / SPAN / ERSPAN mirroring active on critical network chokepoints"
                if tap_mirroring
                else "TAP / SPAN / ERSPAN mirroring disabled or missing (blind-spot risk)"
            ),
        },
        {
            "check": "deduplication_and_tool_farm_load_balancing",
            "status": "pass" if dedup_and_lb else "fail",
            "detail": (
                "Packet deduplication and IDS/NDR tool-farm load balancing configured"
                if dedup_and_lb
                else "Packet deduplication / tool-farm load balancing not detected"
            ),
        },
        {
            "check": "unidirectional_rx_only_tool_port_isolation",
            "status": "pass" if unidirectional_ports else "fail",
            "detail": (
                "Unidirectional / receive-only (`rx-only` / `tx-disable`) tool ports prevent production injection"
                if unidirectional_ports
                else "Unidirectional / receive-only tool port isolation not detected"
            ),
        },
        {
            "check": "oob_tls_decryption_and_pii_masking",
            "status": "pass" if tls_and_masking else "warn",
            "detail": (
                "Out-of-band TLS decryption offload and PII/PCI payload masking configured"
                if tls_and_masking
                else "TLS decryption offload / PII payload masking not detected"
            ),
        },
        {
            "check": "npb_oob_management_and_tacacs_rbac",
            "status": "pass" if oob_rbac else "warn",
            "detail": (
                "Packet broker management isolated on OOB VRF with TACACS+/RBAC"
                if oob_rbac
                else "Packet broker OOB management / TACACS+ RBAC not detected"
            ),
        },
        {
            "check": "tap_drop_and_tamper_alerts_to_siem",
            "status": "pass" if visibility_logging else "warn",
            "detail": (
                "TAP link-down, packet-drop, and config-change alerts forwarded to SIEM"
                if visibility_logging
                else "Visibility fabric SIEM alerting not detected"
            ),
        },
    ]

    weights = {
        "passive_tap_or_erspan_chokepoint_mirroring": (30, "Deploy passive optical/copper TAPs or dedicated ERSPAN sessions across north-south and east-west chokepoints (NIST SI-4)."),
        "deduplication_and_tool_farm_load_balancing": (20, "Enable NPB packet deduplication and hash-based load balancing across IDS/NDR/DLP tool farms."),
        "unidirectional_rx_only_tool_port_isolation": (20, "Enforce `tx-disable` / `rx-only` unidirectional isolation on all tap/tool ports to block packet injection into production."),
        "oob_tls_decryption_and_pii_masking": (10, "Configure out-of-band TLS decryption offload with PCI/HIPAA/PII payload masking for compliance."),
        "npb_oob_management_and_tacacs_rbac": (10, "Isolate packet-broker administration on a dedicated OOB VRF with TACACS+/MFA RBAC."),
        "tap_drop_and_tamper_alerts_to_siem": (10, "Forward NPB buffer-drop, TAP link-down, and map-change syslogs to SIEM."),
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
        "visibility_score": score,
        "visibility_grade": _grade(score),
        "tic3_visibility_ready": tap_mirroring and dedup_and_lb and unidirectional_ports and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_packet_broker_tap_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Network Packet Broker (NPB), TAP/SPAN & Visibility Fabric Audit (NIST SI-4 / TIC 3.0)",
        "",
        f"- **Platform:** `{res['vendor']}` | **Visibility Score:** **{res['visibility_score']} / 100 ({res['visibility_grade']})**",
        f"- **NIST SI-4 / CISA TIC 3.0 Ready:** `{'YES' if res['tic3_visibility_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/packet-broker-tap/audit")
async def api_network_packet_broker_tap_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_packet_broker_tap(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/packet-broker-tap/audit.md")
async def ui_network_packet_broker_tap_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_packet_broker_tap(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported NPB/TAP visibility audit ({res['vendor']}, {res['visibility_score']}/100)")
    return Response(
        render_packet_broker_tap_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-packet-broker-tap-audit.md"'},
    )
