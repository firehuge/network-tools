"""Multi-Vendor Firewall High-Availability (HA), Failover & DR Readiness Auditor.

Audits HA/clustering/VRRP/HSRP configurations across PAN-OS, FortiGate, Junos, pfSense,
Cisco IOS-XE, VyOS, and MikroTik against NIST SP 800-34 (Contingency Planning) & CP-10:
- Verifies HA clustering is configured and enabled.
- Verifies session/state synchronization for hitless failover.
- Verifies HA link / control-plane encryption or authentication.
- Verifies interface/link monitoring (prevents black-hole failover).
- Flags risky aggressive preemption without hold-down timers.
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

COLS_HA_DR = (
    ("vendor", "Detected or specified firewall/router vendor"),
    ("ha_detected", "Whether High-Availability / VRRP / HSRP / CARP clustering was detected", "bool"),
    ("ha_score", "NIST SP 800-34 / CP-10 HA & DR readiness score (0-100)", "int"),
    ("ha_grade", "HA readiness letter grade (A-F)"),
    ("ha_failover_ready", "Whether the firewall meets hitless HA/DR failover readiness", "bool"),
    ("checks", "Per-control HA/DR check outcomes", "list"),
    ("recommendations", "Prioritized HA/DR hardening actions", "list"),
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
    if "high-availability" in low and ("ha1" in low or "deviceconfig" in low):
        return "panos"
    if "config system ha" in low or "set session-pickup" in low:
        return "fortigate"
    if "chassis cluster" in low or "redundancy-group" in low:
        return "junos"
    if "<hasync>" in low or "<carp>" in low:
        return "pfsense"
    if "standby " in low or "vrrp " in low and "interface " in low:
        return "iosxe"
    if "set high-availability vrrp" in low:
        return "vyos"
    if "/interface vrrp" in low:
        return "mikrotik"
    return "generic"


def audit_ha_dr_readiness(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit firewall/router HA & DR failover readiness against NIST SP 800-34 / CP-10."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty firewall/router configuration text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    ha_detected = bool(re.search(r"\b(?:high-availability|config\s+system\s+ha|chassis\s+cluster|<hasync>|standby\s+\d+|vrrp|carp)\b", low))
    state_sync = bool(re.search(r"\b(?:state-synchronization|session-pickup\s+enable|ha2|pfsync|synchronizeconfig|sync-interface|control-link)\b", low))
    ha_auth_enc = bool(re.search(r"\b(?:encryption\s+enabled|set\s+encryption\s+enable|authentication\s+md5|authentication\s+ah|set\s+password|ha1.*encryption|preshared-key|<password>)\b", low))
    link_mon = bool(re.search(r"\b(?:link-monitoring|path-monitoring|set\s+monitor\b|interface-monitor|track\s+\d+|health-check)\b", low))
    backup_link = bool(re.search(r"\b(?:ha1-backup|ha2-backup|hbdev\s+\S+\s+\d+\s+\S+|secondary-heartbeat|backup-peer)\b", low))
    preempt_on = bool(re.search(r"\b(?:preemptive\s+yes|set\s+override\s+enable|standby\s+\d+\s+preempt(?!\s+delay))\b", low))

    checks: list[dict[str, Any]] = [
        {"check": "ha_cluster_configured", "status": "pass" if ha_detected else "fail", "detail": "HA/VRRP/HSRP/CARP cluster detected" if ha_detected else "No HA/failover clustering configuration detected"},
        {"check": "stateful_session_sync", "status": "pass" if state_sync else "fail", "detail": "Stateful session/config synchronization enabled" if state_sync else "Stateful session synchronization missing (failover drops active sessions)"},
        {"check": "ha_link_encryption_auth", "status": "pass" if ha_auth_enc else "warn", "detail": "HA control-plane encryption/authentication configured" if ha_auth_enc else "HA heartbeat link lacks explicit encryption/authentication"},
        {"check": "interface_link_monitoring", "status": "pass" if link_mon else "fail", "detail": "Upstream interface/path health monitoring configured" if link_mon else "No interface/path monitoring configured (risk of silent black-hole)"},
        {"check": "redundant_ha_heartbeat", "status": "pass" if backup_link else "warn", "detail": "Dedicated backup HA heartbeat link configured" if backup_link else "Single HA heartbeat link (no HA1/HA2 backup link)"},
        {"check": "preemption_flap_guard", "status": "warn" if preempt_on else "pass", "detail": "Immediate preemption enabled without hold-down delay (risk of failover flapping)" if preempt_on else "Preemption flap-guard posture acceptable"},
    ]

    penalty = 0
    recs: list[str] = []
    weights = {
        "ha_cluster_configured": (40, "Deploy active/passive or active/active HA clustering for NIST SP 800-34 continuity."),
        "stateful_session_sync": (20, "Enable HA2 / session-pickup / pfsync stateful synchronization for hitless failover."),
        "ha_link_encryption_auth": (12, "Enable encryption/authentication on HA1/heartbeat links to prevent cluster spoofing."),
        "interface_link_monitoring": (18, "Configure link/path monitoring on transit interfaces so dead uplinks trigger failover."),
        "redundant_ha_heartbeat": (10, "Configure a secondary HA1-backup / dual-heartbeat link to prevent split-brain."),
        "preemption_flap_guard": (8, "Disable aggressive preemption or configure a hold-down delay to prevent failover flapping."),
    }
    for chk in checks:
        if chk["status"] != "pass":
            pen, rec = weights[chk["check"]]
            penalty += pen
            recs.append(rec)

    score = max(0, 100 - min(100, penalty))
    fail_cnt = sum(1 for c in checks if c["status"] == "fail")
    return {
        "vendor": v_used,
        "ha_detected": ha_detected,
        "ha_score": score,
        "ha_grade": _grade(score),
        "ha_failover_ready": ha_detected and fail_cnt == 0 and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_ha_dr_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# NIST SP 800-34 / CP-10 Firewall High-Availability & DR Readiness Audit",
        "",
        f"- **Vendor:** `{res['vendor']}` | **HA Detected:** `{'YES' if res['ha_detected'] else 'NO'}`",
        f"- **HA/DR Readiness Score:** **{res['ha_score']} / 100 ({res['ha_grade']})** | **Failover Ready:** `{'YES' if res['ha_failover_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/ha-dr/audit")
async def api_network_ha_dr_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_ha_dr_readiness(str(body.get("config_text") or ""), vendor=str(body.get("vendor") or ""))
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/ha-dr/audit.md")
async def ui_network_ha_dr_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_ha_dr_readiness(str(form.get("config_text") or ""), vendor=str(form.get("vendor") or ""))
    audit(u, f"Exported NIST SP 800-34 HA/DR audit ({res['vendor']}, score {res['ha_score']})")
    return Response(
        render_ha_dr_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-ha-dr-audit.md"'},
    )
