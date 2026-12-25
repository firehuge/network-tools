"""Firewall & Network Pre-Change Blast-Radius, Regression & CAB Risk Gate (NIST CM-3/CM-4 / PCI-DSS 4.0).

Analyzes proposed firewall or router configuration diffs / change sets before deployment across
PAN-OS, FortiGate, Cisco IOS-XE/NX-OS, Juniper Junos, pfSense, and VyOS:
- High-risk perimeter exposure additions (opening any/0.0.0.0/0 or SSH/RDP/SMB/DB to untrust/WAN).
- Security-control regressions (removing IPS/AV/URL/TLS inspection, disabling logging, weakening crypto).
- Management-plane & routing lockout blast radius (touching BGP, default route, VTY/SSH, or mgmt VRF).
- Broad catch-all / rule-shadowing insertions (permit ip any any / allow-all rules).
- Change governance metadata (CAB ticket ID, rollback plan, or commit-confirmed safety timer).
- Computes deterministic CAB safety score (0-100), blast_radius_tier (LOW/MEDIUM/HIGH/CRITICAL), and go/no-go gate.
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

COLS_CHANGE_BLAST_RADIUS = (
    ("vendor", "Detected or specified network device vendor"),
    ("change_safety_score", "Pre-change CAB safety score (0-100; higher is safer)", "int"),
    ("change_grade", "Pre-change CAB safety letter grade (A-F)"),
    ("blast_radius_tier", "Estimated blast radius tier (LOW, MEDIUM, HIGH, CRITICAL)"),
    ("safe_for_cab_approval", "Whether change passes automated NIST CM-3/CM-4 CAB risk gate", "bool"),
    ("checks", "Per-control pre-change blast-radius check outcomes", "list"),
    ("recommendations", "Prioritized pre-change CAB mitigation & rollback actions", "list"),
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


def _tier(score: int) -> str:
    if score >= 85:
        return "LOW"
    if score >= 70:
        return "MEDIUM"
    if score >= 50:
        return "HIGH"
    return "CRITICAL"


def _detect_vendor(text: str, hint: str = "") -> str:
    h = (hint or "").strip().lower()
    if h:
        return h
    low = text.lower()
    if any(k in low for k in ("set rulebase", "delete rulebase", "pan-os", "profile-setting")):
        return "panos"
    if any(k in low for k in ("config firewall policy", "fortigate")):
        return "fortigate"
    if any(k in low for k in ("ip access-list", "router bgp", "line vty", "ios-xe")):
        return "cisco"
    if any(k in low for k in ("commit confirmed", "set security policies", "junos")):
        return "junos"
    if any(k in low for k in ("set firewall", "commit-confirm", "vyos")):
        return "vyos"
    return "generic"


def audit_change_blast_radius(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit a proposed firewall/router config change or diff for blast radius and CAB risk."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty proposed firewall/network configuration diff or change text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    # 1. High-risk exposure additions (any/0.0.0.0/0 + risky ports or untrust allow-any)
    risky_exposure = bool(
        re.search(
            r"(?:^\+|\badd\b|\bset\b|\bpermit\b)[^\n]*(?:untrust|wan|external|0\.0\.0\.0/0)[^\n]*(?:3389|445|22\b|1433|3306|5432|any\s+action\s+allow|permit\s+ip\s+any)",
            low,
            re.MULTILINE,
        )
    ) or bool(re.search(r"\b(?:allow\s+rdp\s+from\s+any|allow\s+ssh\s+from\s+any|permit\s+tcp\s+any\s+any\s+eq\s+(?:22|3389|445))\b", low))

    # 2. Security-control regressions (removing IPS/AV/logging/TLS inspect)
    control_regression = bool(
        re.search(
            r"(?:^-[^\n]*(?:log-setting|ips|antivirus|spyware|decryption|ssl-inspect|snmp-server\s+.*v3|aaa\s+new-model)|\b(?:no\s+logging|disable[-_ ]?(?:ips|logging|antivirus|tls[-_ ]?inspect)|delete\s+[^\n]*(?:log-setting|profile-setting|threat))\b)",
            low,
            re.MULTILINE,
        )
    )

    # 3. Broad catch-all / shadowing insertion
    broad_catchall = bool(
        re.search(r"\b(?:permit\s+ip\s+any\s+any|source\s+any.{0,30}destination\s+any.{0,30}action\s+allow|set\s+action\s+accept\s+.*srcaddr\s+all)\b", low)
    )

    # 4. Management-plane / routing lockout risk without confirmed-rollback
    touches_critical_plane = bool(
        re.search(r"\b(?:router\s+bgp|ip\s+route\s+0\.0\.0\.0|line\s+vty|mgmt[-_ ]?intf|no\s+ip\s+ssh|delete\s+routing)\b", low)
    )
    has_rollback_guard = bool(
        re.search(r"\b(?:commit[-_ ]?confirm|rollback|revert|checkpoint|config[-_ ]?backup|archive\s+path|reload\s+in)\b", low)
    )
    lockout_safe = (not touches_critical_plane) or has_rollback_guard

    # 5. Change governance metadata (CAB / CHG ticket / peer review)
    has_cab_meta = bool(
        re.search(r"\b(?:chg[-_ ]?\d+|cab[-_ ]?(?:id|approved|ticket)|change[-_ ]?(?:id|ticket|window)|ticket[-_ ]?#?\d+|approved[-_ ]?by)\b", low)
    )

    # 6. Logging preserved on new rules
    has_rule_logging = bool(
        re.search(r"\b(?:log-setting|logtraffic|log-end|session-init|log\b|syslog|siem)\b", low)
    ) and not control_regression

    checks: list[dict[str, Any]] = [
        {
            "check": "no_high_risk_perimeter_exposure_added",
            "status": "pass" if not risky_exposure else "fail",
            "detail": (
                "No high-risk WAN/untrust exposure (RDP/SMB/SSH/DB or allow-any) introduced"
                if not risky_exposure
                else "Proposed change opens high-risk ports (SSH/RDP/SMB/DB) or allow-any from untrust/WAN"
            ),
        },
        {
            "check": "no_security_control_regressions",
            "status": "pass" if not control_regression else "fail",
            "detail": (
                "No removal of IPS/AV/TLS inspection, AAA, or logging controls detected"
                if not control_regression
                else "Proposed change removes or disables IPS/AV/TLS inspection, AAA, or logging controls"
            ),
        },
        {
            "check": "no_broad_any_any_shadowing_rule",
            "status": "pass" if not broad_catchall else "fail",
            "detail": (
                "No overly broad permit-any-any / allow-all rule shadowing detected"
                if not broad_catchall
                else "Broad any-to-any allow rule detected (risks shadowing downstream deny rules)"
            ),
        },
        {
            "check": "lockout_and_rollback_safety_guard",
            "status": "pass" if lockout_safe else "fail",
            "detail": (
                "Rollback/commit-confirmed safety guard present (or change does not touch BGP/default-route/mgmt plane)"
                if lockout_safe
                else "Change modifies BGP, default route, or management plane without commit-confirmed / rollback guard"
            ),
        },
        {
            "check": "cab_ticket_and_change_governance",
            "status": "pass" if has_cab_meta else "warn",
            "detail": (
                "CAB ticket / change-window approval metadata included in change set"
                if has_cab_meta
                else "No CAB ticket ID (CHG-####) or change-window approval reference found"
            ),
        },
        {
            "check": "rule_logging_enabled_on_change",
            "status": "pass" if has_rule_logging else "warn",
            "detail": (
                "Session/rule logging preserved on proposed policy changes"
                if has_rule_logging
                else "No rule/session logging directive detected on proposed change"
            ),
        },
    ]

    weights = {
        "no_high_risk_perimeter_exposure_added": (25, "Block or restrict untrust/WAN exposure of SSH/RDP/SMB/DB ports to explicit source CIDRs or ZTNA/bastion."),
        "no_security_control_regressions": (25, "Restore removed IPS/AV/TLS inspection, AAA, or SIEM logging directives before CAB approval."),
        "no_broad_any_any_shadowing_rule": (20, "Replace permit-any-any rule with least-privilege source/destination/application tuples to prevent shadowing."),
        "lockout_and_rollback_safety_guard": (15, "Use commit-confirmed, config checkpoint, or `reload in` rollback timer when modifying BGP, default routes, or management VTY/SSH."),
        "cab_ticket_and_change_governance": (10, "Attach a valid CAB change ticket ID (e.g., CHG-12345) and maintenance window reference (NIST CM-3)."),
        "rule_logging_enabled_on_change": (5, "Enable session-end/deny logging forwarded to SIEM on every newly added security rule."),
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
        "change_safety_score": score,
        "change_grade": _grade(score),
        "blast_radius_tier": _tier(score),
        "safe_for_cab_approval": (not risky_exposure) and (not control_regression) and (not broad_catchall) and lockout_safe and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_change_blast_radius_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Firewall & Network Pre-Change Blast-Radius & CAB Risk Audit (NIST CM-3/CM-4)",
        "",
        f"- **Vendor:** `{res['vendor']}` | **CAB Safety Score:** **{res['change_safety_score']} / 100 ({res['change_grade']})** | **Blast Radius:** `{res['blast_radius_tier']}`",
        f"- **Safe for Automated CAB Approval:** `{'YES' if res['safe_for_cab_approval'] else 'NO'}`",
        "",
        "| Check | Status | Detail |",
        "| --- | --- | --- |",
    ]
    for c in res.get("checks") or []:
        lines.append(f"| `{c['check']}` | {str(c['status']).upper()} | {c['detail']} |")
    if res.get("recommendations"):
        lines.extend(["", "## Required CAB Mitigations", ""])
        for r in res["recommendations"]:
            lines.append(f"- {r}")
    lines.append("")
    return "\n".join(lines)


@router.post("/api/v1/network/change-blast-radius/audit")
async def api_network_change_blast_radius_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_change_blast_radius(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/change-blast-radius/audit.md")
async def ui_network_change_blast_radius_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_change_blast_radius(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported pre-change blast-radius CAB audit ({res['vendor']}, {res['change_safety_score']}/100, {res['blast_radius_tier']})")
    return Response(
        render_change_blast_radius_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-change-blast-radius-audit.md"'},
    )
