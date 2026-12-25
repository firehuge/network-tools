"""East-West Microsegmentation & Zero-Trust Lateral-Movement Auditor (NIST SP 800-207 / CISA ZTMM).

Audits data-center and hybrid-cloud east-west microsegmentation policies across VMware NSX,
Cisco ACI, Illumio, Akamai Guardicore, Palo Alto VM-Series, and FortiGate internal segmentation:
- Default-deny east-west baseline (flagging flat any-to-any / permit ip any any inter-tier rules).
- Lateral-movement admin protocol blocking (SMB 445, RDP 3389, WinRM 5985/5986, SSH 22 restricted to bastion).
- Workload identity / label / security-tag / EPG-based rules instead of brittle static IP rules only.
- Crown-jewel database tier isolation (restricting DB ports to app tier, blocking web-to-db direct).
- Enforced mode active (flagging policies stuck in monitor/visibility/audit-only mode).
- East-west deny/drop logging enabled for SIEM/NDR lateral-movement alerting.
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

COLS_MICROSEG_EAST_WEST = (
    ("vendor", "Detected or specified microsegmentation platform"),
    ("microseg_score", "NIST SP 800-207 & CISA ZTMM east-west microsegmentation score (0-100)", "int"),
    ("microseg_grade", "Microsegmentation readiness letter grade (A-F)"),
    ("zero_trust_ew_ready", "Whether east-west policy meets NIST SP 800-207 / CISA ZTMM baseline", "bool"),
    ("checks", "Per-control microsegmentation check outcomes", "list"),
    ("recommendations", "Prioritized east-west microsegmentation hardening actions", "list"),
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
    if any(k in low for k in ("nsx", "dfw", "distributed-firewall", "security-group")):
        return "vmware_nsx"
    if any(k in low for k in ("vzbrCP", "epg", "aci", "fvAEPg", "contract")):
        return "cisco_aci"
    if any(k in low for k in ("illumio", "pce", "enforcement_mode")):
        return "illumio"
    if any(k in low for k in ("guardicore", "akamai")):
        return "guardicore"
    if any(k in low for k in ("pan-os", "vm-series", "dynamic-address-group")):
        return "panos"
    if any(k in low for k in ("fortigate", "isFW", "isfw")):
        return "fortigate"
    return "generic"


def audit_microseg_east_west(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit east-west microsegmentation policy against NIST SP 800-207 & CISA ZTMM."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty microsegmentation / east-west firewall policy text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    flat_any = bool(
        re.search(
            r"\b(?:permit\s+ip\s+any\s+any|allow\s+any\s+to\s+any|source\s+any.{0,40}destination\s+any.{0,40}action\s+allow|default[-_ ]?rule\s+allow)\b",
            low,
        )
    )
    default_deny = (
        bool(
            re.search(
                r"\b(?:default[-_ ]?(?:rule|action|policy)\s+(?:deny|drop|reject)|catch[-_ ]?all\s+(?:deny|drop)|implicit[-_ ]?deny|deny\s+any\s+any)\b",
                low,
            )
        )
        and not flat_any
    )

    lateral_ports_restricted = bool(
        re.search(
            r"\b(?:block[-_ ]?(?:smb|rdp|winrm)|deny\s+(?:tcp\s+)?(?:445|3389|5985|5986)|bastion|jump[-_ ]?host|pam[-_ ]?jump|lateral[-_ ]?block)\b",
            low,
        )
    )

    identity_tags = bool(
        re.search(
            r"\b(?:security[-_ ]?tag|dynamic[-_ ]?address[-_ ]?group|epg|label[-_ ]?(?:app|env|role|tier)|workload[-_ ]?identity|spiffe|nsgroup)\b",
            low,
        )
    )

    db_tier_isolated = bool(
        re.search(
            r"\b(?:db[-_ ]?tier|database[-_ ]?(?:tier|zone|epg|group)|app[-_ ]?to[-_ ]?db|5432|3306|1433|1521|27017)\b",
            low,
        )
    ) and not bool(re.search(r"\b(?:web[-_ ]?to[-_ ]?db\s+allow|any[-_ ]?to[-_ ]?db\s+allow)\b", low))

    monitor_only = bool(
        re.search(
            r"\b(?:enforcement[-_ ]?mode\s+(?:visibility[-_ ]?only|monitor[-_ ]?only|idle|audit[-_ ]?only)|mode\s*[:=]\s*(?:monitor|visibility|audit))\b",
            low,
        )
    )
    enforced_mode = (
        bool(
            re.search(
                r"\b(?:enforcement[-_ ]?mode\s+(?:full|selective|enforced)|mode\s*[:=]\s*enforced|action\s+(?:drop|reject|deny))\b",
                low,
            )
        )
        and not monitor_only
    )

    ew_logging = bool(
        re.search(
            r"\b(?:log[-_ ]?(?:deny|drop|rejected|east[-_ ]?west)|logged\s*[:=]\s*true|syslog|siem|flow[-_ ]?log)\b",
            low,
        )
    )

    checks: list[dict[str, Any]] = [
        {
            "check": "east_west_default_deny_baseline",
            "status": "pass" if default_deny else "fail",
            "detail": (
                "Default-deny east-west baseline configured with no flat any-to-any allow rules"
                if default_deny
                else "Flat any-to-any east-west allow rule detected or default-deny catch-all missing"
            ),
        },
        {
            "check": "lateral_movement_admin_ports_restricted",
            "status": "pass" if lateral_ports_restricted else "fail",
            "detail": (
                "Lateral-movement protocols (SMB/RDP/WinRM/SSH) blocked peer-to-peer or restricted to bastion"
                if lateral_ports_restricted
                else "No peer-to-peer SMB/RDP/WinRM restriction or bastion-only admin enforcement detected"
            ),
        },
        {
            "check": "workload_identity_tag_based_policy",
            "status": "pass" if identity_tags else "warn",
            "detail": (
                "Workload identity, security tags, EPGs, or dynamic labels used for east-west segmentation"
                if identity_tags
                else "No workload identity/tag/EPG-based rules detected (static IP-only policies drift)"
            ),
        },
        {
            "check": "database_crown_jewel_tier_isolation",
            "status": "pass" if db_tier_isolated else "warn",
            "detail": (
                "Database/crown-jewel tier isolated to authorized app-tier ports (no direct web-to-db)"
                if db_tier_isolated
                else "Database tier isolation (app-to-db only, blocking direct web-to-db) not detected"
            ),
        },
        {
            "check": "policy_enforcement_mode_active",
            "status": "pass" if enforced_mode else "fail",
            "detail": (
                "Microsegmentation policy is in active enforcement mode (not stuck in monitor/visibility-only)"
                if enforced_mode
                else "Policy appears to be in monitor/visibility/audit-only mode or lacks active drop enforcement"
            ),
        },
        {
            "check": "east_west_deny_logging_enabled",
            "status": "pass" if ew_logging else "warn",
            "detail": (
                "East-west deny/drop logging and flow telemetry enabled for lateral-movement alerting"
                if ew_logging
                else "East-west deny/drop logging to SIEM not detected"
            ),
        },
    ]

    weights = {
        "east_west_default_deny_baseline": (25, "Remove flat any-to-any east-west rules and enforce an explicit default-deny catch-all (NIST SP 800-207)."),
        "lateral_movement_admin_ports_restricted": (20, "Block peer-to-peer SMB (445), RDP (3389), and WinRM (5985/5986) between workloads; require PAM/bastion jump hosts."),
        "policy_enforcement_mode_active": (20, "Transition microsegmentation groups from visibility/monitor-only mode to active drop/reject enforcement."),
        "workload_identity_tag_based_policy": (15, "Bind east-west rules to workload security tags, labels, EPGs, or SPIFFE identities rather than static IPs."),
        "database_crown_jewel_tier_isolation": (10, "Isolate database/crown-jewel tiers so only the application tier can reach DB ports (block direct web-to-db)."),
        "east_west_deny_logging_enabled": (10, "Enable logging on all east-west deny/drop rules and forward to SIEM for immediate lateral-movement alerts."),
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
        "microseg_score": score,
        "microseg_grade": _grade(score),
        "zero_trust_ew_ready": default_deny and lateral_ports_restricted and enforced_mode and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_microseg_east_west_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# East-West Microsegmentation & Zero-Trust Policy Audit (NIST SP 800-207 / CISA ZTMM)",
        "",
        f"- **Platform:** `{res['vendor']}` | **Microsegmentation Score:** **{res['microseg_score']} / 100 ({res['microseg_grade']})**",
        f"- **Zero-Trust East-West Ready:** `{'YES' if res['zero_trust_ew_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/microseg-east-west/audit")
async def api_network_microseg_east_west_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_microseg_east_west(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/microseg-east-west/audit.md")
async def ui_network_microseg_east_west_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_microseg_east_west(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported east-west microsegmentation audit ({res['vendor']}, {res['microseg_score']}/100)")
    return Response(
        render_microseg_east_west_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-microseg-east-west-audit.md"'},
    )
