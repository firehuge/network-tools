"""Multi-Vendor Firewall Migration Readiness & Translation Complexity Auditor.

Assesses migrating firewall configurations across PAN-OS, FortiOS, FTD, BIG-IP,
IOS-XE, pfSense, Junos, and VyOS. Identifies vendor-specific constructs that
require manual engineering (App-ID/User-ID, VSYS/VDOM multi-tenancy, iRules,
EDLs/FQDN objects, NAT64/hairpin NAT, policy-based VPNs) and outputs a phased
cutover readiness score and engineering effort estimate.
"""
from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

SUPPORTED_VENDORS = ("panos", "fortios", "ftd", "bigip", "iosxe", "pfsense", "junos", "vyos")

COLS_VENDOR_MIGRATION = [
    ("source_vendor", "Source firewall platform", "text"),
    ("target_vendor", "Target firewall platform", "text"),
    ("readiness_score", "Automated migration readiness score (0-100)", "int"),
    ("complexity_tier", "Migration complexity tier (low/medium/high/complex)", "text"),
    ("estimated_hours", "Estimated engineering hours for translation & cutover", "int"),
    ("manual_review_items", "Count of vendor-specific constructs requiring manual translation", "int"),
]

_CONSTRUCT_CHECKS: list[tuple[str, str, int, int, str]] = [
    ("multi_tenant_vsys_vdom", r"(?i)\b(vsys|vdom|context\s+\w+|route-domain)\b", 15, 8, "Multi-tenant VSYS/VDOM/context boundaries require manual target tenant mapping"),
    ("l7_appid_userid", r"(?i)\b(application-group|app-id|user-id|fsso|identity-policy)\b", 15, 6, "L7 App-ID/User-ID identity policies need target signature & directory re-binding"),
    ("custom_irules_lua", r"(?i)\b(ltm\s+rule|when\s+HTTP_REQUEST|lua-script)\b", 20, 12, "Custom BIG-IP iRules/Lua scripts cannot be auto-translated and require redesign"),
    ("dynamic_edl_fqdn", r"(?i)\b(external-list|edl|fqdn|threat-feed|dynamic-address)\b", 10, 4, "External Dynamic Lists (EDLs) and FQDN objects require target feed verification"),
    ("complex_nat_hairpin", r"(?i)\b(nat64|bi-directional|twice\s+nat|hairpin|vipgrp)\b", 12, 6, "Twice-NAT / NAT64 / hairpin NAT rules require stateful packet-flow validation"),
    ("policy_based_ipsec", r"(?i)\b(crypto\s+map|phase2-interface|proxy-id)\b", 10, 4, "Policy-based IPsec tunnels should be converted to route-based VTI/BGP during cutover"),
]


def assess_vendor_migration(
    config_text: str,
    source_vendor: str = "panos",
    target_vendor: str = "fortios",
) -> dict[str, Any]:
    src = source_vendor.strip().lower() if source_vendor else "panos"
    dst = target_vendor.strip().lower() if target_vendor else "fortios"
    text = config_text or ""

    blockers: list[dict[str, Any]] = []
    penalty = 0
    hours = 8  # baseline lab validation & cutover prep

    if src == dst:
        return {
            "source_vendor": src,
            "target_vendor": dst,
            "readiness_score": 100,
            "complexity_tier": "low",
            "estimated_hours": 4,
            "manual_review_items": 0,
            "construct_findings": [],
            "cutover_phases": [
                "1. Export & validate golden config snapshot",
                "2. Stage hardware/VM upgrade in maintenance window",
                "3. Verify BGP/IPsec/HA state and retain rollback snapshot",
            ],
        }

    for key, pat, pen, hrs, note in _CONSTRUCT_CHECKS:
        matches = re.findall(pat, text)
        if matches:
            penalty += pen
            hours += hrs
            blockers.append({
                "construct": key,
                "occurrences": len(matches),
                "added_hours": hrs,
                "guidance": note,
            })

    line_count = len([ln for ln in text.splitlines() if ln.strip()])
    hours += min(40, line_count // 250)
    score = max(0, 100 - min(85, penalty))
    tier = "low" if score >= 85 else ("medium" if score >= 65 else ("high" if score >= 45 else "complex"))

    return {
        "source_vendor": src,
        "target_vendor": dst,
        "readiness_score": score,
        "complexity_tier": tier,
        "estimated_hours": hours,
        "manual_review_items": len(blockers),
        "construct_findings": blockers,
        "cutover_phases": [
            f"1. Parse & normalize {src.upper()} objects/zones/NAT into canonical schema",
            f"2. Manually translate {len(blockers)} vendor-specific construct(s) for {dst.upper()}",
            "3. Run Pre-Change Blast-Radius Simulator & Rulebase Hygiene cleanup",
            "4. Parallel shadow-test in lab, execute staged CAB cutover with verified rollback CLI",
        ],
    }


def render_vendor_migration_markdown(res: dict[str, Any]) -> str:
    lines = [
        f"# Firewall Migration Readiness: `{res['source_vendor'].upper()}` -> `{res['target_vendor'].upper()}`",
        f"- **Readiness Score:** `{res['readiness_score']}/100` | **Complexity:** `{res['complexity_tier'].upper()}` | **Est. Engineering Effort:** `{res['estimated_hours']} hrs`",
        f"- **Manual Review Constructs:** `{res['manual_review_items']}`",
        "",
    ]
    for b in res["construct_findings"]:
        lines.append(f"- **`{b['construct']}`** ({b['occurrences']} hit(s), +{b['added_hours']}h): {b['guidance']}")
    lines.append("")
    lines.append("## Phased Cutover Plan")
    for step in res["cutover_phases"]:
        lines.append(f"- {step}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/vendor-migration-readiness/assess")
async def api_assess_migration(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = assess_vendor_migration(
        body.get("config_text", ""),
        body.get("source_vendor", "panos"),
        body.get("target_vendor", "fortios"),
    )
    return JSONResponse(res)


@router.post("/network/vendor-migration-readiness/assess.md")
async def ui_assess_migration_md(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = assess_vendor_migration(
        body.get("config_text", ""),
        body.get("source_vendor", "panos"),
        body.get("target_vendor", "fortios"),
    )
    return PlainTextResponse(render_vendor_migration_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
