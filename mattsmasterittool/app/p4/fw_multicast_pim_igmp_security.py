"""IP Multicast, PIM-SM/SSM & IGMP Snooping Security Auditor (NIST SP 800-189 / DISA Router STIG).

Audits Cisco IOS-XE/NX-OS, Juniper Junos, Arista EOS, Palo Alto PAN-OS, FortiGate, and FRR/VyOS multicast configs:
- PIM-SSM (232/8) preferred over ASM, with RP-candidate / BSR-candidate filtering and MSDP SA limits.
- IGMPv3 / MLDv2 snooping with querier protection so rogue hosts cannot become the IGMP querier.
- Edge multicast boundaries (admin-scoped boundary filters) and interface TTL thresholds.
- Reverse-Path Forwarding (RPF) checks and per-interface multicast rate limiting.
- Cryptographic PIM register / neighbor authentication (no unauthenticated PIM adjacencies).
- Multicast routing and RP state-change logging streamed to SIEM.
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

COLS_MULTICAST_PIM_IGMP = (
    ("vendor", "Detected or specified router / switch / firewall platform"),
    ("multicast_score", "IP multicast, PIM & IGMP security score (0-100)", "int"),
    ("multicast_grade", "Multicast security letter grade (A-F)"),
    ("stig_multicast_ready", "Whether multicast config meets the DISA Router STIG & NIST SP 800-189 baseline", "bool"),
    ("checks", "Per-control PIM-SSM, IGMP snooping, boundary, RPF & authentication check outcomes", "list"),
    ("recommendations", "Prioritized multicast hardening actions", "list"),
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
    if any(k in low for k in ("ip pim", "ip igmp", "ip msdp", "ip multicast-routing")):
        return "cisco_iosxe_nxos"
    if any(k in low for k in ("protocols pim", "protocols igmp", "set protocols pim")):
        return "juniper_junos"
    if any(k in low for k in ("config router multicast", "fortigate")):
        return "fortios"
    if any(k in low for k in ("network virtual-router", "pan-os")):
        return "paloalto_panos"
    if any(k in low for k in ("frr", "vyos", "pimd")):
        return "frr_vyos"
    return "multi_vendor_multicast"


def audit_multicast_pim_igmp_security(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit IP multicast / PIM / IGMP configuration against DISA Router STIG & NIST SP 800-189."""
    txt = (config_text or "").strip()
    if not txt:
        raise ValueError("Provide non-empty config_text")

    low = txt.lower()
    plat = _detect_vendor(txt, vendor)
    checks: list[dict[str, Any]] = []
    recs: list[str] = []
    score = 100

    # 1. PIM-SSM over ASM, RP/BSR candidate filtering, MSDP SA limits
    has_ssm = bool(re.search(r"pim\s+ssm|ssm\s+(range|only|map)|pim-ssm|source-specific\s+multicast", low))
    has_rp_bsr_filter = bool(
        re.search(r"rp-(announce-)?filter|bsr-(candidate-)?filter|accept-rp|rp-candidate.*filter|bsr-candidate.*filter|rp\s+filter", low)
    )
    has_msdp_limit = bool(re.search(r"msdp\s+(sa-limit|sa-filter)|sa-limit|sa-filter", low))
    has_asm_open = bool(re.search(r"pim\s+(sparse-mode|sm)\b|rp-address|bsr-candidate\b", low)) and not has_rp_bsr_filter
    if (has_ssm or (has_rp_bsr_filter and has_msdp_limit)) and not has_asm_open:
        checks.append({"control": "pim_ssm_rp_bsr_filtering", "status": "pass", "detail": "PIM-SSM preferred, or RP/BSR candidate filtering with MSDP SA limits configured"})
    else:
        score -= 20
        checks.append({"control": "pim_ssm_rp_bsr_filtering", "status": "fail", "detail": "ASM/PIM-SM without RP/BSR candidate filtering or MSDP SA limits"})
        recs.append("Prefer PIM-SSM (232/8); where ASM is required, filter RP and BSR candidates and apply MSDP `sa-limit` / SA filters.")

    # 2. IGMPv3 / MLDv2 snooping & querier protection
    has_v3_snooping = bool(re.search(r"igmp\s+(snooping|version\s+3)|igmpv3|mld\s+(snooping|version\s+2)|mldv2", low))
    has_querier_guard = bool(re.search(r"querier.*(guard|protect|filter)|igmp.*querier|mld.*querier|snooping\s+querier", low))
    if has_v3_snooping and has_querier_guard:
        checks.append({"control": "igmpv3_snooping_querier_protection", "status": "pass", "detail": "IGMPv3/MLDv2 snooping with querier protection enabled"})
    else:
        score -= 20
        checks.append({"control": "igmpv3_snooping_querier_protection", "status": "fail", "detail": "Missing IGMPv3/MLDv2 snooping or querier protection"})
        recs.append("Enable IGMPv3 / MLDv2 snooping and querier protection so rogue hosts cannot hijack the multicast querier role.")

    # 3. Edge multicast boundary & TTL threshold
    has_boundary = bool(re.search(r"multicast\s+boundary|boundary\s+(filter|acl)|admin-scoped|scope\s+boundary", low))
    has_ttl = bool(re.search(r"ttl-threshold|ttl\s+threshold|multicast\s+ttl", low))
    if has_boundary and has_ttl:
        checks.append({"control": "edge_boundary_ttl_threshold", "status": "pass", "detail": "Edge multicast boundary filter and TTL threshold configured"})
    else:
        score -= 15
        checks.append({"control": "edge_boundary_ttl_threshold", "status": "fail", "detail": "No edge multicast boundary and/or TTL threshold found"})
        recs.append("Apply `ip multicast boundary` admin-scoped filters and an interface TTL threshold at every multicast domain edge.")

    # 4. RPF check & rate limiting
    has_rpf = bool(re.search(r"rpf-check|rpf\s+check|reverse-path|multicast\s+rpf|\burpf\b|ip\s+verify\s+unicast", low))
    has_rate = bool(re.search(r"rate-limit|rate\s+limit|multicast.*policer|storm-control\s+multicast", low))
    if has_rpf and has_rate:
        checks.append({"control": "rpf_check_rate_limiting", "status": "pass", "detail": "Multicast RPF checks and rate limiting configured"})
    else:
        score -= 15
        checks.append({"control": "rpf_check_rate_limiting", "status": "fail", "detail": "Missing multicast RPF check and/or rate limiting"})
        recs.append("Enforce multicast Reverse-Path Forwarding checks and per-interface multicast rate limits to contain floods and spoofed sources.")

    # 5. Register / neighbor cryptographic authentication
    has_crypto_auth = bool(
        re.search(r"pim.*(authentication|auth-key|key-chain).*(hmac|sha)|pim\s+(neighbor|register).*authentication|authentication.*(hmac-sha|sha-?256|key-chain)", low)
    )
    if has_crypto_auth:
        checks.append({"control": "pim_register_neighbor_auth", "status": "pass", "detail": "Cryptographic PIM register / neighbor authentication configured"})
    else:
        score -= 15
        checks.append({"control": "pim_register_neighbor_auth", "status": "fail", "detail": "No cryptographic PIM register or neighbor authentication detected"})
        recs.append("Configure HMAC-SHA PIM neighbor and register authentication (or PIM neighbor filters) to block rogue PIM routers and RP registration floods.")

    # 6. Multicast / RP change SIEM logging
    has_logging = bool(
        re.search(r"logging\s+(host|buffered|trap|siem)|syslog|multicast.*log|pim.*log|rp-change|traceoptions", low)
    )
    if has_logging:
        checks.append({"control": "multicast_rp_siem_logging", "status": "pass", "detail": "Multicast / RP state-change logging forwarded to SIEM"})
    else:
        score -= 15
        checks.append({"control": "multicast_rp_siem_logging", "status": "fail", "detail": "No multicast or RP change logging detected"})
        recs.append("Log PIM neighbor, RP election, and MSDP SA changes and forward them to the SIEM.")

    score = max(0, min(100, score))
    return {
        "vendor": plat,
        "multicast_score": score,
        "multicast_grade": _grade(score),
        "stig_multicast_ready": score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_multicast_pim_igmp_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# IP Multicast, PIM-SM/SSM & IGMP Snooping Security Audit (NIST SP 800-189 / DISA Router STIG)",
        "",
        f"- **Platform:** `{res['vendor']}`",
        f"- **Multicast Security Score:** **{res['multicast_score']} / 100 ({res['multicast_grade']})**",
        f"- **DISA STIG / NIST 800-189 Multicast Ready:** `{'YES' if res['stig_multicast_ready'] else 'NO'}`",
        "",
        "| Control | Status | Detail |",
        "| --- | :---: | --- |",
    ]
    for c in res.get("checks") or []:
        lines.append(f"| `{c['control']}` | {c['status'].upper()} | {c['detail']} |")
    if res.get("recommendations"):
        lines.extend(["", "## Hardening Recommendations", ""])
        for r in res["recommendations"]:
            lines.append(f"- {r}")
    lines.append("")
    return "\n".join(lines)


@router.post("/api/v1/network/multicast-pim-igmp/audit")
async def api_multicast_pim_igmp_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_multicast_pim_igmp_security(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/multicast-pim-igmp/audit.md")
async def ui_multicast_pim_igmp_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_multicast_pim_igmp_security(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported Multicast PIM/IGMP Security Audit ({res['multicast_score']}/100)")
    return Response(
        render_multicast_pim_igmp_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-multicast-pim-igmp-audit.md"'},
    )
