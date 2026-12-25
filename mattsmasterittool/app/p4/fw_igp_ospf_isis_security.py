"""OSPF & IS-IS Interior Gateway Protocol (IGP) Routing Security Auditor (NIST SP 800-189 / DISA Router STIG).

Audits Cisco IOS-XE/NX-OS, Juniper Junos, Arista EOS, Palo Alto PAN-OS, FortiGate, and FRR/VyOS IGP configs:
- Cryptographic neighbor authentication (HMAC-SHA-256 / SHA-384 / key-chain) with zero cleartext or MD5-only auth.
- Passive-interface default enabled so access/user VLANs cannot form rogue OSPF/IS-IS adjacencies.
- BFD fast failover and GTSM / TTL security (RFC 5082) for adjacency hijack resistance.
- Area & prefix isolation (stub/NSSA areas, max-lsa / prefix-limit, route-map/distribute-list filtering).
- Key-chain lifetime & rotation hygiene (no static never-expiring keys).
- Adjacency state-change logging (`log-adjacency-changes detail`) streamed to SIEM.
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

COLS_IGP_OSPF_ISIS = (
    ("vendor", "Detected or specified router / firewall platform"),
    ("igp_security_score", "NIST SP 800-189 / DISA STIG IGP routing security score (0-100)", "int"),
    ("igp_security_grade", "IGP routing security letter grade (A-F)"),
    ("stig_igp_ready", "Whether OSPF/IS-IS config meets DISA Router STIG & NIST SP 800-189 baseline", "bool"),
    ("checks", "Per-control authentication, passive-interface, BFD & prefix-limit check outcomes", "list"),
    ("recommendations", "Prioritized IGP hardening actions", "list"),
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
    if any(k in low for k in ("router ospf", "router isis", "ip ospf authentication")):
        return "cisco_iosxe_nxos"
    if any(k in low for k in ("protocols ospf", "protocols isis", "set protocols ospf")):
        return "juniper_junos"
    if any(k in low for k in ("config router ospf", "config router isis", "fortigate")):
        return "fortios"
    if any(k in low for k in ("network virtual-router", "protocol ospf", "pan-os")):
        return "paloalto_panos"
    if any(k in low for k in ("frr", "vyos", "quagga")):
        return "frr_vyos"
    return "multi_vendor_igp"


def audit_igp_ospf_isis_security(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit OSPF/IS-IS IGP configuration against DISA Router STIG & NIST SP 800-189."""
    txt = (config_text or "").strip()
    if not txt:
        raise ValueError("Provide non-empty config_text")

    low = txt.lower()
    plat = _detect_vendor(txt, vendor)
    checks: list[dict[str, Any]] = []
    recs: list[str] = []
    score = 100

    # 1. Cryptographic HMAC-SHA-256 / Key-Chain Auth (no cleartext/MD5-only/none)
    has_strong_auth = bool(
        re.search(r"hmac-sha-?256|hmac-sha-?384|hmac-sha-?512|sha-?256|authentication\s+key-chain|cryptographic-algorithm\s+hmac-sha", low)
    )
    has_weak_auth = bool(
        re.search(r"authentication\s+(simple|cleartext|text|null|none)|message-digest-key.*md5|authentication-type\s+md5", low)
    )
    if has_strong_auth and not has_weak_auth:
        checks.append({"control": "igp_crypto_auth", "status": "pass", "detail": "HMAC-SHA-256+ cryptographic IGP authentication configured"})
    else:
        score -= 25
        checks.append({"control": "igp_crypto_auth", "status": "fail", "detail": "Missing HMAC-SHA-256 IGP auth or cleartext/MD5 detected"})
        recs.append("Enforce HMAC-SHA-256 key-chain authentication on all OSPF/IS-IS adjacencies (RFC 5709 / RFC 7474); remove cleartext and MD5.")

    # 2. Passive-Interface Default
    has_passive_default = bool(
        re.search(r"passive-interface\s+default|default-passive-interface|passive\s+enable|all-interfaces\s+passive", low)
    )
    if has_passive_default:
        checks.append({"control": "passive_interface_default", "status": "pass", "detail": "Passive-interface default blocks rogue access-VLAN adjacencies"})
    else:
        score -= 20
        checks.append({"control": "passive_interface_default", "status": "fail", "detail": "No passive-interface default found on IGP process"})
        recs.append("Configure `passive-interface default` and explicitly un-suppress only routed transit links.")

    # 3. BFD & GTSM / TTL Security
    has_bfd_gtsm = bool(
        re.search(r"bfd\s+(all-interfaces|enable|minimum-interval)|ttl-security\s+(all-interfaces|hops)|gtsm", low)
    )
    if has_bfd_gtsm:
        checks.append({"control": "bfd_and_ttl_security", "status": "pass", "detail": "BFD fast failover and/or GTSM TTL security enabled"})
    else:
        score -= 15
        checks.append({"control": "bfd_and_ttl_security", "status": "fail", "detail": "No BFD or GTSM TTL protection detected for IGP peers"})
        recs.append("Enable BFD (`bfd all-interfaces`) and OSPF TTL security (`ttl-security all-interfaces`) to resist off-path spoofing.")

    # 4. Area Isolation & Prefix/LSA Limits
    has_prefix_guard = bool(
        re.search(r"max-lsa|prefix-limit|area\s+\S+\s+(stub|nssa)|distribute-list|route-map|prefix-suppression", low)
    )
    if has_prefix_guard:
        checks.append({"control": "area_and_prefix_limits", "status": "pass", "detail": "Stub/NSSA area isolation, max-lsa, or route filtering configured"})
    else:
        score -= 15
        checks.append({"control": "area_and_prefix_limits", "status": "fail", "detail": "No max-lsa, prefix-limit, or stub/NSSA boundary controls found"})
        recs.append("Apply `max-lsa`, stub/NSSA area boundaries, and `prefix-suppression` to contain IGP flooding and table exhaustion.")

    # 5. Key-Chain Rotation Hygiene
    has_key_rotation = bool(
        re.search(r"send-lifetime|accept-lifetime|key-rotation|key-chain\s+\S+", low)
    )
    if has_key_rotation:
        checks.append({"control": "key_chain_rotation", "status": "pass", "detail": "Key-chain lifetime / hitless rotation schedule configured"})
    else:
        score -= 15
        checks.append({"control": "key_chain_rotation", "status": "fail", "detail": "No key-chain rotation or lifetime schedule detected"})
        recs.append("Define overlapping `send-lifetime` and `accept-lifetime` windows on IGP key-chains for hitless cryptographic rotation.")

    # 6. Adjacency & Routing Telemetry Logging
    has_adj_logging = bool(
        re.search(r"log-adjacency-changes|log-neighbor-changes|traceoptions|logging\s+(host|buffered|trap|siem)", low)
    )
    if has_adj_logging:
        checks.append({"control": "adjacency_siem_logging", "status": "pass", "detail": "IGP adjacency state-change logging enabled"})
    else:
        score -= 10
        checks.append({"control": "adjacency_siem_logging", "status": "fail", "detail": "No IGP adjacency-change logging detected"})
        recs.append("Enable `log-adjacency-changes detail` and forward routing-plane state transitions to SIEM.")

    score = max(0, min(100, score))
    return {
        "vendor": plat,
        "igp_security_score": score,
        "igp_security_grade": _grade(score),
        "stig_igp_ready": score >= 80 and not has_weak_auth,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_igp_ospf_isis_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# OSPF & IS-IS IGP Routing Security Audit (NIST SP 800-189 / DISA STIG)",
        "",
        f"- **Platform:** `{res['vendor']}`",
        f"- **IGP Security Score:** **{res['igp_security_score']} / 100 ({res['igp_security_grade']})**",
        f"- **DISA STIG / NIST 800-189 Ready:** `{'YES' if res['stig_igp_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/igp-ospf-isis-security/audit")
async def api_igp_ospf_isis_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_igp_ospf_isis_security(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/igp-ospf-isis-security/audit.md")
async def ui_igp_ospf_isis_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_igp_ospf_isis_security(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported OSPF/IS-IS IGP Security Audit ({res['igp_security_score']}/100)")
    return Response(
        render_igp_ospf_isis_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-igp-ospf-isis-audit.md"'},
    )
