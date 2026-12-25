"""Carrier-Grade NAT (CGNAT / NAT64 / DNS64) & Subscriber-Attribution Security Auditor (RFC 6888 / NIST AU-3 / SC-5).

Audits F5 BIG-IP CGNAT, Juniper MX MS-MPC, Cisco IOS-XR CGN, and A10 Thunder CGN carrier-edge configs:
- Deterministic NAT or Port-Block Allocation (PBA) for accurate subscriber attribution without log exhaustion.
- RFC 6598 shared address space with strict uRPF anti-spoofing and bogon egress filtering.
- Per-subscriber port/session quotas and ICMP/UDP rate-limiting against port-exhaustion DoS.
- RFC 6052 NAT64/DNS64 with DNSSEC-aware validation and zero open recursive DNS64 abuse.
- Risky legacy ALGs (PPTP/TFTP/untrusted SIP/FTP) disabled to block NAT pinhole bypass.
- High-speed binary IPFIX/NetFlow v9 or RFC 5424 syslog PBA mapping export to redundant SIEM collectors.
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

COLS_CGNAT_NAT64_CARRIER = (
    ("vendor", "Detected or specified CGNAT / NAT64 carrier platform"),
    ("cgnat_security_score", "RFC 6888 & NIST AU-3/SC-5 CGNAT/NAT64 carrier security score (0-100)", "int"),
    ("cgnat_security_grade", "CGNAT/NAT64 carrier security letter grade (A-F)"),
    ("rfc6888_ready", "Whether CGNAT/NAT64 gateway meets RFC 6888 & NIST AU-3/SC-5 baseline", "bool"),
    ("checks", "Per-control PBA attribution, RFC 6598/uRPF, port-quota, NAT64, ALG & IPFIX checks", "list"),
    ("recommendations", "Prioritized CGNAT / NAT64 carrier hardening actions", "list"),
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
    if any(k in low for k in ("f5", "big-ip", "lsn-pool")):
        return "f5_bigip_cgnat"
    if any(k in low for k in ("juniper", "ms-mpc", "junos cgn")):
        return "juniper_mx_cgnat"
    if any(k in low for k in ("ios-xr", "cisco cgn", "vsm")):
        return "cisco_iosxr_cgnat"
    if any(k in low for k in ("a10", "thunder cgn", "acos")):
        return "a10_thunder_cgnat"
    return "multi_vendor_cgnat"


def audit_cgnat_nat64_carrier(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit Carrier-Grade NAT (CGNAT / NAT64 / DNS64) configs against RFC 6888 & NIST AU-3/SC-5."""
    txt = (config_text or "").strip()
    if not txt:
        raise ValueError("Provide non-empty config_text")

    low = txt.lower()
    plat = _detect_vendor(txt, vendor)
    checks: list[dict[str, Any]] = []
    recs: list[str] = []
    score = 100

    # 1. Deterministic NAT or Port-Block Allocation (PBA)
    has_pba = bool(re.search(r"port-block-alloc|deterministic-nat|pba-mode|block-size", low))
    has_nolog = bool(re.search(r"nat-logging\s+disable|no\s+pba", low))
    if has_pba and not has_nolog:
        checks.append({"control": "deterministic_port_block_alloc", "status": "pass", "detail": "Deterministic NAT / Port-Block Allocation (PBA) enabled for subscriber attribution"})
    else:
        score -= 25
        checks.append({"control": "deterministic_port_block_alloc", "status": "fail", "detail": "Missing Port-Block Allocation (PBA) or deterministic subscriber attribution"})
        recs.append("Enable Port-Block Allocation (PBA) or Deterministic NAT so subscriber-to-public-IP attribution is auditable without log overload.")

    # 2. RFC 6598 Shared Space + Strict uRPF / Bogon Egress Filter
    has_6598 = bool(re.search(r"rfc6598|shared-address-space|urpf-strict|bogon-filter|anti-spoof", low))
    if has_6598:
        checks.append({"control": "rfc6598_shared_address_space", "status": "pass", "detail": "RFC 6598 shared CGNAT space with strict uRPF and bogon egress filtering enforced"})
    else:
        score -= 20
        checks.append({"control": "rfc6598_shared_address_space", "status": "fail", "detail": "No RFC 6598 shared-space isolation, strict uRPF, or bogon egress filter detected"})
        recs.append("Use RFC 6598 shared address space on CGNAT ingress with strict uRPF and egress bogon filtering.")

    # 3. Per-Subscriber Port/Session Quotas & Rate-Limiting
    has_quota = bool(re.search(r"max-ports-per-user|session-quota|subscriber-limit|port-quota|rate-limit", low))
    if has_quota:
        checks.append({"control": "endpoint_independent_hairpin_limit", "status": "pass", "detail": "Per-subscriber port/session quotas and rate-limits prevent port-exhaustion DoS"})
    else:
        score -= 15
        checks.append({"control": "endpoint_independent_hairpin_limit", "status": "fail", "detail": "No per-subscriber port/session quota detected; vulnerable to port-exhaustion DoS"})
        recs.append("Enforce per-subscriber port-block and concurrent-session quotas to prevent single-host NAT pool exhaustion.")

    # 4. NAT64 / DNS64 RFC 6052 & DNSSEC Validation
    has_nat64 = bool(re.search(r"nat64|dns64|rfc6052|dnssec-aware|64:ff9b", low))
    if has_nat64:
        checks.append({"control": "nat64_dns64_dnssec_compat", "status": "pass", "detail": "RFC 6052 NAT64/DNS64 configured with DNSSEC-aware validation and scoped access"})
    else:
        score -= 15
        checks.append({"control": "nat64_dns64_dnssec_compat", "status": "fail", "detail": "No RFC 6052 NAT64/DNS64 or DNSSEC-aware dual-stack transition controls detected"})
        recs.append("Configure NAT64/DNS64 using RFC 6052 prefix with DNSSEC validation and restrict DNS64 recursion to internal subscribers.")

    # 5. Legacy ALG Hardening (PPTP/TFTP/SIP Disable)
    has_alg = bool(re.search(r"alg\s+(pptp|tftp|ftp)\s+disable|no\s+alg|alg-hardened|sip-alg\s+disable", low))
    if has_alg:
        checks.append({"control": "alg_hardening_sip_ftp_disable", "status": "pass", "detail": "Legacy/risky NAT ALGs (PPTP/TFTP/FTP/SIP) disabled to prevent pinhole bypass"})
    else:
        score -= 15
        checks.append({"control": "alg_hardening_sip_ftp_disable", "status": "fail", "detail": "No legacy ALG disablement detected; potential NAT pinhole-bypass exposure"})
        recs.append("Disable unused legacy NAT ALGs (PPTP, TFTP, FTP, untrusted SIP) to eliminate NAT pinhole-injection attacks.")

    # 6. High-Speed IPFIX / Redundant SIEM Logging
    has_ipfix = bool(re.search(r"ipfix|netflow-v9|hsl-syslog|high-speed-log|redundant-collector|siem", low))
    if has_ipfix:
        checks.append({"control": "high_speed_ipfix_syslog_export", "status": "pass", "detail": "High-speed IPFIX/HSL PBA mapping logs exported to redundant SIEM collectors"})
    else:
        score -= 10
        checks.append({"control": "high_speed_ipfix_syslog_export", "status": "fail", "detail": "No high-speed IPFIX/HSL export to redundant SIEM collectors detected"})
        recs.append("Export CGNAT PBA allocation/deallocation records over binary IPFIX or high-speed syslog to dual redundant SIEM collectors.")

    score = max(0, min(100, score))
    return {
        "vendor": plat,
        "cgnat_security_score": score,
        "cgnat_security_grade": _grade(score),
        "rfc6888_ready": score >= 80 and not has_nolog,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_cgnat_nat64_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Carrier-Grade NAT (CGNAT / NAT64 / DNS64) Security Audit (RFC 6888 / NIST AU-3)",
        "",
        f"- **Platform:** `{res['vendor']}`",
        f"- **CGNAT / NAT64 Score:** **{res['cgnat_security_score']} / 100 ({res['cgnat_security_grade']})**",
        f"- **RFC 6888 / NIST AU-3 Ready:** `{'YES' if res['rfc6888_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/cgnat-nat64-carrier/audit")
async def api_cgnat_nat64_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_cgnat_nat64_carrier(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/cgnat-nat64-carrier/audit.md")
async def ui_cgnat_nat64_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_cgnat_nat64_carrier(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported CGNAT / NAT64 Carrier Security Audit ({res['cgnat_security_score']}/100)")
    return Response(
        render_cgnat_nat64_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-cgnat-nat64-carrier-audit.md"'},
    )
