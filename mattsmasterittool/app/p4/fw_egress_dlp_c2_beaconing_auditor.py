"""Egress Firewall DLP, C2 Beaconing & Tor/DoH Exfiltration Guard.

Audits outbound perimeter firewall egress zones against NIST SC-7(5)
(Deny by Default / Allow by Exception) and CISA Shields Up for:
- Missing default-deny outbound policy
- Unblocked DoH/DoT bypass channels (port 853 / public DoH resolvers)
- Unblocked Tor/anonymizer/proxy-avoidance categories
- Missing C2 threat-feed EDL sinkholing or TLS outbound inspection
- Exposed outbound high-risk exfiltration ports (SMB 445, FTP 21, IRC 6667, RDP 3389).
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

HIGH_RISK_EGRESS_PORTS = {21, 23, 135, 139, 445, 3389, 4444, 6667}

COLS_EGRESS_DLP_C2 = [
    ("zones_evaluated", "Total outbound egress zones audited", "int"),
    ("egress_containment_score", "Outbound C2 & DLP exfiltration containment score (0-100)", "int"),
    ("open_egress_zones", "Zones lacking default-deny outbound policy", "int"),
    ("doh_tor_bypass_zones", "Zones allowing DoH/DoT or Tor anonymizer bypass", "int"),
    ("missing_c2_sinkhole", "Zones without C2 EDL/DNS sinkhole enforcement", "int"),
    ("egress_hardened", "True when score >= 85 and zero open-egress criticals", "bool"),
]


def audit_egress_dlp_c2(egress_zones: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = list(egress_zones or [])
    findings: list[dict[str, Any]] = []
    open_egress = 0
    bypass_zones = 0
    no_sinkhole = 0
    penalties = 0

    for z in items:
        zone = str(z.get("zone", "unnamed-zone"))
        default_deny = bool(z.get("default_deny_outbound", False))
        tls_decrypt = bool(z.get("tls_decrypt_enabled", False))
        block_doh = bool(z.get("block_doh_dot_bypass", False))
        block_tor = bool(z.get("block_tor_anonymizers", False))
        c2_sink = bool(z.get("edl_c2_sinkhole", False))
        dlp = bool(z.get("dlp_file_blocking", False))
        ports = {int(p) for p in (z.get("allowed_high_risk_ports") or []) if str(p).isdigit()}
        bad_ports = sorted(ports & HIGH_RISK_EGRESS_PORTS)

        issues: list[str] = []
        sev = "low"

        if not default_deny:
            open_egress += 1
            penalties += 30
            sev = "critical"
            issues.append("Default-deny outbound policy missing (NIST SC-7(5) violation)")
        if bad_ports:
            penalties += 20
            if sev != "critical":
                sev = "high"
            issues.append(f"High-risk exfiltration/C2 ports allowed outbound: {bad_ports}")
        if not block_doh or not block_tor:
            bypass_zones += 1
            penalties += 15
            if sev == "low":
                sev = "high"
            issues.append("DoH/DoT or Tor/anonymizer egress bypass not blocked")
        if not c2_sink:
            no_sinkhole += 1
            penalties += 15
            if sev == "low":
                sev = "medium"
            issues.append("C2 EDL/DNS threat-feed sinkhole not enforced")
        if not tls_decrypt or not dlp:
            penalties += 10
            if sev == "low":
                sev = "medium"
            issues.append("Outbound TLS decryption or DLP file-blocking profile missing")

        if issues:
            findings.append({"zone": zone, "severity": sev, "issues": issues})

    score = max(0, 100 - min(100, penalties)) if items else 100
    return {
        "zones_evaluated": len(items),
        "egress_containment_score": score,
        "open_egress_zones": open_egress,
        "doh_tor_bypass_zones": bypass_zones,
        "missing_c2_sinkhole": no_sinkhole,
        "egress_hardened": score >= 85 and open_egress == 0,
        "findings": findings,
    }


def render_egress_dlp_c2_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Egress Firewall DLP, C2 Beaconing & Exfiltration Containment Audit",
        f"- **Zones Audited:** `{res['zones_evaluated']}` | **Containment Score:** `{res['egress_containment_score']}/100` (Hardened: `{res['egress_hardened']}`)",
        f"- **Open Egress Zones:** `{res['open_egress_zones']}` | **DoH/Tor Bypass:** `{res['doh_tor_bypass_zones']}` | **Missing C2 Sinkhole:** `{res['missing_c2_sinkhole']}`",
        "",
    ]
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] `{f['zone']}`**: {'; '.join(f['issues'])}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/egress-dlp-c2-beaconing/audit")
async def api_audit_egress_dlp(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_egress_dlp_c2(body.get("egress_zones"))
    return JSONResponse(res)


@router.post("/network/egress-dlp-c2-beaconing/audit.md")
async def ui_audit_egress_dlp_md(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_egress_dlp_c2(body.get("egress_zones"))
    return PlainTextResponse(render_egress_dlp_c2_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
