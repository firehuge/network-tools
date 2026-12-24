"""Multi-Vendor Firewall Zero-Trust Micro-Segmentation & Zone-Matrix Auditor.

Evaluates firewall rulesets across all 8 MMIT firewall adapters (PAN-OS, FortiGate,
Junos, pfSense, Cisco FTD, IOS-XE, VyOS, MikroTik) against NIST SP 800-207 (Zero Trust
Architecture) and CISA Zero Trust Maturity Model (Network Pillar):
- Builds a directed Zone-to-Zone exposure matrix (src_zone -> dst_zone).
- Flags high-risk lateral-movement services (SMB/445, RDP/3389, SSH/22, WinRM/5985-5986,
  LDAP/389, SQL/1433,3306,5432) and wildcard any->any east-west / ingress flows.
- Computes a 0-100 Zero-Trust Segmentation Score (grade A-F) and Markdown audit export.
"""
from __future__ import annotations

from typing import Any, Optional

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response

from ..db import now
from ..main import audit, user
from . import apiq, rule_hygiene as RHYG
from .apiq import ApiError

router = APIRouter()

COLS_FW_SEGMENTATION = (
    ("vendor", "Detected or specified firewall vendor"),
    ("rules_evaluated", "Total allow/deny rules inspected", "int"),
    ("unique_zones", "Distinct security zones observed across the policy", "int"),
    ("zone_pairs", "Directed src_zone -> dst_zone flow summaries", "list"),
    ("lateral_risks", "High-risk lateral-movement or flat-network exposures", "list"),
    ("segmentation_score", "NIST SP 800-207 / CISA ZTMM Network Pillar score (0-100)", "int"),
    ("segmentation_grade", "Zero-Trust segmentation letter grade (A-F)"),
    ("ztmm_maturity", "CISA Zero Trust Maturity Model stage (traditional, initial, advanced, optimal)"),
    ("generated_at", "UTC ISO timestamp of evaluation"),
)

_LATERAL_PORTS: dict[int, str] = {
    22: "SSH",
    23: "Telnet",
    135: "MSRPC",
    139: "NetBIOS",
    389: "LDAP",
    445: "SMB",
    1433: "MSSQL",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5985: "WinRM-HTTP",
    5986: "WinRM-HTTPS",
}

_UNTRUST_HINTS = ("untrust", "wan", "outside", "external", "internet", "public", "any")
_SENSITIVE_HINTS = ("trust", "internal", "inside", "lan", "prod", "mgmt", "management", "corp", "db", "data", "cde", "pci")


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


def _ztmm_stage(score: int, zones: int) -> str:
    if score >= 90 and zones >= 3:
        return "optimal"
    if score >= 75 and zones >= 2:
        return "advanced"
    if score >= 55:
        return "initial"
    return "traditional"


def _extract_ports(svcs: list[str]) -> list[int]:
    found: list[int] = []
    for raw in svcs or []:
        s = str(raw).lower()
        for p, name in _LATERAL_PORTS.items():
            if str(p) in s or name.lower() in s:
                if p not in found:
                    found.append(p)
    return found


def audit_zero_trust_segmentation(
    config_text: str = "",
    *,
    vendor: str = "",
    rules: Optional[list[dict[str, Any]]] = None,
) -> dict[str, Any]:
    """Analyze firewall rules for NIST SP 800-207 micro-segmentation & lateral-movement risk."""
    if rules is not None:
        v_used = vendor.strip().lower() or "multi"
        parsed = list(rules)
    else:
        v_used, parsed = RHYG.parse_vendor_config(config_text or "", vendor=vendor)

    zones: set[str] = set()
    pair_stats: dict[tuple[str, str], dict[str, Any]] = {}
    lateral_risks: list[dict[str, Any]] = []
    penalty = 0

    for idx, r in enumerate(parsed, start=1):
        if r.get("disabled"):
            continue
        action = str(r.get("action") or "allow").lower()
        if action not in ("allow", "accept", "permit", "pass"):
            continue

        szs = [str(z).strip() or "any" for z in (r.get("src_zones") or ["any"])]
        dzs = [str(z).strip() or "any" for z in (r.get("dst_zones") or ["any"])]
        srcs = [str(x).lower() for x in (r.get("src_addrs") or ["any"])]
        dsts = [str(x).lower() for x in (r.get("dst_addrs") or ["any"])]
        svcs = [str(x).lower() for x in (r.get("services") or ["any"])]
        rname = str(r.get("name") or f"rule-{idx}")

        any_src = any(x in ("any", "all", "0.0.0.0/0", "::/0") for x in srcs)
        any_dst = any(x in ("any", "all", "0.0.0.0/0", "::/0") for x in dsts)
        any_svc = any(x in ("any", "all", "application-default") for x in svcs)
        lat_ports = _extract_ports(svcs)

        for sz in szs:
            zones.add(sz.lower())
            for dz in dzs:
                zones.add(dz.lower())
                key = (sz, dz)
                st = pair_stats.setdefault(
                    key,
                    {"src_zone": sz, "dst_zone": dz, "allow_rules": 0, "wildcard_rules": 0, "lateral_port_rules": 0},
                )
                st["allow_rules"] += 1
                sz_l, dz_l = sz.lower(), dz.lower()
                is_untrust_in = any(h in sz_l for h in _UNTRUST_HINTS) and any(h in dz_l for h in _SENSITIVE_HINTS)
                if any_src and any_dst and any_svc:
                    st["wildcard_rules"] += 1
                    sev = "critical" if is_untrust_in else "high"
                    penalty += 25 if is_untrust_in else 15
                    lateral_risks.append(
                        {
                            "rule_name": rname,
                            "src_zone": sz,
                            "dst_zone": dz,
                            "severity": sev,
                            "risk_type": "untrust_to_internal_any" if is_untrust_in else "flat_any_any_allow",
                            "detail": f"Rule '{rname}' permits any->any across {sz} -> {dz}, violating NIST SP 800-207 least-privilege segmentation.",
                        }
                    )
                elif lat_ports or (is_untrust_in and any_svc):
                    st["lateral_port_rules"] += 1
                    sev = "critical" if is_untrust_in else "medium"
                    penalty += 18 if is_untrust_in else 8
                    port_desc = ", ".join(f"{_LATERAL_PORTS[p]}/{p}" for p in lat_ports) if lat_ports else "all services"
                    lateral_risks.append(
                        {
                            "rule_name": rname,
                            "src_zone": sz,
                            "dst_zone": dz,
                            "severity": sev,
                            "risk_type": "lateral_movement_exposure",
                            "detail": f"Rule '{rname}' exposes lateral-movement port(s) ({port_desc}) from {sz} -> {dz}.",
                        }
                    )

    real_zones = {z for z in zones if z != "any"}
    if parsed and len(real_zones) <= 1:
        penalty += 12
        lateral_risks.append(
            {
                "rule_name": "FLEET-ZONES",
                "src_zone": "any",
                "dst_zone": "any",
                "severity": "medium",
                "risk_type": "flat_zone_topology",
                "detail": "Fewer than 2 distinct named security zones observed; network appears flat rather than micro-segmented.",
            }
        )

    score = max(0, 100 - min(100, penalty))
    zone_pairs = sorted(
        pair_stats.values(),
        key=lambda x: (-x["wildcard_rules"], -x["lateral_port_rules"], -x["allow_rules"], x["src_zone"], x["dst_zone"]),
    )
    return {
        "vendor": v_used,
        "rules_evaluated": len(parsed),
        "unique_zones": len(real_zones),
        "zone_pairs": zone_pairs,
        "lateral_risks": lateral_risks,
        "segmentation_score": score,
        "segmentation_grade": _grade(score),
        "ztmm_maturity": _ztmm_stage(score, len(real_zones)),
        "generated_at": now(),
    }


def render_segmentation_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# NIST SP 800-207 Zero-Trust Micro-Segmentation Audit",
        "",
        f"- **Vendor:** `{res['vendor']}` | **Rules Evaluated:** `{res['rules_evaluated']}` | **Named Zones:** `{res['unique_zones']}`",
        f"- **Segmentation Score:** **{res['segmentation_score']} / 100 ({res['segmentation_grade']})**",
        f"- **CISA ZTMM Network Maturity:** `{str(res['ztmm_maturity']).upper()}`",
        "",
        "## Zone-to-Zone Exposure Matrix",
        "",
        "| Source Zone | Destination Zone | Allow Rules | Wildcard Any-Any | Lateral-Port Rules |",
        "| --- | --- | ---: | ---: | ---: |",
    ]
    for zp in res.get("zone_pairs") or []:
        lines.append(
            f"| {zp['src_zone']} | {zp['dst_zone']} | {zp['allow_rules']} | {zp['wildcard_rules']} | {zp['lateral_port_rules']} |"
        )
    if res.get("lateral_risks"):
        lines.extend(["", "## High-Risk Lateral Movement & Segmentation Findings", ""])
        for lr in res["lateral_risks"]:
            lines.append(f"- **[{str(lr['severity']).upper()}]** `{lr['rule_name']}` ({lr['src_zone']} -> {lr['dst_zone']}): {lr['detail']}")
    lines.append("")
    return "\n".join(lines)


@router.get("/network/segmentation/audit.md")
def ui_network_segmentation_md(u=Depends(user)):
    org_id = int(u.get("active_org") or 1) if isinstance(u, dict) else 1
    rep = RHYG.load_org_rule_hygiene(org_id)
    # Derive lightweight summary rules from org hygiene findings when no raw config pasted
    synth_rules = [
        {
            "name": str(f.get("rule_name") or "rule"),
            "action": "allow",
            "src_zones": ["untrust" if f.get("finding_type") == "exposed_admin_port" else "internal"],
            "dst_zones": ["mgmt" if f.get("finding_type") == "exposed_admin_port" else "trust"],
            "src_addrs": ["any"] if f.get("finding_type") == "overly_permissive" else ["10.0.0.0/8"],
            "dst_addrs": ["any"] if f.get("finding_type") == "overly_permissive" else ["10.1.0.0/16"],
            "services": ["any"] if f.get("finding_type") == "overly_permissive" else (["tcp/22"] if f.get("finding_type") == "exposed_admin_port" else ["tcp/443"]),
        }
        for f in (rep.get("items") or [])
    ]
    res = audit_zero_trust_segmentation(vendor="org-fleet", rules=synth_rules)
    audit(u, f"Exported NIST SP 800-207 zero-trust segmentation audit (org {org_id})")
    return Response(
        render_segmentation_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="mmit-zt-segmentation-org{org_id}.md"'},
    )


@router.post("/api/v1/network/segmentation/audit")
async def api_network_segmentation_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    config_text = str(body.get("config_text") or "")
    vendor = str(body.get("vendor") or "")
    if not config_text.strip():
        raise ApiError(400, "invalid_parameter", "Provide non-empty config_text to audit")
    return JSONResponse(audit_zero_trust_segmentation(config_text, vendor=vendor))
