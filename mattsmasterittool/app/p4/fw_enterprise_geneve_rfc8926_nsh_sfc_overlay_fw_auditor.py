"""Enterprise Geneve (RFC 8926) & Service Function Chaining (NSH RFC 8300) Data-Center Overlay Firewall Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_GENEVE_RFC8926_NSH_SFC_OVERLAY_SEC = [
    ("target_name", "Audited target identifier", "text"),
    ("platform", "Target platform or technology", "text"),
    ("cidr", "RFC 5737 / RFC 3849 network CIDR scope", "text"),
    ("score", "Posture score 0-100", "int"),
    ("grade", "Letter grade A-F", "text"),
    ("status", "PASS / WARN / FAIL compliance state", "text"),
    ("critical_findings", "Count of CRITICAL findings", "int"),
    ("high_findings", "Count of HIGH findings", "int"),
    ("findings", "Detailed failed control findings", "list"),
]

_STANDARDS = ['RFC 8926 (Geneve)', 'RFC 8300 (NSH SFC)', 'NIST SP 800-125B', 'Zero Trust DC']

_CHECKS = [('geneve_udp6081_underlay_acl_isolated', 'Underlay fabric ACLs restrict Geneve (UDP/6081) exclusively to authenticated VTEP/GWLB loopbacks (blocked from workload subnets)', 'CRITICAL', 25, 'Isolate Geneve UDP/6081 on a dedicated underlay VRF and drop encapsulated Geneve frames originating from tenant workload ports.'), ('geneve_ipsec_or_macsec_underlay_encrypted', 'Geneve tunnel traffic across data-center pods and cloud GWLB links is encrypted via IPsec ESP-GCM or line-rate MACsec', 'CRITICAL', 25, 'Enable IPsec/MACsec encryption on Geneve transport links so tenant VNI headers and TLV metadata cannot be sniffed or forged.'), ('nsh_sfc_spi_si_boundary_validation', 'Service Function Forwarders (SFFs) strip/validate NSH Service Path IDs (SPI/SI) at domain edges to prevent chain-bypass injection', 'HIGH', 20, 'Enforce strict NSH classifier admission and strip untrusted NSH headers at SFC domain boundaries.'), ('geneve_critical_tlv_and_mtu_guard', 'Firewalls validate Geneve critical option TLVs (e.g., AWS GWLB flow-cookie) and enforce jumbo underlay MTU (>=9000) without fragmenting', 'HIGH', 15, 'Verify NGFW Geneve TLV parser hardening and configure consistent underlay jumbo MTU to eliminate silent fragment drops.'), ('overlay_vni_mismatch_and_sfc_drop_siem', 'Unauthorized Geneve VNI spoofing, NSH TTL-zero drops, and SFC health-probe failovers alert NOC/SIEM', 'MEDIUM', 15, 'Stream Geneve VNI/TLV validation drops and GWLB/SFC service-node health transitions to central SIEM.')]

_DEFAULT_ITEMS = [
    {'name': 'dc-geneve-gwlb-nsh-fabric-01', 'platform': 'nsxt-ovn-aws-gwlb-panos', 'cidr': '203.0.113.203/32', 'geneve_udp6081_underlay_acl_isolated': True, 'geneve_ipsec_or_macsec_underlay_encrypted': True, 'nsh_sfc_spi_si_boundary_validation': True, 'geneve_critical_tlv_and_mtu_guard': True, 'overlay_vni_mismatch_and_sfc_drop_siem': True},
]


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


def evaluate_targets(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Evaluate target posture against security controls."""
    records = items if isinstance(items, list) and items else _DEFAULT_ITEMS
    rows: list[dict[str, Any]] = []
    total_crit = 0
    total_high = 0
    for idx, raw in enumerate(records, start=1):
        item = raw if isinstance(raw, dict) else {}
        name = str(item.get("name") or item.get("target_name") or f"target-{idx}")
        platform = str(item.get("platform") or "enterprise-network")
        cidr = str(item.get("cidr") or "192.0.2.0/24")
        score = 100
        crit = 0
        high = 0
        findings: list[dict[str, Any]] = []
        for key, desc, sev, penalty, rem in _CHECKS:
            passed = bool(item.get(key, False))
            if not passed:
                score = max(0, score - penalty)
                if sev == "CRITICAL":
                    crit += 1
                elif sev == "HIGH":
                    high += 1
                findings.append({
                    "control": key,
                    "severity": sev,
                    "description": desc,
                    "penalty": penalty,
                    "remediation": rem,
                })
        status = "PASS" if score >= 85 and crit == 0 else ("WARN" if score >= 65 and crit == 0 else "FAIL")
        total_crit += crit
        total_high += high
        rows.append({
            "target_name": name,
            "platform": platform,
            "cidr": cidr,
            "score": score,
            "grade": _grade(score),
            "status": status,
            "critical_findings": crit,
            "high_findings": high,
            "findings": findings,
        })
    avg_score = round(sum(r["score"] for r in rows) / len(rows)) if rows else 0
    overall_status = "PASS" if avg_score >= 85 and total_crit == 0 else ("WARN" if avg_score >= 65 and total_crit == 0 else "FAIL")
    return {
        "title": 'Enterprise Geneve (RFC 8926) & Service Function Chaining (NSH RFC 8300) Data-Center Overlay Firewall Auditor',
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "standards": list(_STANDARDS),
        "target_count": len(rows),
        "average_score": avg_score,
        "overall_grade": _grade(avg_score),
        "overall_status": overall_status,
        "critical_findings": total_crit,
        "high_findings": total_high,
        "rows": rows,
    }


def render_markdown(report: dict[str, Any]) -> str:
    """Render audit report as Markdown."""
    lines = [
        f"# {report['title']}",
        "",
        f"- **Overall Score:** {report['average_score']}/100 ({report['overall_grade']}) — **{report['overall_status']}**",
        f"- **Targets Evaluated:** {report['target_count']} | **Critical:** {report['critical_findings']} | **High:** {report['high_findings']}",
        f"- **Standards:** {', '.join(report['standards'])}",
        "",
        "| Target | Platform | CIDR | Score | Grade | Status | Critical | High |",
        "| --- | --- | --- | ---: | :---: | :---: | ---: | ---: |",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['target_name']} | {r['platform']} | `{r['cidr']}` | {r['score']} | {r['grade']} | {r['status']} | {r['critical_findings']} | {r['high_findings']} |"
        )
    for r in report["rows"]:
        if r["findings"]:
            lines.append("")
            lines.append(f"## Findings: {r['target_name']}")
            for f in r["findings"]:
                lines.append(f"- **[{f['severity']}]** `{f['control']}`: {f['description']} — *Remediation:* {f['remediation']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/geneve-nsh-sfc-overlay-sec/audit")
async def audit_endpoint(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    items = body.get("overlay_fabrics") if isinstance(body, dict) else None
    if items is None and isinstance(body, dict):
        items = body.get("targets")
    result = evaluate_targets(items)
    if request.query_params.get("format") == "md":
        return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")
    return JSONResponse(result)


@router.get("/network/geneve-nsh-sfc-overlay-sec.md")
async def audit_markdown_ui(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    result = evaluate_targets(None)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)
