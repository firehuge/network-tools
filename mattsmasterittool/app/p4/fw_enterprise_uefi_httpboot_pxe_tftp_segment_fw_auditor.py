"""Enterprise Network Boot (UEFI HTTP-Boot / Secure-Boot / PXE / TFTP Isolation) Segment Firewall Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_UEFI_HTTPBOOT_PXE_TFTP_SEC = [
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

_STANDARDS = ['UEFI 2.10 HTTPS Boot', 'NIST SP 800-193 (Resiliency)', 'CIS Network Boot', 'NIST SP 800-53 CM-7']

_CHECKS = [('uefi_https_boot_tls_cert_pinned', 'Bare-metal provisioning uses UEFI HTTPS Boot with pinned enterprise CA certificates rather than cleartext TFTP/PXE', 'CRITICAL', 25, 'Migrate bare-metal imaging from unauthenticated TFTP/PXE to UEFI HTTPS Boot with mutually verified provisioning servers.'), ('tftp_udp69_isolated_to_provisioning_vlan', 'Legacy TFTP (UDP/69) and PXE ProxyDHCP (UDP/4011) are strictly confined to dedicated provisioning VLANs and blocked across routed L3 boundaries', 'CRITICAL', 25, 'Drop UDP/69 and UDP/4011 at all L3 firewall gateways and restrict legacy PXE strictly to isolated bare-metal staging subnets.'), ('dhcp_snooping_blocks_rogue_pxe_opt66_67', 'Access switches enforce DHCP Snooping and ARP Inspection so rogue hosts cannot inject malicious Option 66/67 boot servers', 'HIGH', 20, 'Enable DHCP Snooping and DAI on all build/campus VLANs so only trusted DHCP servers can advertise next-server boot options.'), ('uefi_secure_boot_and_signed_wim_iso', 'Provisioning endpoints enforce UEFI Secure Boot with cryptographically signed bootloaders and zero credential-bearing unattend files over HTTP', 'HIGH', 15, 'Keep UEFI Secure Boot enabled across fleet templates and store provisioning secrets in ephemeral vault tokens rather than clear PXE scripts.'), ('pxe_boot_requests_and_tftp_drops_siem', 'Cross-VLAN TFTP/PXE firewall drops, DHCP-snooping violations, and unauthorized imaging requests alert central SIEM', 'MEDIUM', 15, 'Log all provisioning-VLAN firewall denials and DHCP Option 66/67 snooping events to SIEM to catch rogue PXE MITM attacks.')]

_DEFAULT_ITEMS = [
    {'name': 'dc-provisioning-uefi-https-01', 'platform': 'panos-arista-ipxe-uefi-https', 'cidr': '192.0.2.231/32', 'uefi_https_boot_tls_cert_pinned': True, 'tftp_udp69_isolated_to_provisioning_vlan': True, 'dhcp_snooping_blocks_rogue_pxe_opt66_67': True, 'uefi_secure_boot_and_signed_wim_iso': True, 'pxe_boot_requests_and_tftp_drops_siem': True},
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
        "title": 'Enterprise Network Boot (UEFI HTTP-Boot / Secure-Boot / PXE / TFTP Isolation) Segment Firewall Auditor',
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


@router.post("/api/v1/network/uefi-httpboot-pxe-tftp-sec/audit")
async def audit_endpoint(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    items = body.get("boot_segments") if isinstance(body, dict) else None
    if items is None and isinstance(body, dict):
        items = body.get("targets")
    result = evaluate_targets(items)
    if request.query_params.get("format") == "md":
        return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")
    return JSONResponse(result)


@router.get("/network/uefi-httpboot-pxe-tftp-sec.md")
async def audit_markdown_ui(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    result = evaluate_targets(None)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)
