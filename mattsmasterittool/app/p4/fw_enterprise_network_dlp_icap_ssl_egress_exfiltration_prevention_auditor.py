"""Enterprise Network DLP (ICAP / Inline TLS / SMTP / Web Egress) Exfiltration Auditor.

Evaluates inline network DLP & ICAP inspection gateways (Symantec DLP,
Forcepoint, Palo Alto Enterprise DLP, Netskope) for active ICAP/inline TLS
inspection across web/email/cloud egress, EDM/IDM fingerprinting for CUI/PCI/
PHI/source-code, personal cloud-drive & paste-site blocking, block/quarantine
enforcement on high-confidence violations, and SIEM DLP-exfil alerting.
Aligned with NIST SP 800-53 SC-7/AC-4 & CISA Data Exfiltration Defense.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_NET_DLP = [
    ("dlp_egress_domain", "Enterprise network DLP / ICAP egress inspection domain", "text"),
    ("dlp_platform_stack", "Network DLP Stack (Symantec DLP, Forcepoint, PAN-OS Enterprise DLP, Netskope ICAP)", "text"),
    ("icap_inline_tls_egress_active", "Inline TLS + ICAP DLP inspects 100% of corporate web, SMTP and SaaS file uploads", "bool"),
    ("edm_idm_cui_pci_fingerprints", "Exact-Data-Match (EDM) & IDM fingerprints detect CUI, PCI PAN, PHI and source code", "bool"),
    ("personal_cloud_paste_blocked", "Unsanctioned personal cloud drives, paste sites and anonymous file-shares blocked", "bool"),
    ("high_conf_block_quarantine_on", "High-confidence DLP matches enforce active block/quarantine (not monitor-only)", "bool"),
    ("dlp_exfil_spike_siem", "DLP policy blocks, bulk-upload anomalies and ICAP bypass events alert SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified network DLP & ICAP egress exfiltration prevention findings", "text"),
]

_DEMO_DLP = [
    {
        "dlp_egress_domain": "prod-egress-icap-edm-block-dlp",
        "dlp_platform_stack": "Palo Alto Enterprise DLP + ICAP (TLS Inspect + EDM/IDM + Block Mode + No Personal Cloud)",
        "icap_inline_tls_egress_active": True,
        "edm_idm_cui_pci_fingerprints": True,
        "personal_cloud_paste_blocked": True,
        "high_conf_block_quarantine_on": True,
        "dlp_exfil_spike_siem": True,
    },
    {
        "dlp_egress_domain": "legacy-monitor-only-smtp-no-web-dlp",
        "dlp_platform_stack": "Monitor-Only Email DLP (No Web ICAP / Regex Only / Open Dropbox & Pastebin)",
        "icap_inline_tls_egress_active": False,
        "edm_idm_cui_pci_fingerprints": False,
        "personal_cloud_paste_blocked": False,
        "high_conf_block_quarantine_on": False,
        "dlp_exfil_spike_siem": False,
    },
]


def _grade(score: int) -> str:
    if score <= 10:
        return "A"
    if score <= 25:
        return "B"
    if score <= 45:
        return "C"
    if score <= 70:
        return "D"
    return "F"


def audit_net_dlp_icap_tls_exfil(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_DLP
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("icap_inline_tls_egress_active", False):
            risk += 30
            notes.append("Missing inline TLS/ICAP inspection leaves HTTPS web & cloud uploads completely blind to DLP")
        if not item.get("high_conf_block_quarantine_on", False):
            risk += 25
            notes.append("Monitor-only DLP allows sensitive CUI/PCI/source-code exfiltration to succeed before SOC reacts")
        if not item.get("personal_cloud_paste_blocked", False):
            risk += 20
            notes.append("Open personal cloud-storage and paste sites provide instant unmonitored insider exfil channels")
        if not item.get("edm_idm_cui_pci_fingerprints", False):
            risk += 15
            notes.append("Regex-only DLP generates alert fatigue while missing structured CUI/source-code databases")
        if not item.get("dlp_exfil_spike_siem", False):
            risk += 10
            notes.append("Network DLP blocks and bulk-upload exfil spikes not correlated in SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "dlp_egress_domain": str(item.get("dlp_egress_domain", "unknown")),
            "dlp_platform_stack": str(item.get("dlp_platform_stack", "unknown")),
            "icap_inline_tls_egress_active": bool(item.get("icap_inline_tls_egress_active", False)),
            "edm_idm_cui_pci_fingerprints": bool(item.get("edm_idm_cui_pci_fingerprints", False)),
            "personal_cloud_paste_blocked": bool(item.get("personal_cloud_paste_blocked", False)),
            "high_conf_block_quarantine_on": bool(item.get("high_conf_block_quarantine_on", False)),
            "dlp_exfil_spike_siem": bool(item.get("dlp_exfil_spike_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_network_dlp_icap_ssl_egress_exfiltration_prevention_auditor",
        "standards": ["NIST SP 800-53 SC-7/AC-4", "CISA Data Exfiltration Defense"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Network DLP (ICAP / Inline TLS / SMTP / Web Egress) Exfiltration Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **DLP Domains Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| DLP Domain | Stack | ICAP/TLS | EDM/IDM | No Cloud | Block Mode | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['dlp_egress_domain']} | {r['dlp_platform_stack']} | "
            f"{'Yes' if r['icap_inline_tls_egress_active'] else 'No'} | "
            f"{'Yes' if r['edm_idm_cui_pci_fingerprints'] else 'No'} | "
            f"{'Yes' if r['personal_cloud_paste_blocked'] else 'No'} | "
            f"{'Yes' if r['high_conf_block_quarantine_on'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/net-dlp-icap-tls-exfil-guard/audit")
async def api_audit_net_dlp(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_net_dlp_icap_tls_exfil(body.get("items"))


@router.post("/network/net-dlp-icap-tls-exfil-guard.md", response_class=PlainTextResponse)
async def md_audit_net_dlp(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_net_dlp_icap_tls_exfil(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
