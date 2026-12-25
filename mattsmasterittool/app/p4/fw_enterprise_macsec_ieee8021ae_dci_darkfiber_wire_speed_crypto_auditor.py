"""Enterprise DCI & Campus MACsec (IEEE 802.1AE / GCM-AES-XPN-256) Crypto Auditor.

Evaluates inter-DC dark-fiber/DWDM links & campus uplinks for IEEE 802.1AE
MACsec with GCM-AES-XPN-256, automated MKA (802.1X-2010) key rotation with
must-secure policy (zero cleartext fallback), optical-tap/fiber-loss physical
monitoring, FIPS 140-3 line-card crypto, and SIEM MKA-fail/replay alerting.
Aligned with IEEE 802.1AE-2018 MACsec, NIST SP 800-53 SC-8 & FIPS 140-3.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_MACSEC_DCI = [
    ("dci_link_name", "Enterprise inter-DC dark-fiber/DWDM or campus MACsec trunk link", "text"),
    ("macsec_hw_stack", "MACsec Stack (Arista 7280R3, Cisco Nexus 9300/ASR, Juniper QFX/PTX 100G/400G)", "text"),
    ("macsec_xpn256_wire_speed_on", "IEEE 802.1AE MACsec GCM-AES-XPN-256 line-rate encryption active on 100% of DCI/WAN links", "bool"),
    ("mka_must_secure_no_cleartext", "MKA policy enforces must-secure with automated SAK rotation (zero cleartext fallback)", "bool"),
    ("optical_tap_dom_loss_monitored", "Optical DOM power-drop & OTDR fiber-tap anomaly monitoring active on dark-fiber spans", "bool"),
    ("fips_140_3_hw_linecard_crypto", "Hardware MACsec PHY/line-card crypto modules operate in FIPS 140-3 validated mode", "bool"),
    ("mka_fail_replay_drop_siem", "MKA session drops, replay-window violations and optical-loss events alert NOC/SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified IEEE 802.1AE MACsec DCI & dark-fiber encryption findings", "text"),
]

_DEMO_MACSEC = [
    {
        "dci_link_name": "prod-dc1-dc2-400g-macsec-xpn256",
        "macsec_hw_stack": "Arista 7280R3 400G (GCM-AES-XPN-256 + MKA Must-Secure + DOM Tap Alert + FIPS)",
        "macsec_xpn256_wire_speed_on": True,
        "mka_must_secure_no_cleartext": True,
        "optical_tap_dom_loss_monitored": True,
        "fips_140_3_hw_linecard_crypto": True,
        "mka_fail_replay_drop_siem": True,
    },
    {
        "dci_link_name": "legacy-leased-darkfiber-cleartext-should-secure",
        "macsec_hw_stack": "Unencrypted 10G Dark-Fiber Span (No MACsec / Cleartext Fallback / No DOM Alerts)",
        "macsec_xpn256_wire_speed_on": False,
        "mka_must_secure_no_cleartext": False,
        "optical_tap_dom_loss_monitored": False,
        "fips_140_3_hw_linecard_crypto": False,
        "mka_fail_replay_drop_siem": False,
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


def audit_macsec_8021ae_dci_darkfiber(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_MACSEC
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("macsec_xpn256_wire_speed_on", False):
            risk += 30
            notes.append("Unencrypted inter-DC dark fiber exposes all replicated databases & vMotion to passive optical taps")
        if not item.get("mka_must_secure_no_cleartext", False):
            risk += 25
            notes.append("Permissive should-secure MKA policy silently degrades to cleartext if key exchange is disrupted")
        if not item.get("optical_tap_dom_loss_monitored", False):
            risk += 20
            notes.append("Missing optical DOM power-drop monitoring fails to detect physical fiber-bending taps")
        if not item.get("fips_140_3_hw_linecard_crypto", False):
            risk += 15
            notes.append("Non-FIPS hardware MACsec line cards fail federal SC-13/SC-8 cryptographic module requirements")
        if not item.get("mka_fail_replay_drop_siem", False):
            risk += 10
            notes.append("MKA key-server failures and MACsec replay-protection drops not forwarded to SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "dci_link_name": str(item.get("dci_link_name", "unknown")),
            "macsec_hw_stack": str(item.get("macsec_hw_stack", "unknown")),
            "macsec_xpn256_wire_speed_on": bool(item.get("macsec_xpn256_wire_speed_on", False)),
            "mka_must_secure_no_cleartext": bool(item.get("mka_must_secure_no_cleartext", False)),
            "optical_tap_dom_loss_monitored": bool(item.get("optical_tap_dom_loss_monitored", False)),
            "fips_140_3_hw_linecard_crypto": bool(item.get("fips_140_3_hw_linecard_crypto", False)),
            "mka_fail_replay_drop_siem": bool(item.get("mka_fail_replay_drop_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_macsec_ieee8021ae_dci_darkfiber_wire_speed_crypto_auditor",
        "standards": ["IEEE 802.1AE-2018 MACsec", "NIST SP 800-53 SC-8", "FIPS 140-3"],
        "total_links": len(results),
        "critical_links": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise DCI & Campus MACsec (IEEE 802.1AE / GCM-AES-XPN-256) Crypto Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **DCI Links Audited:** {report['total_links']} ({report['critical_links']} critical)",
        "",
        "| DCI Link | Stack | XPN-256 | Must-Sec | DOM Tap | FIPS 140-3 | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['dci_link_name']} | {r['macsec_hw_stack']} | "
            f"{'Yes' if r['macsec_xpn256_wire_speed_on'] else 'No'} | "
            f"{'Yes' if r['mka_must_secure_no_cleartext'] else 'No'} | "
            f"{'Yes' if r['optical_tap_dom_loss_monitored'] else 'No'} | "
            f"{'Yes' if r['fips_140_3_hw_linecard_crypto'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/macsec-8021ae-dci-darkfiber-sec/audit")
async def api_audit_macsec_dci(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_macsec_8021ae_dci_darkfiber(body.get("items"))


@router.post("/network/macsec-8021ae-dci-darkfiber-sec.md", response_class=PlainTextResponse)
async def md_audit_macsec_dci(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_macsec_8021ae_dci_darkfiber(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
