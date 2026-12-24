"""Multi-Vendor NAT / VIP / Port-Forwarding & CISA BOD 23-02 Exposure Auditor.

Audits Destination NAT, VIP, and port-forwarding rules across PAN-OS, FortiGate,
pfSense, Junos, Cisco IOS-XE, VyOS, and MikroTik against CISA BOD 23-02
(Mitigating the Risk from Internet-Exposed Management Interfaces) and NIST SP 800-41:
- Flags internet-exposed management/database/storage ports (SSH, Telnet, RDP, SMB,
  WinRM, SNMP, LDAP, MSSQL/MySQL/PostgreSQL, Redis, Docker, Elasticsearch).
- Flags unrestricted 1:1 static NAT / all-port VIP forwarding to internal hosts.
- Computes a 0-100 NAT Attack-Surface Score (A-F) and CISA BOD 23-02 readiness flag.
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

COLS_NAT_EXPOSURE = (
    ("vendor", "Detected or specified firewall/router vendor"),
    ("nat_entries_checked", "Number of NAT/VIP/port-forward rules inspected", "int"),
    ("exposure_score", "External NAT attack-surface score (0-100)", "int"),
    ("exposure_grade", "Attack-surface letter grade (A-F)"),
    ("cisa_bod_23_02_ready", "Whether NAT/VIP config passes CISA BOD 23-02 internet management checks", "bool"),
    ("findings", "Exposed management/database ports and unrestricted 1:1 NAT findings", "list"),
    ("recommendations", "Prioritized CISA BOD 23-02 remediation actions", "list"),
    ("generated_at", "UTC ISO timestamp of evaluation"),
)

_HIGH_RISK_PORTS: dict[int, tuple[str, str, int]] = {
    22: ("SSH", "critical", 22),
    23: ("Telnet", "critical", 28),
    161: ("SNMP", "high", 18),
    389: ("LDAP", "critical", 25),
    445: ("SMB", "critical", 30),
    1433: ("MSSQL", "critical", 25),
    2375: ("Docker-Unauth", "critical", 30),
    3306: ("MySQL", "critical", 25),
    3389: ("RDP", "critical", 28),
    5432: ("PostgreSQL", "critical", 25),
    5985: ("WinRM-HTTP", "critical", 25),
    5986: ("WinRM-HTTPS", "high", 20),
    6379: ("Redis", "critical", 28),
    9200: ("Elasticsearch", "high", 20),
}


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
    if "destination-translation" in low or "rulebase nat" in low:
        return "panos"
    if "config firewall vip" in low or "set extip" in low:
        return "fortigate"
    if "ip nat inside source static" in low:
        return "iosxe"
    if "security nat destination" in low or "security nat static" in low:
        return "junos"
    if "set nat destination rule" in low:
        return "vyos"
    if "/ip firewall nat" in low:
        return "mikrotik"
    if "<nat>" in low or "<associated-rule-id>" in low:
        return "pfsense"
    return "generic"


def audit_nat_exposure(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit NAT / VIP / port-forwarding configuration text against CISA BOD 23-02."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty NAT/VIP configuration text")
    v_used = _detect_vendor(text, vendor)
    findings: list[dict[str, Any]] = []
    recs: list[str] = []
    penalty = 0

    for port, (svc, sev, pen) in _HIGH_RISK_PORTS.items():
        pat = rf"(?:extport|mappedport|dst-port|to-ports|destination\s+port|service|tcp|udp|<external-port>|<local-port>)[^\n\r]{{0,32}}\b{port}\b"
        if re.search(pat, text, flags=re.IGNORECASE):
            penalty += pen
            rec = f"Remove internet NAT/VIP exposure for {svc}/{port} (CISA BOD 23-02); gate access behind Zero-Trust VPN or bastion."
            findings.append(
                {
                    "finding_id": f"exposed_{svc.lower().replace('-', '_')}_{port}",
                    "severity": sev,
                    "standard": "CISA BOD 23-02 / NIST SP 800-41",
                    "port": port,
                    "service": svc,
                    "summary": f"Internet-exposed {svc} (port {port}) detected in NAT/VIP policy",
                    "remediation": rec,
                }
            )
            recs.append(rec)

    if re.search(r"(?:set\s+portforward\s+disable|ip\s+nat\s+inside\s+source\s+static\s+\d+\.\d+\.\d+\.\d+\s+\d+\.\d+\.\d+\.\d+\s*$|destination-translation\s+translated-address\s+[^\n\r]+$(?!.*translated-port))", text, flags=re.IGNORECASE | re.MULTILINE):
        penalty += 18
        rec = "Replace unrestricted 1:1 static NAT / all-port VIP with explicit port-forwarding for required application ports only."
        findings.append(
            {
                "finding_id": "unrestricted_1to1_static_nat",
                "severity": "high",
                "standard": "CISA BOD 23-02 / NIST SP 800-41",
                "port": 0,
                "service": "all-ports",
                "summary": "Unrestricted 1:1 static NAT or all-port VIP forwards every port to an internal host",
                "remediation": rec,
            }
        )
        recs.append(rec)

    entries = max(1, len(re.findall(r"\b(?:edit|rule|ip\s+nat\s+inside|add\s+chain=dstnat|<rule>)\b", text, flags=re.IGNORECASE)))
    score = max(0, 100 - min(100, penalty))
    crit_or_high = sum(1 for f in findings if f["severity"] in ("critical", "high"))
    return {
        "vendor": v_used,
        "nat_entries_checked": entries,
        "exposure_score": score,
        "exposure_grade": _grade(score),
        "cisa_bod_23_02_ready": score >= 85 and crit_or_high == 0,
        "findings": findings,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_nat_exposure_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# CISA BOD 23-02 & External NAT/VIP Attack-Surface Audit",
        "",
        f"- **Vendor:** `{res['vendor']}` | **NAT/VIP Entries Checked:** `{res['nat_entries_checked']}`",
        f"- **Attack-Surface Score:** **{res['exposure_score']} / 100 ({res['exposure_grade']})**",
        f"- **CISA BOD 23-02 Ready:** `{'YES' if res['cisa_bod_23_02_ready'] else 'NO'}`",
        "",
    ]
    if res.get("findings"):
        lines.extend(["## Exposure Findings", "", "| Severity | Service/Port | Summary | Remediation |", "| --- | --- | --- | --- |"])
        for f in res["findings"]:
            lines.append(f"| {str(f['severity']).upper()} | `{f['service']}/{f['port']}` | {f['summary']} | {f['remediation']} |")
    else:
        lines.append("No CISA BOD 23-02 management-port or unrestricted 1:1 NAT exposures detected.")
    lines.append("")
    return "\n".join(lines)


@router.post("/api/v1/network/nat-exposure/audit")
async def api_network_nat_exposure_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_nat_exposure(str(body.get("config_text") or ""), vendor=str(body.get("vendor") or ""))
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/nat-exposure/audit.md")
async def ui_network_nat_exposure_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_nat_exposure(str(form.get("config_text") or ""), vendor=str(form.get("vendor") or ""))
    audit(u, f"Exported CISA BOD 23-02 NAT exposure audit ({res['vendor']}, score {res['exposure_score']})")
    return Response(
        render_nat_exposure_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-nat-exposure-audit.md"'},
    )
