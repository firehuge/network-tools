"""Out-of-Band (OOB) Console, BMC/iDRAC/iLO & Management Plane Air-Gap Auditor.

Audits management-plane enclaves against NIST AC-3/AC-17 and CISA Management
Interface Hardening Guidance for:
- Management/BMC interfaces exposed to internet-routable networks
- Missing dedicated OOB VRF/VLAN separation from production data plane
- Missing MFA bastion/PAM jump-host enforcement
- Non-FIPS SSH ciphers, unrotated default BMC credentials, or missing audit syslog.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_OOB_AIRGAP = [
    ("enclaves_evaluated", "Total OOB/management enclaves audited", "int"),
    ("oob_score", "Management-plane & OOB air-gap security score (0-100)", "int"),
    ("internet_exposed_mgmt", "Enclaves with internet-routable management/BMC interfaces", "int"),
    ("missing_mfa_bastion", "Enclaves lacking MFA bastion/PAM enforcement", "int"),
    ("unrotated_default_creds", "Enclaves with unrotated default BMC/console credentials", "int"),
    ("oob_hardened", "True when score >= 85 and zero internet-exposed/default-cred criticals", "bool"),
]


def audit_oob_bmc_enclaves(enclaves: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = list(enclaves or [])
    findings: list[dict[str, Any]] = []
    inet_exp = 0
    no_mfa = 0
    def_creds = 0
    penalties = 0

    for e in items:
        name = str(e.get("name", "unnamed-enclave"))
        ded_oob = bool(e.get("dedicated_oob_vrf_vlan", False))
        mfa_bast = bool(e.get("mfa_bastion_only", False))
        no_inet = bool(e.get("no_internet_routable_mgmt", False))
        fips_ssh = bool(e.get("ssh_v2_fips_ciphers_only", False))
        rotated = bool(e.get("default_creds_rotated", False))
        syslog = bool(e.get("syslog_audit_enabled", False))

        issues: list[str] = []
        sev = "low"

        if not no_inet:
            inet_exp += 1
            penalties += 35
            sev = "critical"
            issues.append("Management/BMC interface is reachable from internet-routable networks")
        if not rotated:
            def_creds += 1
            penalties += 25
            sev = "critical"
            issues.append("Default BMC/iDRAC/iLO/console credentials not rotated")
        if not mfa_bast:
            no_mfa += 1
            penalties += 20
            if sev != "critical":
                sev = "high"
            issues.append("Management plane not restricted to MFA PAM/bastion jump hosts")
        if not ded_oob:
            penalties += 15
            if sev == "low":
                sev = "high"
            issues.append("No dedicated OOB VRF/VLAN isolation from production data plane")
        if not fips_ssh or not syslog:
            penalties += 10
            issues.append("Non-FIPS SSH ciphers allowed or OOB audit syslog disabled")

        if issues:
            findings.append({"enclave": name, "severity": sev, "issues": issues})

    score = max(0, 100 - min(100, penalties)) if items else 100
    return {
        "enclaves_evaluated": len(items),
        "oob_score": score,
        "internet_exposed_mgmt": inet_exp,
        "missing_mfa_bastion": no_mfa,
        "unrotated_default_creds": def_creds,
        "oob_hardened": score >= 85 and inet_exp == 0 and def_creds == 0,
        "findings": findings,
    }


def render_oob_bmc_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Out-of-Band (OOB) Console, BMC & Management-Plane Air-Gap Audit",
        f"- **Enclaves Audited:** `{res['enclaves_evaluated']}` | **OOB Score:** `{res['oob_score']}/100` (Hardened: `{res['oob_hardened']}`)",
        f"- **Internet-Exposed Mgmt:** `{res['internet_exposed_mgmt']}` | **Default Creds:** `{res['unrotated_default_creds']}` | **Missing MFA Bastion:** `{res['missing_mfa_bastion']}`",
        "",
    ]
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] `{f['enclave']}`**: {'; '.join(f['issues'])}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/oob-bmc-console-airgap/audit")
async def api_audit_oob_bmc(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_oob_bmc_enclaves(body.get("enclaves"))
    return JSONResponse(res)


@router.post("/network/oob-bmc-console-airgap/audit.md")
async def ui_audit_oob_bmc_md(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_oob_bmc_enclaves(body.get("enclaves"))
    return PlainTextResponse(render_oob_bmc_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
