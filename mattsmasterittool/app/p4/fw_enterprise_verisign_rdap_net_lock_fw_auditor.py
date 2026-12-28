"""Enterprise Verisign RDAP .net Domain Registry-Lock & DNSSEC Firewall Auditor (FWV222A).

Live zero-key public API integration against Verisign authoritative .net RDAP
(https://rdap.verisign.com/net/v1/domain/{domain}) with strict SSRF host pinning,
RFC 1035 .net domain validation, bounded reads, and offline-first deterministic
policy auditing for DNSSEC delegation signing, EPP server*Prohibited Registry Lock,
and authoritative nameserver diversity.
"""
from __future__ import annotations

import http.client
import json
import re
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

_NET_DOMAIN_RE = re.compile(r"^(?=.{5,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+net$")
_RDAP_HOST = "rdap.verisign.com"
_MAX_BYTES = 262144

_REQUIRED_SERVER_LOCKS = (
    "server delete prohibited",
    "server transfer prohibited",
    "server update prohibited",
)

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("domain", "Audited .net domain name", "text"),
    ("live_checked", "Whether live Verisign .net RDAP was queried", "bool"),
    ("http_status", "HTTP status from Verisign .net RDAP (0 if offline)", "int"),
    ("delegation_signed", "DNSSEC delegationSigned status", "bool"),
    ("server_lock_count", "Count of EPP server*Prohibited Registry Locks", "int"),
    ("nameserver_count", "Count of authoritative nameservers", "int"),
    ("finding_count", "Total findings detected", "int"),
    ("risk_score", "Composite risk score (0-100)", "int"),
    ("posture_grade", "A-F posture grade", "text"),
]


def _normalize_net_domain(raw: str) -> str:
    dom = (raw or "").strip().lower().rstrip(".")
    if not _NET_DOMAIN_RE.match(dom):
        raise ValueError("Invalid .net domain name")
    return dom


def fetch_verisign_rdap_net(domain: str, timeout: float = 8.0) -> dict[str, Any]:
    """Query Verisign authoritative .net RDAP over HTTPS with strict host pinning."""
    dom = _normalize_net_domain(domain)
    conn = http.client.HTTPSConnection(_RDAP_HOST, timeout=timeout)
    try:
        conn.request(
            "GET",
            f"/net/v1/domain/{dom}",
            headers={
                "Accept": "application/rdap+json",
                "User-Agent": "MMIT-FW-Auditor/1.0",
            },
        )
        resp = conn.getresponse()
        raw = resp.read(_MAX_BYTES)
        status = int(resp.status)
    finally:
        conn.close()

    parsed: dict[str, Any] = {}
    if status == 200 and raw:
        try:
            obj = json.loads(raw.decode("utf-8", errors="replace"))
            if isinstance(obj, dict):
                parsed = obj
        except Exception:
            parsed = {}
    return {
        "domain": dom,
        "http_status": status,
        "ldh_name": str(parsed.get("ldhName") or dom),
        "statuses": [str(s).lower() for s in (parsed.get("status") or []) if isinstance(s, str)],
        "delegation_signed": bool((parsed.get("secureDNS") or {}).get("delegationSigned", False)),
        "nameservers": [
            str(ns.get("ldhName") or "").lower()
            for ns in (parsed.get("nameservers") or [])
            if isinstance(ns, dict) and ns.get("ldhName")
        ],
    }


def _evaluate_verisign_rdap_net(payload: dict[str, Any]) -> dict[str, Any]:
    domain = str(payload.get("domain") or "example.net").strip().lower().rstrip(".")
    live = bool(payload.get("live", False))
    http_status = 0
    live_checked = False

    if live:
        try:
            rec = fetch_verisign_rdap_net(domain)
            http_status = rec["http_status"]
            live_checked = True
            statuses = rec["statuses"]
            delegation_signed = rec["delegation_signed"]
            nameservers = rec["nameservers"]
        except Exception as exc:
            return {
                "schema": "mmit.fw.verisign_rdap_net_lock.v1",
                "domain": domain,
                "live_checked": True,
                "http_status": 0,
                "error": str(exc),
                "delegation_signed": False,
                "server_lock_count": 0,
                "nameserver_count": 0,
                "findings": [
                    {
                        "id": "FWV222A-LIVE-ERR",
                        "severity": "medium",
                        "title": "Live Verisign .net RDAP query failed",
                        "detail": str(exc),
                    }
                ],
                "finding_count": 1,
                "risk_score": 40,
                "posture_grade": "C",
            }
    else:
        statuses = [str(s).lower() for s in (payload.get("statuses") or []) if isinstance(s, str)]
        delegation_signed = bool(payload.get("delegation_signed", False))
        nameservers = [str(ns).lower() for ns in (payload.get("nameservers") or []) if isinstance(ns, str)]

    findings: list[dict[str, Any]] = []
    if live_checked and http_status != 200:
        findings.append(
            {
                "id": "FWV222A-000",
                "severity": "high",
                "title": "Verisign .net RDAP non-200 response",
                "detail": f"Expected HTTP 200 from rdap.verisign.com, received {http_status}.",
            }
        )

    if not delegation_signed:
        findings.append(
            {
                "id": "FWV222A-001",
                "severity": "high",
                "title": "DNSSEC delegationSigned disabled on .net domain",
                "detail": f"{domain} lacks DS delegation signing in Verisign .net RDAP.",
            }
        )

    present_locks = [lk for lk in _REQUIRED_SERVER_LOCKS if lk in statuses]
    missing_locks = [lk for lk in _REQUIRED_SERVER_LOCKS if lk not in statuses]
    if missing_locks:
        findings.append(
            {
                "id": "FWV222A-002",
                "severity": "high" if len(present_locks) == 0 else "medium",
                "title": "Missing EPP server*Prohibited Registry Lock on .net domain",
                "detail": f"Missing Verisign registry locks: {', '.join(missing_locks)}.",
            }
        )

    if len(nameservers) < 2:
        findings.append(
            {
                "id": "FWV222A-003",
                "severity": "medium",
                "title": "Insufficient authoritative nameserver redundancy",
                "detail": f"Only {len(nameservers)} authoritative NS published for {domain}; minimum 2 required.",
            }
        )

    if "client transfer prohibited" not in statuses and "server transfer prohibited" not in statuses:
        findings.append(
            {
                "id": "FWV222A-004",
                "severity": "high",
                "title": "Domain transfer lock absent",
                "detail": f"{domain} has neither client nor server transfer prohibition enabled.",
            }
        )

    sev_weight = {"critical": 35, "high": 25, "medium": 12, "low": 5}
    risk_score = min(100, sum(sev_weight.get(f["severity"], 10) for f in findings))
    grade = "A" if risk_score == 0 else ("B" if risk_score <= 20 else ("C" if risk_score <= 45 else ("D" if risk_score <= 70 else "F")))

    return {
        "schema": "mmit.fw.verisign_rdap_net_lock.v1",
        "domain": domain,
        "live_checked": live_checked,
        "http_status": http_status,
        "delegation_signed": delegation_signed,
        "server_lock_count": len(present_locks),
        "nameserver_count": len(nameservers),
        "findings": findings,
        "finding_count": len(findings),
        "risk_score": risk_score,
        "posture_grade": grade,
    }


@router.post("/api/v1/network/verisign-rdap-net-lock/audit")
async def api_audit_verisign_rdap_net(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(_evaluate_verisign_rdap_net(payload))


@router.get("/network/verisign-rdap-net-lock/report.md")
async def md_report_verisign_rdap_net(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    res = _evaluate_verisign_rdap_net({"domain": "example.net", "delegation_signed": True, "statuses": list(_REQUIRED_SERVER_LOCKS), "nameservers": ["ns1.example.net", "ns2.example.net"]})
    lines = [
        "# Verisign RDAP .net Registry-Lock & DNSSEC Report",
        f"- Domain: `{res['domain']}`",
        f"- Posture Grade: **{res['posture_grade']}** (Risk {res['risk_score']}/100)",
        f"- Findings: {res['finding_count']}",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
