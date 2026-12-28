"""Firewall Enterprise Auditor FWV220A: Live Zero-Key Verisign RDAP .com Domain Registry-Lock Hygiene."""
from __future__ import annotations

import http.client
import json
import re
import time
from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

_COM_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.com$")

COLS = [
    ("domain", "Audited .com domain", "text"),
    ("transfer_locked", "EPP client or server transfer prohibited", "bool"),
    ("registry_locked", "EPP server update/delete/transfer prohibited (Registry Lock)", "bool"),
    ("delegation_signed", "RDAP secureDNS delegationSigned flag", "bool"),
    ("ns_count", "Number of RDAP nameservers", "int"),
    ("source_mode", "Live API or offline payload", "text"),
    ("score", "Posture score 0-100", "int"),
    ("grade", "Posture grade A-F", "text"),
    ("findings", "Audit findings", "list"),
]


def fetch_verisign_rdap_com(domain: str = "cloudflare.com", timeout: int = 10) -> dict[str, Any]:
    """Query Verisign .com RDAP API for domain lock & DNSSEC state (zero-key, bounded)."""
    dom = str(domain or "").strip().rstrip(".").lower()
    if not _COM_DOMAIN_RE.match(dom):
        raise ValueError("domain must be a valid second-level .com domain")
    t0 = time.monotonic()
    conn = http.client.HTTPSConnection("rdap.verisign.com", timeout=timeout)
    try:
        conn.request(
            "GET",
            f"/com/v1/domain/{dom}",
            headers={"Accept": "application/rdap+json", "User-Agent": "MMIT-FW-Auditor/1.0"},
        )
        resp = conn.getresponse()
        raw = resp.read(131072)
        status_code = resp.status
    finally:
        conn.close()
    elapsed = round(time.monotonic() - t0, 3)
    if status_code != 200:
        return {"ok": False, "http_status": status_code, "elapsed_s": elapsed, "rdap": {}}
    parsed = json.loads(raw.decode("utf-8", errors="replace"))
    return {"ok": True, "http_status": status_code, "elapsed_s": elapsed, "rdap": parsed}


def audit_verisign_rdap_com(payload: dict[str, Any]) -> dict[str, Any]:
    """Evaluate .com domain EPP lock, Registry Lock, and DNSSEC anti-hijacking posture."""
    domain = str(payload.get("domain") or "cloudflare.com").strip().rstrip(".").lower()
    live = bool(payload.get("live", False))
    rdap = payload.get("rdap") if isinstance(payload.get("rdap"), dict) else None
    source_mode = "offline"
    elapsed_s = 0.0
    http_status = 200

    if rdap is None and live:
        fetched = fetch_verisign_rdap_com(domain=domain, timeout=int(payload.get("timeout", 10)))
        source_mode = "live"
        elapsed_s = fetched.get("elapsed_s", 0.0)
        http_status = fetched.get("http_status", 0)
        rdap = fetched.get("rdap") or {}
    elif rdap is None:
        rdap = {
            "ldhName": "EXAMPLE.COM",
            "status": [
                "client delete prohibited",
                "client transfer prohibited",
                "client update prohibited",
                "server delete prohibited",
                "server transfer prohibited",
                "server update prohibited",
            ],
            "secureDNS": {"delegationSigned": True},
            "nameservers": [{"ldhName": "NS1.EXAMPLE.ORG"}, {"ldhName": "NS2.EXAMPLE.NET"}],
        }

    findings: list[dict[str, Any]] = []
    score = 100

    statuses = {str(s).strip().lower() for s in (rdap.get("status") or [])}
    transfer_locked = ("client transfer prohibited" in statuses) or ("server transfer prohibited" in statuses)
    delete_locked = ("client delete prohibited" in statuses) or ("server delete prohibited" in statuses)
    registry_locked = all(
        s in statuses for s in ("server transfer prohibited", "server update prohibited", "server delete prohibited")
    )
    delegation_signed = bool((rdap.get("secureDNS") or {}).get("delegationSigned", False))
    ns_count = len(rdap.get("nameservers") or [])

    if not transfer_locked:
        score -= 30
        findings.append({"id": "FWV220A-01", "severity": "high", "title": "Domain lacks EPP transfer-prohibited lock", "remediation": "Enable clientTransferProhibited and serverTransferProhibited at the registrar."})
    if not delete_locked:
        score -= 20
        findings.append({"id": "FWV220A-02", "severity": "high", "title": "Domain lacks EPP delete-prohibited lock", "remediation": "Enable clientDeleteProhibited and serverDeleteProhibited to prevent accidental/malicious deletion."})
    if not registry_locked:
        score -= 15
        findings.append({"id": "FWV220A-03", "severity": "medium", "title": "Full Verisign Registry Lock (server*Prohibited) not active", "remediation": "Enable out-of-band Verisign Registry Lock for critical perimeter domains."})
    if not delegation_signed:
        score -= 25
        findings.append({"id": "FWV220A-04", "severity": "high", "title": "RDAP reports secureDNS.delegationSigned=false (DNSSEC inactive)", "remediation": "Enable DNSSEC signing and publish DS records at the .com registry."})
    if ns_count < 2:
        score -= 10
        findings.append({"id": "FWV220A-05", "severity": "medium", "title": f"RDAP reports fewer than 2 authoritative nameservers ({ns_count})", "remediation": "Configure at least two diverse authoritative nameservers."})

    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "schema": "mmit.fw.verisign_rdap_com_lock.v1",
        "domain": str(rdap.get("ldhName") or domain).lower(),
        "transfer_locked": transfer_locked,
        "registry_locked": registry_locked,
        "delegation_signed": delegation_signed,
        "ns_count": ns_count,
        "source_mode": source_mode,
        "http_status": http_status,
        "elapsed_s": elapsed_s,
        "score": score,
        "grade": grade,
        "finding_count": len(findings),
        "findings": findings,
    }


@router.post("/api/v1/network/fw-verisign-rdap-com-lock/audit")
async def api_audit_verisign_rdap_com(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(audit_verisign_rdap_com(payload))


@router.get("/network/fw-verisign-rdap-com-lock/report.md")
async def md_verisign_rdap_com_report():
    res = audit_verisign_rdap_com({})
    lines = [
        "# Verisign RDAP .com Domain Registry-Lock Audit (FWV220A)",
        f"- Domain: {res['domain']} | Registry Lock: {res['registry_locked']} | DNSSEC: {res['delegation_signed']}",
        f"- Score: {res['score']}/100 (Grade {res['grade']})",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
