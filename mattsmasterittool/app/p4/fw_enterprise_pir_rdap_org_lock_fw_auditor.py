"""Firewall Enterprise Auditor FWV221A: Live Zero-Key PIR RDAP .org Domain Registry-Lock Hygiene."""
from __future__ import annotations

import http.client
import json
import re
import time
from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

_ORG_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.org$")

COLS = [
    ("domain", "Audited .org domain", "text"),
    ("transfer_locked", "EPP client or server transfer prohibited", "bool"),
    ("delete_locked", "EPP client or server delete prohibited", "bool"),
    ("delegation_signed", "RDAP secureDNS delegationSigned flag", "bool"),
    ("ns_count", "Number of RDAP nameservers", "int"),
    ("source_mode", "Live API or offline payload", "text"),
    ("score", "Posture score 0-100", "int"),
    ("grade", "Posture grade A-F", "text"),
    ("findings", "Audit findings", "list"),
]


def fetch_pir_rdap_org(domain: str = "ietf.org", timeout: int = 10) -> dict[str, Any]:
    """Query Public Interest Registry (PIR) .org RDAP API for domain lock & DNSSEC state (zero-key, bounded)."""
    dom = str(domain or "").strip().rstrip(".").lower()
    if not _ORG_DOMAIN_RE.match(dom):
        raise ValueError("domain must be a valid second-level .org domain")
    t0 = time.monotonic()
    conn = http.client.HTTPSConnection("rdap.publicinterestregistry.org", timeout=timeout)
    try:
        conn.request(
            "GET",
            f"/rdap/domain/{dom}",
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


def audit_pir_rdap_org(payload: dict[str, Any]) -> dict[str, Any]:
    """Evaluate .org domain EPP lock and DNSSEC anti-hijacking posture via PIR RDAP."""
    domain = str(payload.get("domain") or "ietf.org").strip().rstrip(".").lower()
    live = bool(payload.get("live", False))
    rdap = payload.get("rdap") if isinstance(payload.get("rdap"), dict) else None
    source_mode = "offline"
    elapsed_s = 0.0
    http_status = 200

    if rdap is None and live:
        fetched = fetch_pir_rdap_org(domain=domain, timeout=int(payload.get("timeout", 10)))
        source_mode = "live"
        elapsed_s = fetched.get("elapsed_s", 0.0)
        http_status = fetched.get("http_status", 0)
        rdap = fetched.get("rdap") or {}
    elif rdap is None:
        rdap = {
            "ldhName": "example.org",
            "status": ["client transfer prohibited", "server delete prohibited"],
            "secureDNS": {"delegationSigned": True},
            "nameservers": [{"ldhName": "ns1.example.org"}, {"ldhName": "ns2.example.net"}],
        }

    findings: list[dict[str, Any]] = []
    score = 100

    statuses = {str(s).strip().lower() for s in (rdap.get("status") or [])}
    transfer_locked = ("client transfer prohibited" in statuses) or ("server transfer prohibited" in statuses)
    delete_locked = ("client delete prohibited" in statuses) or ("server delete prohibited" in statuses)
    delegation_signed = bool((rdap.get("secureDNS") or {}).get("delegationSigned", False))
    ns_count = len(rdap.get("nameservers") or [])

    if not transfer_locked:
        score -= 35
        findings.append({"id": "FWV221A-01", "severity": "high", "title": ".org domain lacks EPP transfer-prohibited lock", "remediation": "Enable clientTransferProhibited and PIR Registry Lock at the registrar."})
    if not delete_locked:
        score -= 25
        findings.append({"id": "FWV221A-02", "severity": "high", "title": ".org domain lacks EPP delete-prohibited lock", "remediation": "Enable clientDeleteProhibited / serverDeleteProhibited to prevent domain deletion."})
    if not delegation_signed:
        score -= 25
        findings.append({"id": "FWV221A-03", "severity": "high", "title": "PIR RDAP reports secureDNS.delegationSigned=false (DNSSEC inactive)", "remediation": "Sign the .org zone with DNSSEC and publish DS records at PIR."})
    if ns_count < 2:
        score -= 15
        findings.append({"id": "FWV221A-04", "severity": "medium", "title": f"PIR RDAP reports fewer than 2 authoritative nameservers ({ns_count})", "remediation": "Publish at least two diverse authoritative nameservers per RFC 2182."})

    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "schema": "mmit.fw.pir_rdap_org_lock.v1",
        "domain": str(rdap.get("ldhName") or domain).lower(),
        "transfer_locked": transfer_locked,
        "delete_locked": delete_locked,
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


@router.post("/api/v1/network/fw-pir-rdap-org-lock/audit")
async def api_audit_pir_rdap_org(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(audit_pir_rdap_org(payload))


@router.get("/network/fw-pir-rdap-org-lock/report.md")
async def md_pir_rdap_org_report():
    res = audit_pir_rdap_org({})
    lines = [
        "# PIR RDAP .org Domain Registry-Lock Audit (FWV221A)",
        f"- Domain: {res['domain']} | Transfer Lock: {res['transfer_locked']} | DNSSEC: {res['delegation_signed']}",
        f"- Score: {res['score']}/100 (Grade {res['grade']})",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
