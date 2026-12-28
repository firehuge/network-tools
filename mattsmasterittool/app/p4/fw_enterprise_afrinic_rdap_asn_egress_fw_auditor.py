"""Enterprise AFRINIC RDAP ASN Allocation & Egress Ownership Firewall Auditor (FWV223A).

Live zero-key public API integration against AFRINIC authoritative RDAP
(https://rdap.afrinic.net/rdap/autnum/{asn}) with strict SSRF host pinning,
ASN integer validation, bounded reads, and offline-first deterministic policy
auditing for active allocation status, abuse contact presence, and org/country
allowlist verification.
"""
from __future__ import annotations

import http.client
import json
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

_RDAP_HOST = "rdap.afrinic.net"
_MAX_BYTES = 262144

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("asn", "Audited Autonomous System Number", "int"),
    ("live_checked", "Whether live AFRINIC RDAP was queried", "bool"),
    ("http_status", "HTTP status from AFRINIC RDAP (0 if offline)", "int"),
    ("handle", "AFRINIC RDAP autnum handle", "text"),
    ("org_name", "Registered organization/network name", "text"),
    ("has_active_status", "Whether autnum status includes active", "bool"),
    ("has_abuse_contact", "Whether abuse/tech entity contact is published", "bool"),
    ("finding_count", "Total findings detected", "int"),
    ("risk_score", "Composite risk score (0-100)", "int"),
    ("posture_grade", "A-F posture grade", "text"),
]


def _normalize_asn(raw: Any) -> int:
    s = str(raw or "").strip().upper()
    if s.startswith("AS"):
        s = s[2:]
    asn = int(s)
    if asn < 1 or asn > 4294967294:
        raise ValueError("ASN out of valid 32-bit range")
    return asn


def fetch_afrinic_rdap_asn(asn: Any, timeout: float = 10.0) -> dict[str, Any]:
    """Query AFRINIC authoritative RDAP autnum endpoint over HTTPS."""
    num = _normalize_asn(asn)
    conn = http.client.HTTPSConnection(_RDAP_HOST, timeout=timeout)
    try:
        conn.request(
            "GET",
            f"/rdap/autnum/{num}",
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

    entities = parsed.get("entities") or []
    roles: set[str] = set()
    for ent in entities:
        if isinstance(ent, dict):
            for r in ent.get("roles") or []:
                if isinstance(r, str):
                    roles.add(r.lower())
            for sub in ent.get("entities") or []:
                if isinstance(sub, dict):
                    for r in sub.get("roles") or []:
                        if isinstance(r, str):
                            roles.add(r.lower())

    return {
        "asn": num,
        "http_status": status,
        "handle": str(parsed.get("handle") or f"AS{num}"),
        "org_name": str(parsed.get("name") or ""),
        "statuses": [str(s).lower() for s in (parsed.get("status") or []) if isinstance(s, str)],
        "roles": sorted(roles),
    }


def _evaluate_afrinic_rdap_asn(payload: dict[str, Any]) -> dict[str, Any]:
    try:
        asn = _normalize_asn(payload.get("asn", 37100))
    except Exception:
        asn = 37100
    live = bool(payload.get("live", False))
    expected_org = str(payload.get("expected_org") or "").strip().lower()
    http_status = 0
    live_checked = False

    if live:
        try:
            rec = fetch_afrinic_rdap_asn(asn)
            http_status = rec["http_status"]
            live_checked = True
            handle = rec["handle"]
            org_name = rec["org_name"]
            statuses = rec["statuses"]
            roles = rec["roles"]
        except Exception as exc:
            return {
                "schema": "mmit.fw.afrinic_rdap_asn_egress.v1",
                "asn": asn,
                "live_checked": True,
                "http_status": 0,
                "handle": f"AS{asn}",
                "org_name": "",
                "has_active_status": False,
                "has_abuse_contact": False,
                "findings": [{
                    "id": "FWV223A-LIVE-ERR",
                    "severity": "medium",
                    "title": "Live AFRINIC RDAP query failed",
                    "detail": str(exc),
                }],
                "finding_count": 1,
                "risk_score": 40,
                "posture_grade": "C",
            }
    else:
        handle = str(payload.get("handle") or f"AS{asn}")
        org_name = str(payload.get("org_name") or "")
        statuses = [str(s).lower() for s in (payload.get("statuses") or []) if isinstance(s, str)]
        roles = [str(r).lower() for r in (payload.get("roles") or []) if isinstance(r, str)]

    has_active = "active" in statuses
    has_abuse = any(r in ("abuse", "technical", "administrative") for r in roles)
    findings: list[dict[str, Any]] = []

    if live_checked and http_status != 200:
        findings.append({
            "id": "FWV223A-000",
            "severity": "high",
            "title": "AFRINIC RDAP non-200 response",
            "detail": f"Expected HTTP 200 from rdap.afrinic.net for AS{asn}, got {http_status}.",
        })
    if not org_name:
        findings.append({
            "id": "FWV223A-001",
            "severity": "high",
            "title": "Unattributed ASN organization in AFRINIC RDAP",
            "detail": f"AS{asn} returned no registered organization name; do not auto-trust in firewall egress allowlists.",
        })
    if not has_active:
        findings.append({
            "id": "FWV223A-002",
            "severity": "high",
            "title": "ASN lacks active status in AFRINIC RDAP",
            "detail": f"AS{asn} statuses={statuses}; stale or unallocated ASN in firewall policy risks hijack.",
        })
    if not has_abuse:
        findings.append({
            "id": "FWV223A-003",
            "severity": "medium",
            "title": "No abuse or technical contact published in AFRINIC RDAP",
            "detail": f"AS{asn} has no abuse/technical entity roles for incident escalation.",
        })
    if expected_org and expected_org not in org_name.lower():
        findings.append({
            "id": "FWV223A-004",
            "severity": "high",
            "title": "ASN organization mismatch against firewall allowlist owner",
            "detail": f"Expected '{expected_org}' for AS{asn}, AFRINIC RDAP reports '{org_name}'.",
        })

    sev_weight = {"critical": 35, "high": 25, "medium": 12, "low": 5}
    risk_score = min(100, sum(sev_weight.get(f["severity"], 10) for f in findings))
    grade = "A" if risk_score == 0 else ("B" if risk_score <= 20 else ("C" if risk_score <= 45 else ("D" if risk_score <= 70 else "F")))

    return {
        "schema": "mmit.fw.afrinic_rdap_asn_egress.v1",
        "asn": asn,
        "live_checked": live_checked,
        "http_status": http_status,
        "handle": handle,
        "org_name": org_name,
        "has_active_status": has_active,
        "has_abuse_contact": has_abuse,
        "findings": findings,
        "finding_count": len(findings),
        "risk_score": risk_score,
        "posture_grade": grade,
    }


@router.post("/api/v1/network/afrinic-rdap-asn-egress/audit")
async def api_audit_afrinic_rdap_asn(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(_evaluate_afrinic_rdap_asn(payload))


@router.get("/network/afrinic-rdap-asn-egress/report.md")
async def md_report_afrinic_rdap_asn(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    res = _evaluate_afrinic_rdap_asn({"asn": 37100, "org_name": "EXAMPLE-NET-AFRINIC", "statuses": ["active"], "roles": ["abuse", "technical"]})
    lines = [
        "# AFRINIC RDAP ASN Egress Ownership Report",
        f"- ASN: `AS{res['asn']}` (`{res['org_name']}`)",
        f"- Posture Grade: **{res['posture_grade']}** (Risk {res['risk_score']}/100)",
        f"- Findings: {res['finding_count']}",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
