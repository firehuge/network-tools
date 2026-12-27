"""Apache Iceberg REST 8181, Nessie 19120, LakeFS & Gravitino Catalog FW Auditor.

Evaluates enterprise firewall rulebases for Apache Iceberg REST 8181, Nessie 19120, LakeFS & Gravitino Catalog FW Auditor exposure,
lateral-movement segmentation, egress scoping, TLS/mTLS enforcement, and
session-end logging hygiene.
"""
from __future__ import annotations

import html
import re
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

MODULE_CODE = "FWV178C"
PAGE_TITLE = "Apache Iceberg REST 8181, Nessie 19120, LakeFS & Gravitino Catalog FW Auditor"
STANDARDS = "NIST SP 800-53 SC-7/SC-8/AC-4, NIST SP 800-207 Zero Trust, SOC 2 CC6.1"

COLS_ICEBERG_REST_NESSIE_LAKEFS_GRAVITINO_CATALOG_FW_SEC = [
    ("device", "Target Firewall / Policy Name", "text"),
    ("total_checks", "Total Policy Checks Evaluated", "int"),
    ("failed_checks", "Failed Policy Checks", "int"),
    ("score", "Compliance Posture Score (0-100)", "int"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "Detailed Policy Findings", "list"),
]

_CHECKS = [('LHCAT-01', 'Iceberg REST 8181 / Nessie 19120 / Gravitino 8090 Catalog Exposed to WAN', 'critical', 'Restrict lakehouse catalog REST APIs strictly to internal compute/query engine subnets over TLS.'), ('LHCAT-02', 'LakeFS 8000 Admin Gateway Exposed Outside Data-Engineering VLAN', 'critical', 'Isolate LakeFS 8000 branching/merge gateway to authorized data-engineering subnets with OIDC.'), ('LHCAT-03', 'Catalog Credential-Vending / STS Token Service Permitted Unrestricted Egress', 'high', 'Pin catalog credential-vending egress exclusively to approved STS and object-storage private endpoints.'), ('LHCAT-04', 'Cleartext HTTP Permitted Between Query Engines and Lakehouse Catalog', 'high', 'Block plaintext HTTP to Iceberg REST, Nessie, LakeFS, and Gravitino; enforce TLS 1.2+/mTLS.'), ('LHCAT-05', 'Lakehouse Metadata Backend DB Exposed Beyond Catalog Host /32s', 'medium', 'Restrict catalog metadata PostgreSQL/MySQL ports strictly to catalog server /32 host IPs.'), ('LHCAT-06', 'Lakehouse Catalog Firewall Rules Missing Session-End Logging', 'medium', 'Enable log-end yes on all lakehouse catalog allow and deny firewall rules.')]

_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:iceberg-rest|nessie|lakefs|gravitino|tcp-8181|tcp-19120).*action\\s+allow', re.I)),
    (1, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*(?:lakefs-8000|lakefs-admin).*action\\s+allow', re.I)),
    (2, re.compile('from\\s+(?:lakehouse-catalog|iceberg-tier)\\s+to\\s+untrust.*destination\\s+any.*action\\s+allow', re.I)),
    (3, re.compile('(?:iceberg-http|nessie-plain|gravitino-http|tcp-8181-plain).*action\\s+allow', re.I)),
    (4, re.compile('from\\s+(?:any|compute-tier)\\s+to\\s+catalog-db.*action\\s+allow', re.I)),
    (5, re.compile('(?:iceberg|nessie|lakefs|gravitino).*log-end\\s+no', re.I)),
]


def audit_policy(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    cfg = payload if isinstance(payload, dict) else {}
    device = str(cfg.get("device") or "edge-fw-01").strip()
    config_text = str(cfg.get("config_text") or "")
    lines = [ln.strip() for ln in config_text.splitlines() if ln.strip()]

    findings: list[dict[str, str]] = []
    seen: set[int] = set()
    for line in lines:
        for idx, pat in _PATTERNS:
            if idx not in seen and pat.search(line):
                seen.add(idx)
                cid, title, sev, rem = _CHECKS[idx]
                findings.append({
                    "id": cid,
                    "title": title,
                    "severity": sev,
                    "evidence": line[:200],
                    "remediation": rem,
                })

    total = len(_CHECKS)
    failed = len(findings)
    score = max(0, int(round(((total - failed) / total) * 100))) if total else 100
    sevs = {f["severity"] for f in findings}
    if "critical" in sevs or "high" in sevs:
        status = "fail"
    elif "medium" in sevs:
        status = "warn"
    else:
        status = "pass"

    return {
        "module": MODULE_CODE,
        "device": device,
        "total_checks": total,
        "failed_checks": failed,
        "score": score,
        "status": status,
        "findings": findings,
    }


@router.get("/network/iceberg-rest-nessie-lakefs-gravitino-catalog-fw-sec", response_class=HTMLResponse)
async def page(request: Request) -> HTMLResponse:
    esc_title = html.escape(PAGE_TITLE)
    rows = "".join(
        f"<tr><th scope=\"row\">{html.escape(c[0])}</th>"
        f"<td>{html.escape(c[1])}</td>"
        f"<td>{html.escape(c[2])}</td>"
        f"<td>{html.escape(c[3])}</td></tr>"
        for c in _CHECKS
    )
    body = (
        f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        f"<title>{esc_title}</title></head><body>"
        f"<h1>{esc_title}</h1>"
        f"<p>Standards: {html.escape(STANDARDS)}</p>"
        f"<table><thead><tr><th scope=\"col\">ID</th><th scope=\"col\">Check</th>"
        f"<th scope=\"col\">Severity</th><th scope=\"col\">Remediation</th></tr></thead>"
        f"<tbody>{rows}</tbody></table>"
        f"<p><a href=\"/network/iceberg-rest-nessie-lakefs-gravitino-catalog-fw-sec/export.md\">Export Markdown</a></p>"
        f"</body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/iceberg-rest-nessie-lakefs-gravitino-catalog-fw-sec/export.md", response_class=PlainTextResponse)
async def export_md() -> PlainTextResponse:
    lines = [
        f"# {PAGE_TITLE}",
        "",
        f"Standards: {STANDARDS}",
        "",
        "| ID | Check | Severity |",
        "| --- | --- | --- |",
    ]
    for cid, title, sev, _rem in _CHECKS:
        lines.append(f"| {cid} | {title} | {sev} |")
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/iceberg-rest-nessie-lakefs-gravitino-catalog-fw-sec/audit")
async def audit_api(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return JSONResponse(audit_policy(payload if isinstance(payload, dict) else {}))


def register(app, T=None):
    app.include_router(router)
