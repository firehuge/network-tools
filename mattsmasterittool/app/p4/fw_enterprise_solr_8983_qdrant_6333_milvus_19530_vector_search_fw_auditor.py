"""Enterprise Apache Solr (8983), Qdrant (6333/6334) & Milvus (19530) Vector/Search-Engine Firewall Auditor.

Standard: OWASP LLM/RAG Top 10 / NIST AI RMF / NIST SP 800-53 SC-7 / SC-8
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_SOLR8983_QDRANT6333_MILVUS19530_VECTOR_FW_SEC = [
    ('device_name', 'Search/RAG-tier firewall hostname', 'text'),
    ('solr_8983_isolated_app_tier_only', 'True when Apache Solr 8983 is isolated to app-tier subnets with TLS', 'bool'),
    ('qdrant_6333_6334_rag_subnet_only', 'True when Qdrant 6333/6334 are isolated strictly to RAG/AI subnets', 'bool'),
    ('milvus_19530_9091_meilisearch_7700_locked', 'True when Milvus 19530/9091 and Meilisearch 7700 are blocked from untrusted zones', 'bool'),
    ('vector_db_outbound_egress_blocked', 'True when vector/search DB nodes are blocked from arbitrary outbound WAN egress', 'bool'),
    ('vector_search_probes_logged_siem', 'True when unauthorized vector/search port probes are logged to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('solr_8983_isolated_app_tier_only', 'Apache Solr TCP 8983 Blocked from WAN & Campus; Restricted to App-Tier with TLS', 25, 'Block Apache Solr TCP 8983 across perimeter and user zones to prevent unauthenticated ConfigSet/Velocity RCE and index theft.'),
    ('qdrant_6333_6334_rag_subnet_only', 'Qdrant Vector DB HTTP (6333) & gRPC (6334) Isolated Strictly to RAG/AI App Subnets', 25, 'Restrict Qdrant 6333/6334 exclusively to authenticated RAG inference services with TLS and API-key enforcement.'),
    ('milvus_19530_9091_meilisearch_7700_locked', 'Milvus gRPC (19530/9091) & Meilisearch (7700) Blocked from Untrusted Zones', 25, 'Deny public and campus access to Milvus 19530/9091 and Meilisearch 7700 so proprietary embeddings and documents cannot be scraped.'),
    ('vector_db_outbound_egress_blocked', 'Search & Vector DB Nodes Blocked from Arbitrary Outbound Internet Egress', 15, 'Drop outbound WAN traffic from Solr, Qdrant, and Milvus hosts to block JNDI/SSRF callbacks and data exfiltration.'),
    ('vector_search_probes_logged_siem', 'Unauthorized TCP 6333/7700/8983/19530 Probes Logged to SOC SIEM', 10, 'Log denied connections targeting vector and search-engine ports to SOC SIEM for RAG-index scraping detection.'),
]


def _grade(score: int) -> tuple[str, str]:
    if score >= 90:
        return "A", "low"
    if score >= 80:
        return "B", "low"
    if score >= 70:
        return "C", "medium"
    if score >= 60:
        return "D", "high"
    return "F", "critical"


def audit_target(item: dict) -> dict:
    score = 0
    findings = []
    res = {'device_name': str(item.get('device_name') or "unnamed-target.example.com")}
    for key, label, weight, remediation in CHECKS:
        passed = bool(item.get(key, False))
        res[key] = passed
        if passed:
            score += weight
        else:
            findings.append({"control": key, "label": label, "weight": weight, "remediation": remediation})
    grade, risk = _grade(score)
    res["score"] = score
    res["grade"] = grade
    res["risk_level"] = risk
    res["findings"] = findings
    return res


def run_audit(payload: dict) -> dict:
    raw_items = payload.get("items") or payload.get("targets")
    if not isinstance(raw_items, list) or not raw_items:
        raw_items = [{'device_name': 'fw-rag-vector-01.example.com', 'solr_8983_isolated_app_tier_only': True, 'qdrant_6333_6334_rag_subnet_only': True, 'milvus_19530_9091_meilisearch_7700_locked': True, 'vector_db_outbound_egress_blocked': True, 'vector_search_probes_logged_siem': True}, {'device_name': 'fw-legacy-search-02.example.net', 'solr_8983_isolated_app_tier_only': False, 'qdrant_6333_6334_rag_subnet_only': False, 'milvus_19530_9091_meilisearch_7700_locked': False, 'vector_db_outbound_egress_blocked': False, 'vector_search_probes_logged_siem': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV156A',
        "title": 'Enterprise Apache Solr (8983), Qdrant (6333/6334) & Milvus (19530) Vector/Search-Engine Firewall Auditor',
        "standard": 'OWASP LLM/RAG Top 10 / NIST AI RMF / NIST SP 800-53 SC-7 / SC-8',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/solr8983-qdrant6333-milvus19530-vector-fw-sec/audit")
async def api_audit(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    if isinstance(tok, JSONResponse):
        return tok
    _ = apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(run_audit(payload))


@router.get("/network/solr8983-qdrant6333-milvus19530-vector-fw-sec/report.md")
async def md_report():
    report = run_audit({})
    lines = [
        f"# {report['title']}",
        "",
        f"- Standard: {report['standard']}",
        f"- Average Score: {report['average_score']}/100 (Grade {report['grade']}, Risk: {report['risk_level']})",
        "",
        "| Target | Score | Grade | Risk | Findings |",
        "| --- | ---: | :---: | :---: | ---: |",
    ]
    for item in report["items"]:
        lines.append(
            f"| {item['device_name']} | {item['score']} | {item['grade']} | {item['risk_level']} | {len(item['findings'])} |"
        )
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)
