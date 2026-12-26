"""Enterprise AI/ML Ray (8265), Jupyter (8888), Apache Spark (7077) & MLflow (5000) Pipeline Firewall Auditor.

Standard: NIST AI RMF / OWASP ML Top 10 / ShadowRay Mitigation / NIST SP 800-53 SC-7
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_AIML_RAY8265_JUPYTER8888_SPARK7077_FW_SEC = [
    ('device_name', 'AI/ML cluster firewall or GPU-VRF gateway hostname', 'text'),
    ('ray_dashboard_8265_isolated', 'True when Ray Dashboard 8265 and GCS 6379 are blocked from untrusted zones', 'bool'),
    ('jupyter_8888_sso_gated', 'True when Jupyter 8888 is gated behind an HTTPS SSO reverse proxy', 'bool'),
    ('spark_7077_airflow_8080_segmented', 'True when Spark 7077/6066 and Airflow 8080 are isolated to data-eng VRF', 'bool'),
    ('mlflow_5000_model_egress_locked', 'True when MLflow 5000 is authenticated and GPU-cluster egress is allowlisted', 'bool'),
    ('aiml_cluster_probes_logged_siem', 'True when unauthorized AI/ML cluster port probes are logged to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('ray_dashboard_8265_isolated', 'Ray Dashboard/Jobs API TCP 8265 & GCS 6379 Blocked from WAN & Non-Cluster Subnets', 25, 'Block Ray TCP 8265 and 6379/10001 across all perimeter and campus zones to prevent unauthenticated ShadowRay RCE.'),
    ('jupyter_8888_sso_gated', 'JupyterHub/Notebook TCP 8888 Isolated Behind Authenticated HTTPS SSO Proxy', 25, 'Never expose raw Jupyter TCP 8888; enforce HTTPS SSO reverse proxy with token/OIDC auth and dedicated notebook VLANs.'),
    ('spark_7077_airflow_8080_segmented', 'Apache Spark Master (7077/6066) & Airflow Web (8080) Segmented to Data-Eng VRF', 25, 'Block Spark REST submission TCP 6066, Master 7077, and Airflow 8080 from untrusted zones to stop unauthorized job execution.'),
    ('mlflow_5000_model_egress_locked', 'MLflow Tracking TCP 5000 & GPU-Cluster Egress Restricted Against Model Weight Exfil', 15, 'Isolate MLflow 5000 behind authenticated TLS and enforce egress allowlists on GPU training clusters to prevent model-weight theft.'),
    ('aiml_cluster_probes_logged_siem', 'Unauthorized TCP 5000/6066/7077/8265/8888 Probes Logged to SOC SIEM', 10, 'Log denied connections to Ray, Jupyter, Spark, and MLflow ports to SIEM for AI-infrastructure hijacking detection.'),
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
        raw_items = [{'device_name': 'fw-gpu-cluster-01.example.com', 'ray_dashboard_8265_isolated': True, 'jupyter_8888_sso_gated': True, 'spark_7077_airflow_8080_segmented': True, 'mlflow_5000_model_egress_locked': True, 'aiml_cluster_probes_logged_siem': True}, {'device_name': 'fw-legacy-ml-02.example.net', 'ray_dashboard_8265_isolated': False, 'jupyter_8888_sso_gated': False, 'spark_7077_airflow_8080_segmented': False, 'mlflow_5000_model_egress_locked': False, 'aiml_cluster_probes_logged_siem': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV152C',
        "title": 'Enterprise AI/ML Ray (8265), Jupyter (8888), Apache Spark (7077) & MLflow (5000) Pipeline Firewall Auditor',
        "standard": 'NIST AI RMF / OWASP ML Top 10 / ShadowRay Mitigation / NIST SP 800-53 SC-7',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/aiml-ray8265-jupyter8888-spark7077-fw-sec/audit")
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


@router.get("/network/aiml-ray8265-jupyter8888-spark7077-fw-sec/report.md")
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
