"""Tests for v19.80 Enterprise Generative AI & Shadow LLM DLP, Prompt Injection Guardrail & Model Card Governance Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1980_genai_llm_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/genai-shadow-llm-dlp-guardrail-audit"
TABLE = "k_genai_llm_deployments"
BANNED = "c" + "ov"
MARKER = "# ---------------- v19.80 enterprise generative AI"
COLUMNS = (
    "id", "org_id", "deployment_code", "deployment_name", "deployment_tier", "business_unit", "regime",
    "monthly_active_users", "zero_data_retention_enforced", "dlp_egress_redaction_enabled",
    "prompt_injection_guardrail_pct", "rag_acl_enforced", "hitl_approval_for_high_risk", "model_card_signed",
    "unapproved_shadow_endpoints", "last_redteam_eval_date", "owner_team", "notes", "created_at", "updated_at",
)
SUMMARY_KEYS = (
    "total_deployments", "total_monthly_active_users", "pass_count", "warn_count", "fail_count",
    "shadow_endpoint_deployments", "total_unapproved_shadow_endpoints", "zdr_missing_count", "dlp_disabled_count",
    "rag_acl_missing_count", "hitl_missing_count", "unsigned_model_card_count", "avg_prompt_injection_guardrail_pct",
    "overall_status", "compliance_crosswalk",
)
CROSSWALK = [
    "NIST-AI-600-1", "OWASP-LLM01-PROMPT-INJ", "OWASP-LLM02-SENSITIVE-DISCLOSURE", "OWASP-LLM06-EXCESSIVE-AGENCY",
    "EU-AI-ACT-ART-53", "ISO-IEC-42001", "OMB-M-24-10",
]
SEED_CODES = ["LLM-01", "LLM-02", "LLM-03", "LLM-04", "LLM-05", "LLM-06"]
TIERS = {"enterprise_rag", "coding_assistant", "customer_chatbot", "agentic_workflow", "shadow_saas_ai"}


def _auth(monkeypatch, org=1):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": org, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _ago(n):
    return (dt.date.today() - dt.timedelta(days=n)).isoformat()


def _reset(c):
    kcontracts.ensure_genai_llm_deployments_table()
    c.execute("DELETE FROM k_genai_llm_deployments")


def _dep(c, code, name="Generic AI Deployment", **kw):
    row = dict(
        org_id=1, deployment_code=code, deployment_name=name, deployment_tier="enterprise_rag",
        business_unit="Engineering", regime="enterprise_nist_ai600", monthly_active_users=100,
        zero_data_retention_enforced=1, dlp_egress_redaction_enabled=1, prompt_injection_guardrail_pct=98.0,
        rag_acl_enforced=1, hitl_approval_for_high_risk=1, model_card_signed=1, unapproved_shadow_endpoints=0,
        last_redteam_eval_date=_ago(10), owner_team="Enterprise AI Platform", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_genai_llm_deployments(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(z for z in d["deployments"] if z["deployment_code"] == code)


def _codes(d):
    return [x["deployment_code"] for x in d["deployments"]]


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1980", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows(runs=2):
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    snapshots = []
    for _ in range(runs):
        mod.seed_1980_genai_llm_deployments_demo(s, 1, {})
        s.db.commit()
        snapshots.append([tuple(r) for r in s.db.execute(
            "SELECT * FROM k_genai_llm_deployments ORDER BY deployment_code").fetchall()])
    assert all(snap == snapshots[0] for snap in snapshots)
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_genai_llm_deployments ORDER BY deployment_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_genai_llm_deployments(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td


def test_auth_scope_and_schema_in_migrate(monkeypatch):
    assert TestClient(fastapi_app).get(URL).status_code in (401, 403)
    seen = _auth(monkeypatch)
    _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(GENAI_LLM_DEPLOYMENTS_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.GENAI_LLM_DEPLOYMENTS_SCHEMA)
    scratch.executescript(kcontracts.GENAI_LLM_DEPLOYMENTS_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_genai_llm_deployments)").fetchall()]
    scratch.execute("INSERT INTO k_genai_llm_deployments(org_id, deployment_code, deployment_name, deployment_tier, business_unit, regime) VALUES(1, 'U-1', 'Unique One', 'enterprise_rag', 'Eng', 'enterprise_nist_ai600')")
    scratch.execute("INSERT INTO k_genai_llm_deployments(org_id, deployment_code, deployment_name, deployment_tier, business_unit, regime) VALUES(2, 'U-1', 'Other Org', 'enterprise_rag', 'Eng', 'enterprise_nist_ai600')")
    try:
        scratch.execute("INSERT INTO k_genai_llm_deployments(org_id, deployment_code, deployment_name, deployment_tier, business_unit, regime) VALUES(1, 'U-1', 'Unique Two', 'enterprise_rag', 'Eng', 'enterprise_nist_ai600')")
        dup = False
    except sqlite3.IntegrityError:
        dup = True
    defaults = scratch.execute("SELECT monthly_active_users, zero_data_retention_enforced, prompt_injection_guardrail_pct, unapproved_shadow_endpoints, owner_team, notes FROM k_genai_llm_deployments WHERE org_id=1").fetchone()
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    assert tuple(defaults) == (0, 0, 0.0, 0, "", "")
    block = src[src.index(MARKER):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block and 'f"ALTER' not in block
    assert 'authenticate(request, "compliance:read")' in block
    assert "contracts:read" not in block


def test_empty_org_zero_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_genai_llm_deployments_table()
        c.execute("DROP TABLE IF EXISTS k_genai_llm_deployments")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_deployments"] == 0 and s["overall_status"] == "pass"
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k not in ("overall_status", "compliance_crosswalk"))
    assert s["compliance_crosswalk"] == CROSSWALK
    assert d["deployments"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_genai_llm_deployments)").fetchall()}
    assert cols == set(COLUMNS)
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "No findings." in r.text and "Deployments audited: 0" in r.text


def test_seeded_demo_idempotent_and_verdicts(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows(runs=3)
    with td:
        assert [r["deployment_code"] for r in rows] == SEED_CODES
        assert {r["deployment_tier"] for r in rows} == TIERS
        main_src = inspect.getsource(mod.main)
        assert "seed_1980_genai_llm_deployments_demo(s, org, A)" in main_src
        assert main_src.index("seed_1960_iot_edge_fleets_demo(s, org, A)") < main_src.index("seed_1980_genai_llm_deployments_demo(s, org, A)")
    d = _get(TestClient(fastapi_app))
    m = {x["deployment_code"]: x for x in d["deployments"]}
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_deployments"] == 6
    assert s["total_monthly_active_users"] == sum(r["monthly_active_users"] for r in rows)
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["LLM-01"]["status"] == "fail" and m["LLM-02"]["status"] == "fail"
    assert m["LLM-03"]["status"] == "warn" and m["LLM-04"]["status"] == "warn"
    assert m["LLM-05"]["status"] == "pass" and m["LLM-06"]["status"] == "pass"
    assert s["overall_status"] == "fail"
    assert m["LLM-01"]["deployment_tier"] == "shadow_saas_ai"
    assert "unapproved_shadow_llm_endpoints" in m["LLM-01"]["gaps"]
    assert "zero_data_retention_missing" in m["LLM-01"]["gaps"]
    assert "dlp_egress_redaction_disabled" in m["LLM-01"]["gaps"]
    assert m["LLM-02"]["deployment_tier"] == "agentic_workflow"
    assert "hitl_high_risk_approval_missing" in m["LLM-02"]["gaps"]
    assert "model_card_unsigned" in m["LLM-02"]["gaps"]
    assert "prompt_injection_guardrail_critical" in m["LLM-02"]["gaps"]
    assert m["LLM-03"]["gaps"] == ["prompt_injection_guardrail_partial"]
    assert m["LLM-04"]["gaps"] == ["redteam_eval_aging"] and m["LLM-04"]["eval_age_days"] == 120
    assert m["LLM-05"]["deployment_tier"] == "enterprise_rag" and m["LLM-05"]["regime"] == "federal_cui_genai"
    assert m["LLM-05"]["gaps"] == [] and m["LLM-06"]["gaps"] == []
    assert m["LLM-06"]["prompt_injection_guardrail_pct"] == 95.0 and m["LLM-06"]["eval_age_days"] == 90
    assert m["LLM-05"]["findings"] == [] and m["LLM-06"]["findings"] == []
    assert s["shadow_endpoint_deployments"] == 1 and s["total_unapproved_shadow_endpoints"] == 4
    assert s["zdr_missing_count"] == 1 and s["dlp_disabled_count"] == 1
    assert s["hitl_missing_count"] == 1 and s["unsigned_model_card_count"] == 1
    assert s["rag_acl_missing_count"] == 0
    exp = round(sum(r["prompt_injection_guardrail_pct"] for r in rows) / 6, 1)
    assert s["avg_prompt_injection_guardrail_pct"] == exp
    assert s["compliance_crosswalk"] == CROSSWALK


def test_all_seven_filters(monkeypatch):
    seen = _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    client = TestClient(fastapi_app)
    assert _codes(_get(client, deployment_tier="shadow_saas_ai")) == ["LLM-01"]
    assert _codes(_get(client, deployment_tier="AGENTIC_WORKFLOW")) == ["LLM-02"]
    assert _codes(_get(client, deployment_tier="coding_assistant")) == ["LLM-03"]
    assert _codes(_get(client, deployment_tier="customer_chatbot")) == ["LLM-04"]
    assert _codes(_get(client, deployment_tier="enterprise_rag")) == ["LLM-05", "LLM-06"]
    d = _get(client, business_unit="engineering")
    assert _codes(d) == ["LLM-03"] and d["filters"]["business_unit"] == "engineering"
    assert _codes(_get(client, business_unit="Finance")) == ["LLM-06"]
    assert _codes(_get(client, regime="eu_ai_act_gpai")) == ["LLM-03", "LLM-04"]
    assert _codes(_get(client, regime="FEDERAL_CUI_GENAI")) == ["LLM-05"]
    assert _codes(_get(client, regime="regulated_finserv")) == ["LLM-02", "LLM-06"]
    assert _codes(_get(client, regime="enterprise_nist_ai600")) == ["LLM-01"]
    assert _codes(_get(client, status="fail")) == ["LLM-01", "LLM-02"]
    assert _codes(_get(client, status="warn")) == ["LLM-03", "LLM-04"]
    assert _codes(_get(client, status="pass")) == ["LLM-05", "LLM-06"]
    for v in ("1", "true", "yes"):
        d = _get(client, zdr_only=v)
        assert _codes(d) == ["LLM-02", "LLM-03", "LLM-04", "LLM-05", "LLM-06"], v
        assert d["filters"]["zdr_only"] is True
    for v in ("1", "true", "yes"):
        d = _get(client, shadow_only=v)
        assert _codes(d) == ["LLM-01"], v
        assert d["filters"]["shadow_only"] is True
    d = _get(client, zdr_only="0", shadow_only="no")
    assert d["summary"]["total_deployments"] == 6
    d = _get(client, deployment_tier="enterprise_rag", status="pass", zdr_only="yes")
    assert _codes(d) == ["LLM-05", "LLM-06"]
    d = _get(client, deployment_tier="bogus", regime="bogus", status="bogus")
    assert d["filters"]["deployment_tier"] is None and d["filters"]["regime"] is None and d["filters"]["status"] is None
    assert d["summary"]["total_deployments"] == 6
    r = client.get(URL, params={"format": "md", "status": "warn"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/markdown")
    assert "LLM-03" in r.text and "LLM-04" in r.text and "LLM-01" not in r.text and "LLM-05" not in r.text
    assert "Deployments audited: 2 (pass 0, warn 2, fail 0)" in r.text
    assert seen and seen[-1] == "compliance:read"


def test_exact_boundary_conditions(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _dep(c, "B-EXACT", prompt_injection_guardrail_pct=95.0, last_redteam_eval_date=_ago(90))
        _dep(c, "B-G949", prompt_injection_guardrail_pct=94.9)
        _dep(c, "B-G850", prompt_injection_guardrail_pct=85.0)
        _dep(c, "B-G849", prompt_injection_guardrail_pct=84.9)
        _dep(c, "B-E91", last_redteam_eval_date=_ago(91))
        _dep(c, "B-E180", last_redteam_eval_date=_ago(180))
        _dep(c, "B-E181", last_redteam_eval_date=_ago(181))
        _dep(c, "B-NODATE", last_redteam_eval_date=None)
        _dep(c, "B-BADDATE", last_redteam_eval_date="not-a-date")
    d = _get(TestClient(fastapi_app))
    exact = _one(d, "B-EXACT")
    assert exact["status"] == "pass" and exact["gaps"] == [] and exact["eval_age_days"] == 90
    assert _one(d, "B-G949")["status"] == "warn" and _one(d, "B-G949")["gaps"] == ["prompt_injection_guardrail_partial"]
    assert _one(d, "B-G850")["status"] == "warn" and _one(d, "B-G850")["gaps"] == ["prompt_injection_guardrail_partial"]
    assert _one(d, "B-G849")["status"] == "fail" and _one(d, "B-G849")["gaps"] == ["prompt_injection_guardrail_critical"]
    assert _one(d, "B-E91")["status"] == "warn" and _one(d, "B-E91")["gaps"] == ["redteam_eval_aging"]
    assert _one(d, "B-E180")["status"] == "warn" and _one(d, "B-E180")["gaps"] == ["redteam_eval_aging"]
    assert _one(d, "B-E180")["eval_age_days"] == 180
    assert _one(d, "B-E181")["status"] == "fail" and _one(d, "B-E181")["gaps"] == ["redteam_eval_overdue"]
    assert _one(d, "B-NODATE")["status"] == "fail" and _one(d, "B-NODATE")["eval_age_days"] is None
    assert _one(d, "B-BADDATE")["status"] == "fail" and _one(d, "B-BADDATE")["eval_age_days"] is None
    s = d["summary"]
    assert (s["pass_count"], s["warn_count"], s["fail_count"]) == (1, 4, 4)
    assert s["overall_status"] == "fail"


def test_gap_flags_for_genai_failures(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _dep(c, "G-OK")
        _dep(c, "G-SHADOW", unapproved_shadow_endpoints=3)
        _dep(c, "G-ZDR", zero_data_retention_enforced=0)
        _dep(c, "G-DLP", dlp_egress_redaction_enabled=0)
        _dep(c, "G-RAG", rag_acl_enforced=0)
        _dep(c, "G-HITL", hitl_approval_for_high_risk=0)
        _dep(c, "G-CARD", model_card_signed=0)
        _dep(c, "G-MIXED", zero_data_retention_enforced=0, prompt_injection_guardrail_pct=90.0,
             last_redteam_eval_date=_ago(100))
    d = _get(TestClient(fastapi_app))
    assert _one(d, "G-OK")["status"] == "pass" and _one(d, "G-OK")["gaps"] == []
    for code, gap in (("G-SHADOW", "unapproved_shadow_llm_endpoints"), ("G-ZDR", "zero_data_retention_missing"),
                      ("G-DLP", "dlp_egress_redaction_disabled"), ("G-RAG", "rag_acl_trimming_disabled"),
                      ("G-HITL", "hitl_high_risk_approval_missing"), ("G-CARD", "model_card_unsigned")):
        x = _one(d, code)
        assert x["status"] == "fail" and gap in x["gaps"], code
        assert any(f["code"] == gap and f["severity"] == "critical" for f in x["findings"])
    mixed = _one(d, "G-MIXED")
    assert mixed["status"] == "fail"
    assert "zero_data_retention_missing" in mixed["gaps"]
    assert "prompt_injection_guardrail_partial" in mixed["gaps"] and "redteam_eval_aging" in mixed["gaps"]
    s = d["summary"]
    assert s["shadow_endpoint_deployments"] == 1 and s["total_unapproved_shadow_endpoints"] == 3
    assert s["zdr_missing_count"] == 2 and s["dlp_disabled_count"] == 1
    assert s["rag_acl_missing_count"] == 1 and s["hitl_missing_count"] == 1 and s["unsigned_model_card_count"] == 1
    assert s["overall_status"] == "fail"


def test_multi_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _dep(c, "A-01", org_id=1)
        _dep(c, "A-02", org_id=1, unapproved_shadow_endpoints=2)
        _dep(c, "B-01", org_id=2, zero_data_retention_enforced=0)
        _dep(c, "B-02", org_id=2)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert _codes(d) == ["B-01", "B-02"]
    assert d["summary"]["total_deployments"] == 2 and d["summary"]["shadow_endpoint_deployments"] == 0
    assert d["summary"]["zdr_missing_count"] == 1
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert "B-01" in r.text and "A-01" not in r.text and "A-02" not in r.text
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _codes(d) == ["A-01", "A-02"]
    assert d["summary"]["shadow_endpoint_deployments"] == 1 and d["summary"]["zdr_missing_count"] == 0


def test_markdown_report(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "mmit-genai-shadow-llm-dlp-guardrail-audit.md" in r.headers.get("content-disposition", "")
    txt = r.text
    assert txt.startswith("# Enterprise Generative AI & Shadow LLM DLP")
    assert "## Summary" in txt and "## Deployments" in txt and "| Deployment | Name |" in txt
    assert "Deployments audited: 6 (pass 2, warn 2, fail 2)" in txt
    for code in SEED_CODES:
        assert code in txt
    assert "## Findings" in txt and "unapproved_shadow_llm_endpoints" in txt
    assert "## Crosswalk" in txt
    for cid in CROSSWALK:
        assert cid in txt


def test_openapi_spec_and_single_objects(monkeypatch):
    _auth(monkeypatch)
    d = _get(TestClient(fastapi_app))
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["summary"]["compliance_crosswalk"] == CROSSWALK
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert apispec.PUBLIC[key]["kind"] == "object"
    assert key in apispec.SINGLE_OBJECTS
    assert key in apispec._EXTRA_TREES
    spec_src = (ROOT / "app/p4/apispec.py").read_text()
    assert spec_src.count("SINGLE_OBJECTS = ") == 1
    assert "genai-shadow-llm-dlp-guardrail-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "genai-shadow-llm-dlp-guardrail-audit" in (ROOT / "docs/api/README.md").read_text()
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index(MARKER):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1980_genai_llm_deployments_demo"):seed_src.index("\ndef main(argv=None):")]
    spec_lines = "\n".join(l for l in spec_src.splitlines()
                            if "contracts/genai-shadow-llm-dlp-guardrail-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = Path(__file__).read_text()
    for blob in (txt, seed_src, spec_lines, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
