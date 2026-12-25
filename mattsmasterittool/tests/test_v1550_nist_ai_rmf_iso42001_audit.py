"""Tests for v15.50 NIST AI RMF 1.0 / ISO/IEC 42001:2023 (AIMS) & OMB M-24-10 Enterprise AI Governance, Model-Card & GenAI Shadow-AI Auditor."""
import datetime as dt
import importlib.util
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1550_nist_ai_rmf_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/nist-ai-rmf-iso42001-audit"
TABLE = "k_ai_rmf_iso42001_systems"
BANNED = "c" + "ov"
COLUMNS = (
    "id", "org_id", "ai_system_code", "system_name", "model_provider", "deployment_mode", "risk_tier",
    "shadow_ai_unapproved", "model_card_published", "cui_pii_training_optout", "red_team_bias_eval_date",
    "human_override_enabled", "aims_impact_assessment_date", "open_hallucination_incidents",
    "owner_name", "notes", "created_at",
)
SUMMARY_KEYS = (
    "total_systems", "pass_count", "warn_count", "fail_count", "shadow_ai_count", "optout_gap_count",
    "model_card_gap_count", "red_team_overdue_count", "impact_assessment_overdue_count",
    "human_override_gap_count", "open_incidents_total", "avg_aims_score",
)
CROSSWALK = [
    "NIST-AI-RMF-1.0-GOVERN",
    "NIST-AI-RMF-1.0-MAP-MEASURE-MANAGE",
    "ISO-IEC-42001-2023-AIMS",
    "OMB-M-24-10-AI-Governance",
    "NIST-SP-800-218A-GenAI",
]
SEED_CODES = ["AIR-01", "AIR-02", "AIR-03", "AIR-04", "AIR-05", "AIR-06"]


def _auth(monkeypatch):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": 1, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _shift(n):
    return (dt.date.today() + dt.timedelta(days=n)).isoformat()


def _reset(c):
    kcontracts.ensure_ai_rmf_iso42001_table()
    c.execute("DELETE FROM k_ai_rmf_iso42001_systems")


def _sys(c, code, name="Generic AI System", **kw):
    row = dict(
        org_id=1, ai_system_code=code, system_name=name, model_provider="Private VPC Example",
        deployment_mode="internal_llm", risk_tier="enterprise_std",
        shadow_ai_unapproved=0, model_card_published=1, cui_pii_training_optout=1,
        red_team_bias_eval_date=_shift(-30), human_override_enabled=1,
        aims_impact_assessment_date=_shift(-40), open_hallucination_incidents=0,
        owner_name="Example AI Owner", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute(
        "INSERT INTO k_ai_rmf_iso42001_systems(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
        tuple(row[k] for k in cols),
    )


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["systems"] if p["ai_system_code"] == code)


def _codes(d, code):
    return {f["code"]: f["severity"] for f in _one(d, code)["findings"]}


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1550", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows():
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    mod.seed_1550_nist_ai_rmf_iso42001_demo(s, 1, {})
    mod.seed_1550_nist_ai_rmf_iso42001_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_ai_rmf_iso42001_systems ORDER BY ai_system_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute(
                "INSERT INTO k_ai_rmf_iso42001_systems(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                tuple(r[k] for k in cols),
            )
    return mod, rows, td


def test_migration_creates_table_and_schema_is_static():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(AI_RMF_ISO42001_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.AI_RMF_ISO42001_SCHEMA)
    scratch.executescript(kcontracts.AI_RMF_ISO42001_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_ai_rmf_iso42001_systems)").fetchall()]
    scratch.execute("INSERT INTO k_ai_rmf_iso42001_systems(org_id, ai_system_code, system_name) VALUES(1, 'AIR-X', 'A')")
    scratch.execute("INSERT INTO k_ai_rmf_iso42001_systems(org_id, ai_system_code, system_name) VALUES(2, 'AIR-X', 'B')")
    dup = False
    try:
        scratch.execute("INSERT INTO k_ai_rmf_iso42001_systems(org_id, ai_system_code, system_name) VALUES(1, 'AIR-X', 'C')")
    except sqlite3.IntegrityError:
        dup = True
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    block = src[src.index("def ensure_ai_rmf_iso42001_table"):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block
    assert "{TABLE" not in block


def test_empty_org(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_ai_rmf_iso42001_systems")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_systems"] == 0 and s["avg_aims_score"] == 100.0
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k != "avg_aims_score")
    assert d["systems"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_ai_rmf_iso42001_systems)").fetchall()}
    assert cols == set(COLUMNS)


def test_seeded_demo_six_systems(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    assert [r["ai_system_code"] for r in rows] == SEED_CODES
    assert all(not str(r["ai_system_code"]).startswith("RS-") for r in rows)
    d = _get(TestClient(fastapi_app))
    m = {x["ai_system_code"]: x for x in d["systems"]}
    assert d["summary"]["total_systems"] == 6
    assert m["AIR-01"]["status"] == "fail" and m["AIR-02"]["status"] == "fail"
    assert m["AIR-03"]["status"] == "warn" and m["AIR-04"]["status"] == "warn"
    assert m["AIR-05"]["status"] == "pass" and m["AIR-06"]["status"] == "pass"
    s = d["summary"]
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)

    assert m["AIR-01"]["system_name"] == "Unsanctioned Proposal Drafting Copilot"
    assert m["AIR-01"]["model_provider"] == "ExternalLLM Public Tier"
    assert m["AIR-01"]["deployment_mode"] == "saas_genai" and m["AIR-01"]["risk_tier"] == "high_impact"
    assert m["AIR-01"]["shadow_ai_unapproved"] == 1 and m["AIR-01"]["model_card_published"] == 0
    assert m["AIR-01"]["cui_pii_training_optout"] == 0 and m["AIR-01"]["human_override_enabled"] == 0
    assert m["AIR-01"]["days_since_red_team"] == 510 and m["AIR-01"]["days_since_impact_assessment"] == 490
    assert m["AIR-01"]["open_hallucination_incidents"] == 2
    assert m["AIR-01"]["score"] == 0
    assert _codes(d, "AIR-01") == {
        "ai_rmf_shadow_ai_unapproved": "critical",
        "ai_rmf_cui_pii_training_optout_missing": "critical",
        "ai_rmf_open_hallucination_incidents": "critical",
        "ai_rmf_human_override_missing_high_impact": "critical",
        "ai_rmf_model_card_missing": "high",
        "ai_rmf_red_team_bias_eval_overdue": "high",
        "ai_rmf_aims_impact_assessment_overdue": "high",
    }

    assert m["AIR-02"]["system_name"] == "Automated Claims Triage Classifier"
    assert m["AIR-02"]["deployment_mode"] == "ml_decision" and m["AIR-02"]["risk_tier"] == "rights_safety"
    assert m["AIR-02"]["days_since_red_team"] == 180 and m["AIR-02"]["days_since_impact_assessment"] == 200
    assert m["AIR-02"]["score"] == 50
    assert _codes(d, "AIR-02") == {
        "ai_rmf_open_hallucination_incidents": "critical",
        "ai_rmf_human_override_missing_high_impact": "critical",
    }

    assert m["AIR-03"]["system_name"] == "Enterprise Helpdesk RAG Assistant"
    assert m["AIR-03"]["deployment_mode"] == "internal_llm" and m["AIR-03"]["risk_tier"] == "enterprise_std"
    assert m["AIR-03"]["days_since_red_team"] == 410 and m["AIR-03"]["score"] == 80
    assert _codes(d, "AIR-03") == {"ai_rmf_red_team_bias_eval_overdue": "high"}

    assert m["AIR-04"]["system_name"] == "Contract Clause Extraction Agent"
    assert m["AIR-04"]["deployment_mode"] == "agentic_workflow" and m["AIR-04"]["risk_tier"] == "high_impact"
    assert m["AIR-04"]["days_since_impact_assessment"] == 400 and m["AIR-04"]["score"] == 65
    assert _codes(d, "AIR-04") == {
        "ai_rmf_model_card_missing": "high",
        "ai_rmf_aims_impact_assessment_overdue": "high",
    }

    assert m["AIR-05"]["system_name"] == "GovCon Bid-Pricing Anomaly Scorer"
    assert m["AIR-05"]["score"] == 100 and m["AIR-05"]["findings"] == []
    assert m["AIR-05"]["days_since_red_team"] == 60 and m["AIR-05"]["days_since_impact_assessment"] == 75
    assert m["AIR-06"]["system_name"] == "SOC Alert Enrichment Summarizer"
    assert m["AIR-06"]["score"] == 100 and m["AIR-06"]["findings"] == []
    assert m["AIR-06"]["days_since_red_team"] == 45 and m["AIR-06"]["days_since_impact_assessment"] == 50

    assert s["shadow_ai_count"] == 1 and s["optout_gap_count"] == 1
    assert s["model_card_gap_count"] == 2
    assert s["red_team_overdue_count"] == 2 and s["impact_assessment_overdue_count"] == 2
    assert s["human_override_gap_count"] == 2 and s["open_incidents_total"] == 3
    assert s["avg_aims_score"] == round((0 + 50 + 80 + 65 + 100 + 100) / 6, 1)
    main_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    main_src = main_src[main_src.index("def main(argv=None):"):]
    assert "seed_1550_nist_ai_rmf_iso42001_demo(s, org, A)" in main_src
    assert main_src.index("seed_1520_iso22301_bcms_demo(s, org, A)") < main_src.index("seed_1550_nist_ai_rmf_iso42001_demo(s, org, A)")
    td.cleanup()


def test_scoring_rules(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _sys(c, "S-OK")
        _sys(c, "S-SHADOW", shadow_ai_unapproved=1)
        _sys(c, "S-OPTOUT", cui_pii_training_optout=0)
        _sys(c, "S-INC", open_hallucination_incidents=3)
        _sys(c, "S-OVR-HI", human_override_enabled=0, risk_tier="high_impact")
        _sys(c, "S-OVR-RS", human_override_enabled=0, risk_tier="rights_safety")
        _sys(c, "S-OVR-STD", human_override_enabled=0, risk_tier="enterprise_std")
        _sys(c, "S-OVR-LOW", human_override_enabled=0, risk_tier="low_risk")
        _sys(c, "S-CARD", model_card_published=0)
        _sys(c, "S-RT-MISS", red_team_bias_eval_date=None)
        _sys(c, "S-RT-366", red_team_bias_eval_date=_shift(-366))
        _sys(c, "S-RT-365", red_team_bias_eval_date=_shift(-365))
        _sys(c, "S-IA-MISS", aims_impact_assessment_date=None)
        _sys(c, "S-IA-366", aims_impact_assessment_date=_shift(-366))
        _sys(c, "S-IA-365", aims_impact_assessment_date=_shift(-365))
    d = _get(TestClient(fastapi_app))
    ok = _one(d, "S-OK")
    assert ok["score"] == 100 and ok["status"] == "pass" and ok["findings"] == []

    x = _one(d, "S-SHADOW")
    assert _codes(d, "S-SHADOW") == {"ai_rmf_shadow_ai_unapproved": "critical"}
    assert x["score"] == 65 and x["status"] == "fail"
    assert "unapproved shadow-AI system outside the AIMS inventory and governance gate" in x["findings"][0]["detail"]

    x = _one(d, "S-OPTOUT")
    assert _codes(d, "S-OPTOUT") == {"ai_rmf_cui_pii_training_optout_missing": "critical"}
    assert x["score"] == 70 and x["status"] == "fail"
    assert "missing zero-data-retention and CUI/PII training opt-out control" in x["findings"][0]["detail"]

    x = _one(d, "S-INC")
    assert _codes(d, "S-INC") == {"ai_rmf_open_hallucination_incidents": "critical"}
    assert x["score"] == 75 and x["status"] == "fail" and x["open_hallucination_incidents"] == 3

    for code in ("S-OVR-HI", "S-OVR-RS"):
        x = _one(d, code)
        assert _codes(d, code) == {"ai_rmf_human_override_missing_high_impact": "critical"}
        assert x["score"] == 75 and x["status"] == "fail"
        assert "human-in-the-loop override missing on high-impact or rights-impacting AI" in x["findings"][0]["detail"]
    for code in ("S-OVR-STD", "S-OVR-LOW"):
        x = _one(d, code)
        assert _codes(d, code) == {"ai_rmf_human_override_not_enabled": "medium"}
        assert x["score"] == 90 and x["status"] == "warn"

    x = _one(d, "S-CARD")
    assert _codes(d, "S-CARD") == {"ai_rmf_model_card_missing": "high"}
    assert x["score"] == 80 and x["status"] == "warn"

    x = _one(d, "S-RT-MISS")
    assert _codes(d, "S-RT-MISS") == {"ai_rmf_red_team_bias_eval_overdue": "high"}
    assert x["days_since_red_team"] is None and x["score"] == 80 and x["status"] == "warn"
    x = _one(d, "S-RT-366")
    assert _codes(d, "S-RT-366") == {"ai_rmf_red_team_bias_eval_overdue": "high"}
    assert x["days_since_red_team"] == 366 and x["score"] == 80
    assert "adversarial red-team and bias evaluation missing or overdue > 365 days" in x["findings"][0]["detail"]
    assert _codes(d, "S-RT-365") == {} and _one(d, "S-RT-365")["days_since_red_team"] == 365

    x = _one(d, "S-IA-MISS")
    assert _codes(d, "S-IA-MISS") == {"ai_rmf_aims_impact_assessment_overdue": "high"}
    assert x["days_since_impact_assessment"] is None and x["score"] == 85 and x["status"] == "warn"
    x = _one(d, "S-IA-366")
    assert _codes(d, "S-IA-366") == {"ai_rmf_aims_impact_assessment_overdue": "high"}
    assert x["days_since_impact_assessment"] == 366 and x["score"] == 85 and x["status"] == "warn"
    assert "AI impact assessment missing or overdue > 365 days" in x["findings"][0]["detail"]
    assert _codes(d, "S-IA-365") == {} and _one(d, "S-IA-365")["days_since_impact_assessment"] == 365

    for p in d["systems"]:
        assert p["score"] == max(0, 100 - sum(f["penalty"] for f in p["findings"]))
        assert 0 <= p["score"] <= 100
        for f in p["findings"]:
            assert f["crosswalk_id"] in CROSSWALK


def test_score_below_60_without_critical_fails(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _sys(c, "S-LOW", model_card_published=0, red_team_bias_eval_date=_shift(-400), aims_impact_assessment_date=None)
    x = _one(_get(TestClient(fastapi_app)), "S-LOW")
    assert x["critical_findings"] == 0 and x["score"] == 45 and x["status"] == "fail"


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    _seed_demo_rows()[2].cleanup()
    client = TestClient(fastapi_app)

    d = _get(client, risk_tier="HIGH_IMPACT")
    assert d["filters"]["risk_tier"] == "high_impact"
    assert sorted(x["ai_system_code"] for x in d["systems"]) == ["AIR-01", "AIR-04", "AIR-05"]
    for tier, codes in (
        ("rights_safety", ["AIR-02"]),
        ("enterprise_std", ["AIR-03", "AIR-06"]),
        ("low_risk", []),
    ):
        d = _get(client, risk_tier=tier)
        assert sorted(x["ai_system_code"] for x in d["systems"]) == codes

    for mode, codes in (
        ("saas_genai", ["AIR-01"]),
        ("ml_decision", ["AIR-02", "AIR-05"]),
        ("internal_llm", ["AIR-03", "AIR-06"]),
        ("agentic_workflow", ["AIR-04"]),
    ):
        d = _get(client, deployment_mode=mode)
        assert d["filters"]["deployment_mode"] == mode
        assert sorted(x["ai_system_code"] for x in d["systems"]) == codes

    for st, codes in (("fail", ["AIR-01", "AIR-02"]), ("warn", ["AIR-03", "AIR-04"]), ("pass", ["AIR-05", "AIR-06"])):
        d = _get(client, status=st)
        assert sorted(x["ai_system_code"] for x in d["systems"]) == codes

    d = _get(client, shadow_ai_unapproved="true")
    assert d["filters"]["shadow_ai_unapproved"] is True
    assert [x["ai_system_code"] for x in d["systems"]] == ["AIR-01"]
    d = _get(client, shadow_ai_unapproved="false")
    assert d["filters"]["shadow_ai_unapproved"] is False and d["summary"]["total_systems"] == 5

    d = _get(client, cui_pii_training_optout="false")
    assert d["filters"]["cui_pii_training_optout"] is False
    assert [x["ai_system_code"] for x in d["systems"]] == ["AIR-01"]
    d = _get(client, cui_pii_training_optout="true")
    assert d["filters"]["cui_pii_training_optout"] is True and d["summary"]["total_systems"] == 5

    d = _get(client, q="proposal")
    assert [x["ai_system_code"] for x in d["systems"]] == ["AIR-01"]
    d = _get(client, q="PYTORCH")
    assert [x["ai_system_code"] for x in d["systems"]] == ["AIR-02"]
    d = _get(client, q="security operations ai")
    assert [x["ai_system_code"] for x in d["systems"]] == ["AIR-06"]
    d = _get(client, q="air-0")
    assert d["summary"]["total_systems"] == 6
    d = _get(client, q="mistral")
    assert [x["ai_system_code"] for x in d["systems"]] == ["AIR-06"]

    d = _get(client, risk_tier="bogus", deployment_mode="bogus", status="bogus", shadow_ai_unapproved="maybe")
    assert d["summary"]["total_systems"] == 6
    d = _get(client, risk_tier="high_impact", status="pass")
    assert [x["ai_system_code"] for x in d["systems"]] == ["AIR-05"]
    assert d["summary"]["pass_count"] == 1


def test_markdown_rendering(monkeypatch):
    _auth(monkeypatch)
    _seed_demo_rows()[2].cleanup()
    client = TestClient(fastapi_app)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    assert "nist-ai-rmf-iso42001-audit.md" in r.headers.get("content-disposition", "")
    body = r.text
    assert body.startswith("# NIST AI RMF 1.0 / ISO/IEC 42001:2023")
    for code in SEED_CODES:
        assert code in body
    for cid in CROSSWALK:
        assert cid in body
    assert "AIR-01 ai_rmf_shadow_ai_unapproved" in body
    assert "missing zero-data-retention and CUI/PII training opt-out control" in body
    assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "status": "pass"})
    assert "AIR-05" in r.text and "AIR-01" not in r.text


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def test_table_recreation_after_drop(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _sys(c, "S-01")
        c.execute("DROP TABLE k_ai_rmf_iso42001_systems")
    d = _get(TestClient(fastapi_app))
    assert d["summary"]["total_systems"] == 0
    kcontracts.ensure_ai_rmf_iso42001_table()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_ai_rmf_iso42001_systems)").fetchall()}
    assert cols == set(COLUMNS)


def test_crosswalk_ids_and_registered_in_apispec_and_sources_scrubbed(monkeypatch):
    _auth(monkeypatch)
    d = _get(TestClient(fastapi_app))
    assert d["crosswalk_ids"] == CROSSWALK
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert key in apispec.SINGLE_OBJECTS
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index("def ensure_ai_rmf_iso42001_table"):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1550_nist_ai_rmf_iso42001_demo"):seed_src.index("def main(argv=None):")]
    spec_src = "\n".join(
        l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines()
        if "contracts/nist-ai-rmf-iso42001-audit" in l and not l.startswith("SINGLE_OBJECTS")
    )
    test_src = (ROOT / "tests/test_v1550_nist_ai_rmf_iso42001_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
    assert "nist-ai-rmf-iso42001-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "nist-ai-rmf-iso42001-audit" in (ROOT / "docs/api/README.md").read_text()
