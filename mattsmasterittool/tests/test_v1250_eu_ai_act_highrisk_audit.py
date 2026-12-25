"""Tests for v12.50 EU AI Act (Regulation 2024/1689) High-Risk AI System Registry, Conformity Assessment, FRIA, Human Oversight and Post-Market Monitoring Auditor."""
import datetime as dt
import importlib.util
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1250_eu_ai_act_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/eu-ai-act-highrisk-audit"
TABLE = "k_eu_ai_act_systems"
BANNED = "c" + "ov"
COLUMNS = (
    "id", "org_id", "contract_id", "system_code", "system_name", "operator_role", "risk_tier",
    "annex_iii_domain", "conformity_status", "eu_db_registered", "fria_completed_date",
    "annex_iv_tech_doc_date", "human_oversight_active", "ai_literacy_trained_pct",
    "post_market_monitor_date", "serious_incident_sla_days", "open_bias_drift_alerts",
    "transparency_notice_published", "system_owner", "notes", "created_at", "updated_at",
)
SUMMARY_KEYS = (
    "total_systems", "pass_count", "warn_count", "fail_count", "avg_score", "prohibited_count",
    "high_risk_count", "fria_gap_count", "unregistered_eu_db_count", "sla_breach_count",
    "total_bias_drift_alerts", "risk_tier_breakdown",
)
CROSSWALK = ["EU AI Act (Reg 2024/1689)", "NIST AI RMF 1.0", "ISO/IEC 42001:2023", "OMB M-24-10", "GDPR Art. 22"]
SEED_NAMES = [
    "TalentRank Resume Screener", "EmotionGate Workplace Scoring", "GridLoad Demand Forecaster",
    "ClaimTriage Underwriting Engine", "DocuAssist Customer Copilot", "InvoiceOCR Backoffice Classifier",
]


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
    kcontracts.ensure_eu_ai_act_table()
    c.execute("DELETE FROM k_eu_ai_act_systems")


def _sys(c, code, name="Generic AI System", **kw):
    row = dict(
        org_id=1, contract_id=None, system_code=code, system_name=name,
        operator_role="provider", risk_tier="high_risk", annex_iii_domain="general",
        conformity_status="ce_marked", eu_db_registered=1,
        fria_completed_date=_shift(-90), annex_iv_tech_doc_date=_shift(-90),
        human_oversight_active=1, ai_literacy_trained_pct=100.0,
        post_market_monitor_date=_shift(-30), serious_incident_sla_days=15,
        open_bias_drift_alerts=0, transparency_notice_published=1,
        system_owner="Example Owner", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_eu_ai_act_systems(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _seed_portfolio(c):
    _reset(c)
    _sys(c, "E-01")
    _sys(c, "E-02", risk_tier="prohibited", annex_iii_domain="biometrics")
    _sys(c, "E-03", conformity_status="non_compliant")
    _sys(c, "E-04", conformity_status="notified_body_pending")
    _sys(c, "E-05", eu_db_registered=0)
    _sys(c, "E-06", fria_completed_date=None)
    _sys(c, "E-07", fria_completed_date=_shift(-366))
    _sys(c, "E-08", fria_completed_date=_shift(-365))
    _sys(c, "E-09", fria_completed_date=_shift(-301))
    _sys(c, "E-10", fria_completed_date=_shift(-300))
    _sys(c, "E-11", annex_iv_tech_doc_date=None)
    _sys(c, "E-12", annex_iv_tech_doc_date=_shift(-366))
    _sys(c, "E-13", annex_iv_tech_doc_date=_shift(-301))
    _sys(c, "E-14", annex_iv_tech_doc_date=_shift(-300))
    _sys(c, "E-15", human_oversight_active=0)
    _sys(c, "E-16", serious_incident_sla_days=16)
    _sys(c, "E-17", serious_incident_sla_days=15)
    _sys(c, "E-18", risk_tier="limited_transparency", transparency_notice_published=0,
         conformity_status="n/a", eu_db_registered=0, fria_completed_date=None, annex_iv_tech_doc_date=None)
    _sys(c, "E-19", risk_tier="limited_transparency", conformity_status="n/a", eu_db_registered=0,
         fria_completed_date=None, annex_iv_tech_doc_date=None, human_oversight_active=0, serious_incident_sla_days=30)
    _sys(c, "E-20", ai_literacy_trained_pct=79.9)
    _sys(c, "E-21", ai_literacy_trained_pct=80.0)
    _sys(c, "E-22", ai_literacy_trained_pct=99.9)
    _sys(c, "E-23", post_market_monitor_date=None)
    _sys(c, "E-24", post_market_monitor_date=_shift(-181))
    _sys(c, "E-25", post_market_monitor_date=_shift(-180))
    _sys(c, "E-26", open_bias_drift_alerts=3)
    _sys(c, "E-27", transparency_notice_published=0)
    _sys(c, "E-28", risk_tier="gpai_systemic", annex_iii_domain="gpai_foundation", eu_db_registered=0,
         serious_incident_sla_days=30, operator_role="importer")
    _sys(c, "E-29", risk_tier="minimal", conformity_status="non_compliant", eu_db_registered=0,
         fria_completed_date=None, annex_iv_tech_doc_date=None, human_oversight_active=0,
         serious_incident_sla_days=60, transparency_notice_published=0, operator_role="distributor")
    _sys(c, "E-30", contract_id=91250, operator_role="deployer")
    _sys(c, "E-31", contract_id=91251, risk_tier="gpai_systemic", conformity_status="non_compliant",
         eu_db_registered=0, fria_completed_date=None, annex_iv_tech_doc_date=_shift(-400),
         human_oversight_active=0, serious_incident_sla_days=20, ai_literacy_trained_pct=50.0)
    _sys(c, "E-32", risk_tier="prohibited", ai_literacy_trained_pct=10.0, open_bias_drift_alerts=1)


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _codes(d, code):
    x = next(p for p in d["systems"] if p["system_code"] == code)
    return {f["code"]: f["severity"] for f in x["findings"]}


def test_migration_creates_table_and_schema_is_static():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(EU_AI_ACT_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.EU_AI_ACT_SCHEMA)
    scratch.executescript(kcontracts.EU_AI_ACT_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_eu_ai_act_systems)").fetchall()]
    scratch.close()
    assert cols == list(COLUMNS)
    block = src[src.index("EU_AI_ACT_SCHEMA = "):]
    assert "f\"SELECT" not in block and "f\"INSERT" not in block and "f\"CREATE" not in block


def test_empty_org_recreates_table(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_eu_ai_act_systems")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_systems"] == 0 and s["avg_score"] == 100.0
    assert s["pass_count"] == s["warn_count"] == s["fail_count"] == 0
    assert s["prohibited_count"] == s["high_risk_count"] == s["fria_gap_count"] == 0
    assert s["unregistered_eu_db_count"] == s["sla_breach_count"] == s["total_bias_drift_alerts"] == 0
    assert d["systems"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_eu_ai_act_systems)").fetchall()}
    assert cols == set(COLUMNS)


def test_scoring_fail_warn_pass(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    d = _get(TestClient(fastapi_app))
    m = {x["system_code"]: x for x in d["systems"]}
    assert d["summary"]["total_systems"] == len(m) == 32
    assert m["E-01"]["status"] == "pass" and m["E-01"]["score"] == 100 and m["E-01"]["findings"] == []
    # Art. 5 prohibited practice forces fail and score 0
    assert _codes(d, "E-02") == {"prohibited_ai_practice": "fail"}
    assert m["E-02"]["status"] == "fail" and m["E-02"]["score"] == 0 and m["E-02"]["prohibited"] is True
    assert m["E-32"]["status"] == "fail" and m["E-32"]["score"] == 0
    assert _codes(d, "E-03") == {"conformity_assessment_gap": "fail"}
    assert _codes(d, "E-04") == {"conformity_assessment_gap": "fail"}
    # Art. 49 EU database registration
    assert _codes(d, "E-05") == {"eu_database_registration_missing": "fail"} and m["E-05"]["unregistered_eu_db"] is True
    # Art. 27 FRIA
    assert _codes(d, "E-06") == {"fria_missing_or_overdue": "fail"} and m["E-06"]["days_since_fria"] is None
    assert _codes(d, "E-07") == {"fria_missing_or_overdue": "fail"} and m["E-07"]["days_since_fria"] == 366
    assert _codes(d, "E-08") == {"fria_due_soon": "warn"}
    assert _codes(d, "E-09") == {"fria_due_soon": "warn"}
    assert _codes(d, "E-10") == {}
    # Art. 11 Annex IV technical documentation
    assert _codes(d, "E-11") == {"annex_iv_tech_doc_missing_or_overdue": "fail"}
    assert _codes(d, "E-12") == {"annex_iv_tech_doc_missing_or_overdue": "fail"} and m["E-12"]["days_since_tech_doc"] == 366
    assert _codes(d, "E-13") == {"annex_iv_tech_doc_due_soon": "warn"}
    assert _codes(d, "E-14") == {}
    # Art. 14 human oversight
    assert _codes(d, "E-15") == {"human_oversight_inactive": "fail"}
    # Art. 73 serious incident SLA
    assert _codes(d, "E-16") == {"serious_incident_sla_breach": "fail"} and m["E-16"]["sla_breach"] is True
    assert _codes(d, "E-17") == {}
    # Art. 50 transparency
    assert _codes(d, "E-18") == {"transparency_notice_missing": "fail"}
    assert _codes(d, "E-19") == {}
    # Art. 4 AI literacy
    assert _codes(d, "E-20") == {"ai_literacy_gap": "fail"}
    assert _codes(d, "E-21") == {"ai_literacy_incomplete": "warn"}
    assert _codes(d, "E-22") == {"ai_literacy_incomplete": "warn"}
    # Art. 72 post-market monitoring
    assert _codes(d, "E-23") == {"post_market_monitoring_stale": "warn"} and m["E-23"]["days_since_pmm"] is None
    assert _codes(d, "E-24") == {"post_market_monitoring_stale": "warn"} and m["E-24"]["days_since_pmm"] == 181
    assert _codes(d, "E-25") == {}
    assert _codes(d, "E-26") == {"open_bias_drift_alerts": "warn"}
    assert _codes(d, "E-27") == {"transparency_notice_missing": "warn"}
    assert _codes(d, "E-28") == {"eu_database_registration_missing": "fail", "serious_incident_sla_breach": "fail"}
    # minimal tier: elevated-tier checks do not apply
    assert _codes(d, "E-29") == {} and m["E-29"]["elevated_tier"] is False
    assert _codes(d, "E-30") == {}
    assert len([f for f in m["E-31"]["findings"] if f["severity"] == "fail"]) == 7
    for code in ("E-03", "E-04", "E-05", "E-06", "E-07", "E-11", "E-12", "E-15", "E-16", "E-18", "E-20"):
        assert m[code]["status"] == "fail" and m[code]["score"] == 75, code
    for code in ("E-08", "E-09", "E-13", "E-21", "E-22", "E-23", "E-24", "E-26", "E-27"):
        assert m[code]["status"] == "warn" and m[code]["score"] == 92, code
    assert m["E-28"]["score"] == 50 and m["E-28"]["status"] == "fail"
    assert m["E-31"]["status"] == "fail" and m["E-31"]["score"] == 0
    for x in d["systems"]:
        if x["prohibited"]:
            assert x["score"] == 0 and x["status"] == "fail"
            continue
        exp = max(0, 100 - 25 * x["fail_findings"] - 8 * x["warn_findings"])
        assert x["score"] == exp, x["system_code"]
        assert x["status"] == ("fail" if x["fail_findings"] else "warn" if x["warn_findings"] else "pass")
    s = d["summary"]
    assert s["pass_count"] + s["warn_count"] + s["fail_count"] == 32
    assert s["fail_count"] == sum(1 for x in d["systems"] if x["status"] == "fail")
    assert s["avg_score"] == round(sum(x["score"] for x in d["systems"]) / 32, 1)
    assert s["prohibited_count"] == 2
    assert s["high_risk_count"] == sum(1 for x in d["systems"] if x["risk_tier"] == "high_risk")
    assert s["fria_gap_count"] == sum(1 for x in d["systems"] if x["fria_gap"])
    assert sorted(x["system_code"] for x in d["systems"] if x["fria_gap"]) == ["E-06", "E-07", "E-31"]
    assert sorted(x["system_code"] for x in d["systems"] if x["unregistered_eu_db"]) == ["E-05", "E-28", "E-31"]
    assert sorted(x["system_code"] for x in d["systems"] if x["sla_breach"]) == ["E-16", "E-28", "E-31"]
    assert s["total_bias_drift_alerts"] == 4
    assert sum(s["risk_tier_breakdown"].values()) == 32
    assert d["crosswalk_ids"] == CROSSWALK


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    client = TestClient(fastapi_app)
    d = _get(client, risk_tier="GPAI-Systemic")
    assert d["filters"]["risk_tier"] == "gpai_systemic"
    assert sorted(x["system_code"] for x in d["systems"]) == ["E-28", "E-31"]
    d = _get(client, risk_tier="prohibited")
    assert sorted(x["system_code"] for x in d["systems"]) == ["E-02", "E-32"]
    d = _get(client, operator_role="Importer")
    assert d["filters"]["operator_role"] == "importer"
    assert [x["system_code"] for x in d["systems"]] == ["E-28"]
    d = _get(client, operator_role="distributor")
    assert [x["system_code"] for x in d["systems"]] == ["E-29"]
    d = _get(client, operator_role="deployer")
    assert [x["system_code"] for x in d["systems"]] == ["E-30"]
    d = _get(client, status="WARN")
    assert d["filters"]["status"] == "warn" and d["systems"]
    assert all(x["status"] == "warn" for x in d["systems"])
    assert d["summary"]["warn_count"] == d["summary"]["total_systems"]
    d = _get(client, status="fail")
    assert d["summary"]["fail_count"] == d["summary"]["total_systems"] > 0
    d = _get(client, status="pass")
    assert d["programs" if False else "systems"] and all(x["status"] == "pass" for x in d["systems"])
    d = _get(client, high_risk_only="1")
    assert d["filters"]["high_risk_only"] is True
    assert d["systems"] and all(x["risk_tier"] in ("prohibited", "high_risk", "gpai_systemic") for x in d["systems"])
    assert not {"E-18", "E-19", "E-29"} & {x["system_code"] for x in d["systems"]}
    assert {"E-02", "E-28", "E-01"} <= {x["system_code"] for x in d["systems"]}
    d = _get(client, high_risk_only="false")
    assert d["summary"]["total_systems"] == 32
    d = _get(client, fria_gap_only="true")
    assert d["filters"]["fria_gap_only"] is True
    assert sorted(x["system_code"] for x in d["systems"]) == ["E-06", "E-07", "E-31"]
    d = _get(client, contract_id=91250)
    assert d["filters"]["contract_id"] == 91250
    assert [x["system_code"] for x in d["systems"]] == ["E-30"]
    d = _get(client, risk_tier="bogus", operator_role="bogus", status="bogus", contract_id="abc")
    assert d["summary"]["total_systems"] == 32


def test_markdown_executive_brief(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    client = TestClient(fastapi_app)
    for fmt in ("md", "markdown"):
        r = client.get(URL, params={"format": fmt})
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("text/markdown")
        body = r.text
        assert body.startswith("# Executive EU AI Act")
        for h in ("## Summary", "## Systems", "## Findings", "## Crosswalk"):
            assert h in body
        assert "E-05" in body and "eu_database_registration_missing" in body
        assert "prohibited_ai_practice" in body
        for cid in CROSSWALK:
            assert cid in body
        assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "status": "pass"})
    assert "eu_database_registration_missing" not in r.text and "E-01" in r.text


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1250", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_seed_idempotent_double_run(monkeypatch):
    _auth(monkeypatch)
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    c = sqlite3.connect(db)
    c.execute("CREATE TABLE fin_customer_contracts (id INTEGER PRIMARY KEY, name TEXT)")
    c.executemany("INSERT INTO fin_customer_contracts(id, name) VALUES(?, ?)", [(1, "Demo A"), (2, "Demo B")])
    c.commit()
    c.close()
    s = mod.Seeder(db)
    mod.seed_1250_eu_ai_act_highrisk_demo(s, 1, {})
    mod.seed_1250_eu_ai_act_highrisk_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_eu_ai_act_systems ORDER BY system_code").fetchall()]
    assert len(rows) == 6
    assert sorted(r["system_name"] for r in rows) == sorted(SEED_NAMES)
    assert {r["risk_tier"] for r in rows} <= set(kcontracts.EU_AI_ACT_TIERS)
    assert {r["operator_role"] for r in rows} <= set(kcontracts.EU_AI_ACT_ROLES)
    assert {r["annex_iii_domain"] for r in rows} <= set(kcontracts.EU_AI_ACT_DOMAINS)
    assert all(r["contract_id"] in (1, 2) for r in rows)
    assert not any(str(r["system_code"]).startswith("RS-") for r in rows)
    with conn() as app_c:
        _reset(app_c)
        cols = [k for k in rows[0] if k != "id"]
        for r in rows:
            app_c.execute("INSERT INTO k_eu_ai_act_systems(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                          tuple(r[k] for k in cols))
    d = _get(TestClient(fastapi_app))
    st = d["summary"]
    assert st["total_systems"] == 6
    assert (st["fail_count"], st["warn_count"], st["pass_count"]) == (2, 2, 2)
    by_name = {x["system_name"]: x for x in d["systems"]}
    assert by_name["TalentRank Resume Screener"]["status"] == "fail"
    assert by_name["TalentRank Resume Screener"]["fria_gap"] is True
    assert by_name["EmotionGate Workplace Scoring"]["status"] == "fail"
    assert by_name["EmotionGate Workplace Scoring"]["risk_tier"] == "prohibited"
    assert by_name["EmotionGate Workplace Scoring"]["score"] == 0
    assert by_name["GridLoad Demand Forecaster"]["status"] == "warn"
    assert by_name["ClaimTriage Underwriting Engine"]["status"] == "warn"
    assert by_name["DocuAssist Customer Copilot"]["status"] == "pass"
    assert by_name["InvoiceOCR Backoffice Classifier"]["status"] == "pass"
    main_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    main_src = main_src[main_src.index("def main(argv=None):"):]
    assert "seed_1250_eu_ai_act_highrisk_demo(s, org, A)" in main_src
    assert main_src.index("seed_1190_glba_nydfs500_finserv_demo(s, org, A)") < main_src.index("seed_1250_eu_ai_act_highrisk_demo(s, org, A)")
    td.cleanup()


def test_registered_in_apispec_and_sources_scrubbed():
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert key in apispec.SINGLE_OBJECTS
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index("EU_AI_ACT_SCHEMA = "):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1250_eu_ai_act_highrisk_demo"):seed_src.index("def main(argv=None):")]
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines() if "eu-ai-act" in l or "EuAiAct" in l)
    test_src = (ROOT / "tests/test_v1250_eu_ai_act_highrisk_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
    assert "eu-ai-act-highrisk-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "eu-ai-act-highrisk-audit" in (ROOT / "docs/api/README.md").read_text()
