"""Tests for v12.70 EU NIS2 Directive (2022/2555) and UK NCSC CAF v3.2 Essential/Important Entity 24h Early-Warning / 72h Incident Notification, Management-Body Liability and Supply-Chain Security Auditor."""
import datetime as dt
import importlib.util
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1270_nis2_ukcaf_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/nis2-ukcaf-entity-audit"
TABLE = "k_nis2_ukcaf_entities"
BANNED = "c" + "ov"
COLUMNS = (
    "id", "org_id", "contract_id", "entity_code", "entity_name", "jurisdiction", "entity_class", "sector_annex",
    "csirt_registered", "mgmt_body_approved_date", "mgmt_body_trained_pct", "art21_measures_implemented",
    "early_warning_sla_hours", "incident_notify_sla_hours", "final_report_sla_days", "supply_chain_assessed_pct",
    "uk_caf_profile_level", "last_bcp_crisis_drill_date", "crypto_mfa_enforced", "open_supervisory_findings",
    "entity_owner", "notes", "created_at", "updated_at",
)
SUMMARY_KEYS = (
    "total_entities", "pass_count", "warn_count", "fail_count", "avg_score", "essential_count",
    "unregistered_csirt_count", "sla_breach_count", "mgmt_liability_gap_count", "total_supervisory_findings",
    "jurisdiction_breakdown",
)
CROSSWALK = ["EU NIS2 Directive (2022/2555)", "UK NCSC CAF v3.2", "EU DORA (Reg 2022/2554)", "ISO/IEC 27001:2022", "NIST CSF 2.0"]
SEED_NAMES = [
    "NordicGrid Power Transmission", "ThamesRail Freight Operations", "EuroCloud Managed Fabric",
    "RhineMed Diagnostics Group", "Caledonia Water Utilities", "AlpineCore Precision Robotics",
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
    kcontracts.ensure_nis2_ukcaf_table()
    c.execute("DELETE FROM k_nis2_ukcaf_entities")


def _ent(c, code, name="Generic Regulated Entity", **kw):
    row = dict(
        org_id=1, contract_id=None, entity_code=code, entity_name=name,
        jurisdiction="eu_nis2", entity_class="important", sector_annex="energy",
        csirt_registered=1, mgmt_body_approved_date=_shift(-100), mgmt_body_trained_pct=100.0,
        art21_measures_implemented=10, early_warning_sla_hours=24, incident_notify_sla_hours=72,
        final_report_sla_days=30, supply_chain_assessed_pct=100.0, uk_caf_profile_level="n/a",
        last_bcp_crisis_drill_date=_shift(-100), crypto_mfa_enforced=1, open_supervisory_findings=0,
        entity_owner="Example Owner", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_nis2_ukcaf_entities(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _seed_portfolio(c):
    _reset(c)
    _ent(c, "E-01")
    _ent(c, "E-02", csirt_registered=0, entity_class="essential")
    _ent(c, "E-03", mgmt_body_approved_date=None)
    _ent(c, "E-04", mgmt_body_approved_date=_shift(-366))
    _ent(c, "E-05", mgmt_body_approved_date=_shift(-365))
    _ent(c, "E-06", mgmt_body_approved_date=_shift(-301))
    _ent(c, "E-07", mgmt_body_approved_date=_shift(-300))
    _ent(c, "E-08", mgmt_body_trained_pct=79.9)
    _ent(c, "E-09", mgmt_body_trained_pct=80.0)
    _ent(c, "E-10", mgmt_body_trained_pct=99.0)
    _ent(c, "E-11", art21_measures_implemented=7)
    _ent(c, "E-12", art21_measures_implemented=8)
    _ent(c, "E-13", art21_measures_implemented=9)
    _ent(c, "E-14", early_warning_sla_hours=25)
    _ent(c, "E-15", incident_notify_sla_hours=73)
    _ent(c, "E-16", final_report_sla_days=31)
    _ent(c, "E-17", crypto_mfa_enforced=0)
    _ent(c, "E-18", jurisdiction="uk_ncsc_caf", entity_class="oes_uk", uk_caf_profile_level="not_achieved")
    _ent(c, "E-19", jurisdiction="dual_eu_uk", uk_caf_profile_level="not_achieved", sector_annex="managed_ict")
    _ent(c, "E-20", jurisdiction="eu_nis2", uk_caf_profile_level="not_achieved")
    _ent(c, "E-21", supply_chain_assessed_pct=74.9)
    _ent(c, "E-22", supply_chain_assessed_pct=75.0)
    _ent(c, "E-23", supply_chain_assessed_pct=99.0)
    _ent(c, "E-24", last_bcp_crisis_drill_date=None)
    _ent(c, "E-25", last_bcp_crisis_drill_date=_shift(-366))
    _ent(c, "E-26", last_bcp_crisis_drill_date=_shift(-365))
    _ent(c, "E-27", open_supervisory_findings=2)
    _ent(c, "E-28", jurisdiction="uk_ncsc_caf", entity_class="rdsp_uk", uk_caf_profile_level="enhanced",
         sector_annex="digital_infra")
    _ent(c, "E-29", contract_id=91270, jurisdiction="dual_eu_uk", entity_class="essential", sector_annex="banking_fmi",
         uk_caf_profile_level="baseline")
    _ent(c, "E-30", contract_id=91271, csirt_registered=0, mgmt_body_approved_date=None, mgmt_body_trained_pct=10.0,
         art21_measures_implemented=2, early_warning_sla_hours=48, crypto_mfa_enforced=0, supply_chain_assessed_pct=0.0,
         sector_annex="health")
    _ent(c, "E-31", jurisdiction="UK-NCSC-CAF", entity_class="OES_UK", uk_caf_profile_level="baseline",
         sector_annex="transport")
    _ent(c, "E-32", early_warning_sla_hours=24, incident_notify_sla_hours=72, final_report_sla_days=30,
         sector_annex="manufacturing")


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _codes(d, code):
    x = next(p for p in d["entities"] if p["entity_code"] == code)
    return {f["code"]: f["severity"] for f in x["findings"]}


def test_migration_creates_table_and_schema_is_static():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(NIS2_UKCAF_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.NIS2_UKCAF_SCHEMA)
    scratch.executescript(kcontracts.NIS2_UKCAF_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_nis2_ukcaf_entities)").fetchall()]
    scratch.close()
    assert cols == list(COLUMNS)
    block = src[src.index("NIS2_UKCAF_SCHEMA = "):]
    assert "f\"SELECT" not in block and "f\"INSERT" not in block and "f\"CREATE" not in block
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_nis2_ukcaf_entities")
    with TestClient(fastapi_app):
        pass
    kcontracts.migrate()
    kcontracts.migrate()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_nis2_ukcaf_entities)").fetchall()}
    assert cols == set(COLUMNS)


def test_empty_org(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_nis2_ukcaf_entities")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_entities"] == 0 and s["avg_score"] == 100.0
    assert s["pass_count"] == s["warn_count"] == s["fail_count"] == 0
    assert s["essential_count"] == s["unregistered_csirt_count"] == s["sla_breach_count"] == 0
    assert s["mgmt_liability_gap_count"] == s["total_supervisory_findings"] == 0
    assert d["entities"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_nis2_ukcaf_entities)").fetchall()}
    assert cols == set(COLUMNS)


def test_scoring_fail_warn_pass(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    d = _get(TestClient(fastapi_app))
    m = {x["entity_code"]: x for x in d["entities"]}
    assert d["summary"]["total_entities"] == len(m) == 32
    assert m["E-01"]["status"] == "pass" and m["E-01"]["score"] == 100 and m["E-01"]["findings"] == []
    # Art. 27 CSIRT registry
    assert _codes(d, "E-02") == {"csirt_not_registered": "fail"} and m["E-02"]["essential"] is True
    # Art. 20 management body approval
    assert _codes(d, "E-03") == {"mgmt_body_approval_missing": "fail"} and m["E-03"]["days_since_mgmt_approval"] is None
    assert _codes(d, "E-04") == {"mgmt_body_approval_stale": "fail"} and m["E-04"]["days_since_mgmt_approval"] == 366
    assert _codes(d, "E-05") == {"mgmt_body_approval_due_soon": "warn"}
    assert _codes(d, "E-06") == {"mgmt_body_approval_due_soon": "warn"}
    assert _codes(d, "E-07") == {}
    # Art. 20 management body training
    assert _codes(d, "E-08") == {"mgmt_body_training_gap": "fail"} and m["E-08"]["mgmt_liability_gap"] is True
    assert _codes(d, "E-09") == {"mgmt_body_training_incomplete": "warn"} and m["E-09"]["mgmt_liability_gap"] is False
    assert _codes(d, "E-10") == {"mgmt_body_training_incomplete": "warn"}
    # Art. 21(2) measures
    assert _codes(d, "E-11") == {"art21_measures_missing": "fail"}
    assert _codes(d, "E-12") == {"art21_measures_incomplete": "warn"}
    assert _codes(d, "E-13") == {"art21_measures_incomplete": "warn"}
    # Art. 23 24h / 72h / 30-day SLAs
    assert _codes(d, "E-14") == {"early_warning_sla_breach": "fail"} and m["E-14"]["sla_breach"] is True
    assert _codes(d, "E-15") == {"incident_notify_sla_breach": "fail"} and m["E-15"]["sla_breach"] is True
    assert _codes(d, "E-16") == {"final_report_sla_breach": "fail"} and m["E-16"]["sla_breach"] is True
    assert m["E-32"]["sla_breach"] is False and _codes(d, "E-32") == {}
    # Art. 21(2)(h)/(j)
    assert _codes(d, "E-17") == {"crypto_mfa_not_enforced": "fail"}
    # UK NCSC CAF v3.2 profile, only for UK scope
    assert _codes(d, "E-18") == {"uk_caf_profile_not_achieved": "fail"} and m["E-18"]["uk_caf_gap"] is True
    assert _codes(d, "E-19") == {"uk_caf_profile_not_achieved": "fail"}
    assert _codes(d, "E-20") == {} and m["E-20"]["uk_scope"] is False
    # Art. 21(2)(d) supply chain
    assert _codes(d, "E-21") == {"supply_chain_assessment_gap": "fail"}
    assert _codes(d, "E-22") == {"supply_chain_assessment_incomplete": "warn"}
    assert _codes(d, "E-23") == {"supply_chain_assessment_incomplete": "warn"}
    # Art. 21(2)(c) crisis drill and supervisory findings
    assert _codes(d, "E-24") == {"crisis_drill_stale": "warn"} and m["E-24"]["days_since_crisis_drill"] is None
    assert _codes(d, "E-25") == {"crisis_drill_stale": "warn"} and m["E-25"]["days_since_crisis_drill"] == 366
    assert _codes(d, "E-26") == {}
    assert _codes(d, "E-27") == {"open_supervisory_findings": "warn"}
    assert _codes(d, "E-28") == {} and m["E-28"]["uk_scope"] is True
    assert _codes(d, "E-29") == {}
    assert len(_codes(d, "E-30")) == 7 and m["E-30"]["score"] == 0
    assert m["E-31"]["jurisdiction"] == "uk_ncsc_caf" and m["E-31"]["entity_class"] == "oes_uk"
    assert _codes(d, "E-31") == {} and m["E-31"]["essential"] is True
    for code in ("E-02", "E-03", "E-04", "E-08", "E-11", "E-14", "E-15", "E-16", "E-17", "E-18", "E-19", "E-21"):
        assert m[code]["status"] == "fail" and m[code]["score"] == 75, code
    for code in ("E-05", "E-06", "E-09", "E-10", "E-12", "E-13", "E-22", "E-23", "E-24", "E-25", "E-27"):
        assert m[code]["status"] == "warn" and m[code]["score"] == 92, code
    for x in d["entities"]:
        exp = max(0, 100 - 25 * x["fail_findings"] - 8 * x["warn_findings"])
        assert x["score"] == exp, x["entity_code"]
        assert x["status"] == ("fail" if x["fail_findings"] else "warn" if x["warn_findings"] else "pass")
        assert "days_since_mgmt_approval" in x and "days_since_crisis_drill" in x
    s = d["summary"]
    assert s["pass_count"] + s["warn_count"] + s["fail_count"] == 32
    assert s["fail_count"] == sum(1 for x in d["entities"] if x["status"] == "fail")
    assert s["avg_score"] == round(sum(x["score"] for x in d["entities"]) / 32, 1)
    assert s["essential_count"] == sum(1 for x in d["entities"] if x["entity_class"] in ("essential", "oes_uk"))
    assert s["unregistered_csirt_count"] == 2
    assert s["sla_breach_count"] == 4
    assert s["mgmt_liability_gap_count"] == sum(1 for x in d["entities"] if x["mgmt_liability_gap"])
    assert s["mgmt_liability_gap_count"] == 4
    assert s["total_supervisory_findings"] == 2
    assert sum(s["jurisdiction_breakdown"].values()) == 32
    assert s["jurisdiction_breakdown"]["uk_ncsc_caf"] == 3
    assert s["jurisdiction_breakdown"]["dual_eu_uk"] == 2
    assert d["crosswalk_ids"] == CROSSWALK


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    client = TestClient(fastapi_app)
    d = _get(client, jurisdiction="UK-NCSC-CAF")
    assert d["filters"]["jurisdiction"] == "uk_ncsc_caf"
    assert sorted(x["entity_code"] for x in d["entities"]) == ["E-18", "E-28", "E-31"]
    d = _get(client, jurisdiction="dual eu uk")
    assert sorted(x["entity_code"] for x in d["entities"]) == ["E-19", "E-29"]
    d = _get(client, entity_class="OES_UK")
    assert d["filters"]["entity_class"] == "oes_uk"
    assert sorted(x["entity_code"] for x in d["entities"]) == ["E-18", "E-31"]
    d = _get(client, entity_class="rdsp-uk")
    assert [x["entity_code"] for x in d["entities"]] == ["E-28"]
    d = _get(client, entity_class="essential")
    assert sorted(x["entity_code"] for x in d["entities"]) == ["E-02", "E-29"]
    d = _get(client, status="WARN")
    assert d["filters"]["status"] == "warn" and d["entities"]
    assert all(x["status"] == "warn" for x in d["entities"])
    assert d["summary"]["warn_count"] == d["summary"]["total_entities"]
    d = _get(client, status="fail")
    assert d["summary"]["fail_count"] == d["summary"]["total_entities"] > 0
    d = _get(client, status="pass")
    assert d["entities"] and all(x["status"] == "pass" for x in d["entities"])
    d = _get(client, essential_only="1")
    assert d["filters"]["essential_only"] is True
    assert sorted(x["entity_code"] for x in d["entities"]) == ["E-02", "E-18", "E-29", "E-31"]
    assert d["summary"]["essential_count"] == d["summary"]["total_entities"]
    d = _get(client, essential_only="false")
    assert d["summary"]["total_entities"] == 32
    d = _get(client, sla_breach_only="true")
    assert d["filters"]["sla_breach_only"] is True
    assert sorted(x["entity_code"] for x in d["entities"]) == ["E-14", "E-15", "E-16", "E-30"]
    d = _get(client, sla_breach_only="0")
    assert d["summary"]["total_entities"] == 32
    d = _get(client, contract_id=91270)
    assert d["filters"]["contract_id"] == 91270
    assert [x["entity_code"] for x in d["entities"]] == ["E-29"]
    d = _get(client, jurisdiction="uk_ncsc_caf", status="fail", essential_only="true")
    assert [x["entity_code"] for x in d["entities"]] == ["E-18"]
    d = _get(client, jurisdiction="bogus", entity_class="bogus", status="bogus", contract_id="abc")
    assert d["summary"]["total_entities"] == 32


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
        assert body.startswith("# Executive EU NIS2")
        for h in ("## Summary", "## Entities", "## Findings", "## Crosswalk"):
            assert h in body
        assert "E-02" in body and "csirt_not_registered" in body and "uk_caf_profile_not_achieved" in body
        for cid in CROSSWALK:
            assert cid in body
        assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "status": "pass"})
    assert "csirt_not_registered" not in r.text and "E-01" in r.text


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1270", ROOT / "scripts" / "seed_full_demo.py")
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
    mod.seed_1270_nis2_ukcaf_demo(s, 1, {})
    mod.seed_1270_nis2_ukcaf_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_nis2_ukcaf_entities ORDER BY entity_code").fetchall()]
    assert len(rows) == 6
    assert sorted(r["entity_name"] for r in rows) == sorted(SEED_NAMES)
    assert {r["jurisdiction"] for r in rows} <= set(kcontracts.NIS2_UKCAF_JURISDICTIONS)
    assert {r["entity_class"] for r in rows} <= set(kcontracts.NIS2_UKCAF_ENTITY_CLASSES)
    assert {r["sector_annex"] for r in rows} <= set(kcontracts.NIS2_UKCAF_SECTORS)
    assert {r["uk_caf_profile_level"] for r in rows} <= set(kcontracts.NIS2_UKCAF_PROFILE_LEVELS)
    assert all(r["contract_id"] in (1, 2) for r in rows)
    assert not any(str(r["entity_code"]).startswith("RS-") for r in rows)
    with conn() as app_c:
        _reset(app_c)
        cols = [k for k in rows[0] if k != "id"]
        for r in rows:
            app_c.execute("INSERT INTO k_nis2_ukcaf_entities(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                          tuple(r[k] for k in cols))
    d = _get(TestClient(fastapi_app))
    st = d["summary"]
    assert st["total_entities"] == 6
    assert (st["fail_count"], st["warn_count"], st["pass_count"]) == (2, 2, 2)
    by_name = {x["entity_name"]: x["status"] for x in d["entities"]}
    assert by_name["NordicGrid Power Transmission"] == "fail"
    assert by_name["ThamesRail Freight Operations"] == "fail"
    assert by_name["EuroCloud Managed Fabric"] == "warn"
    assert by_name["RhineMed Diagnostics Group"] == "warn"
    assert by_name["Caledonia Water Utilities"] == "pass"
    assert by_name["AlpineCore Precision Robotics"] == "pass"
    main_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    main_src = main_src[main_src.index("def main(argv=None):"):]
    assert "seed_1270_nis2_ukcaf_demo(s, org, A)" in main_src
    assert main_src.index("seed_1240_nerc_cip_bes_demo(s, org, A)") < main_src.index("seed_1270_nis2_ukcaf_demo(s, org, A)")
    td.cleanup()


def test_registered_in_apispec_and_sources_scrubbed():
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert key in apispec.SINGLE_OBJECTS
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index("NIS2_UKCAF_SCHEMA = "):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1270_nis2_ukcaf_demo"):seed_src.index("def main(argv=None):")]
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines() if ("nis2-ukcaf" in l or "Nis2UkCaf" in l) and not l.startswith("SINGLE_OBJECTS"))
    test_src = (ROOT / "tests/test_v1270_nis2_ukcaf_entity_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
    assert "nis2-ukcaf-entity-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "nis2-ukcaf-entity-audit" in (ROOT / "docs/api/README.md").read_text()
