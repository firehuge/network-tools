"""Tests for v14.10 SEC Cybersecurity Disclosure Rules (17 CFR Parts 229 & 249) Item 1.05 Form 8-K 4-Business-Day Materiality & Item 106 Reg S-K Board/CISO Governance Auditor."""
import datetime as dt
import importlib.util
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1410_sec_cyber_disc_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/sec-8k-10k-cyber-disclosure-audit"
TABLE = "k_sec_cyber_disclosure_programs"
BANNED = "c" + "ov"
COLUMNS = (
    "id", "org_id", "registrant_code", "entity_name", "filer_status", "disclosure_committee_active",
    "materiality_rubric_approved", "form8k_sla_business_days", "open_material_incidents_unfiled",
    "ag_delay_requests_active", "item106_10k_ready", "board_cyber_briefing_date", "ciso_bio_documented",
    "vendor_materiality_sla_gaps", "tabletop_last_date", "owner_name", "notes", "created_at",
)
SUMMARY_KEYS = (
    "total_entities", "pass_count", "warn_count", "fail_count", "unfiled_8k_total", "sla_breach_count",
    "inactive_committee_count", "item106_gap_count", "stale_board_briefing_count", "overdue_tabletop_count",
    "vendor_sla_gaps_total", "active_ag_delays_total", "avg_readiness_score",
)
CROSSWALK = [
    "SEC-8K-Item1.05-4Day", "SEC-8K-Item1.05c-AG-Delay", "SEC-RegSK-Item106-10K",
    "SEC-Form20F-Item16K-FPI", "SOX-302-404-Disclosure-Controls",
]
SEED_CODES = ["SEC-01", "SEC-02", "SEC-03", "SEC-04", "SEC-05", "SEC-06"]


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
    kcontracts.ensure_sec_cyber_disclosure_table()
    c.execute("DELETE FROM k_sec_cyber_disclosure_programs")


def _reg(c, code, name="Generic Registrant Corp", **kw):
    row = dict(
        org_id=1, registrant_code=code, entity_name=name, filer_status="large_accelerated",
        disclosure_committee_active=1, materiality_rubric_approved=1, form8k_sla_business_days=3,
        open_material_incidents_unfiled=0, ag_delay_requests_active=0, item106_10k_ready=1,
        board_cyber_briefing_date=_shift(-20), ciso_bio_documented=1, vendor_materiality_sla_gaps=0,
        tabletop_last_date=_shift(-100), owner_name="Example Disclosure Owner", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_sec_cyber_disclosure_programs(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["entities"] if p["registrant_code"] == code)


def _codes(d, code):
    return {f["code"]: f["severity"] for f in _one(d, code)["findings"]}


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1410", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows():
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    mod.seed_1410_sec_8k_10k_cyber_demo(s, 1, {})
    mod.seed_1410_sec_8k_10k_cyber_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_sec_cyber_disclosure_programs ORDER BY registrant_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_sec_cyber_disclosure_programs(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td


def test_migration_creates_table_and_schema_is_static():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(SEC_CYBER_DISC_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.SEC_CYBER_DISC_SCHEMA)
    scratch.executescript(kcontracts.SEC_CYBER_DISC_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_sec_cyber_disclosure_programs)").fetchall()]
    scratch.execute("INSERT INTO k_sec_cyber_disclosure_programs(org_id, registrant_code, entity_name) VALUES(1, 'SEC-X', 'A')")
    scratch.execute("INSERT INTO k_sec_cyber_disclosure_programs(org_id, registrant_code, entity_name) VALUES(2, 'SEC-X', 'B')")
    dup = False
    try:
        scratch.execute("INSERT INTO k_sec_cyber_disclosure_programs(org_id, registrant_code, entity_name) VALUES(1, 'SEC-X', 'C')")
    except sqlite3.IntegrityError:
        dup = True
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    block = src[src.index("SEC_CYBER_DISC_SCHEMA = "):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block
    assert "{TABLE" not in block


def test_empty_org(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_sec_cyber_disclosure_programs")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_entities"] == 0 and s["avg_readiness_score"] == 100.0
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k != "avg_readiness_score")
    assert d["entities"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_sec_cyber_disclosure_programs)").fetchall()}
    assert cols == set(COLUMNS)


def test_seeded_demo_six_registrants(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    assert [r["registrant_code"] for r in rows] == SEED_CODES
    assert all(not str(r["registrant_code"]).startswith("RS-") for r in rows)
    d = _get(TestClient(fastapi_app))
    m = {x["registrant_code"]: x for x in d["entities"]}
    assert d["summary"]["total_entities"] == 6
    assert m["SEC-01"]["status"] == "fail" and m["SEC-02"]["status"] == "fail"
    assert m["SEC-03"]["status"] == "warn" and m["SEC-04"]["status"] == "warn"
    assert m["SEC-05"]["status"] == "pass" and m["SEC-06"]["status"] == "pass"
    s = d["summary"]
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    x = m["SEC-01"]
    assert x["entity_name"] == "ApexGrid Energy Holdings Corp" and x["filer_status"] == "large_accelerated"
    assert x["open_material_incidents_unfiled"] == 1 and x["form8k_sla_business_days"] == 7
    assert x["materiality_rubric_approved"] == 0 and x["days_since_board_briefing"] == 140
    assert x["vendor_materiality_sla_gaps"] == 5 and x["score"] == 0
    assert _codes(d, "SEC-01") == {
        "item105_form8k_material_incident_unfiled": "critical",
        "form8k_escalation_sla_exceeds_4_business_days": "critical",
        "materiality_rubric_unapproved": "high",
        "board_cyber_briefing_stale_over_90_days": "high",
        "vendor_materiality_notification_sla_gaps": "high",
    }
    x = m["SEC-02"]
    assert x["entity_name"] == "Meridian Global Logistics PLC" and x["filer_status"] == "foreign_private_issuer"
    assert x["disclosure_committee_active"] == 0 and x["item106_10k_ready"] == 0
    assert x["days_since_tabletop"] == 450 and x["vendor_materiality_sla_gaps"] == 3
    assert x["score"] == 30
    assert _codes(d, "SEC-02") == {
        "cyber_disclosure_committee_inactive": "critical",
        "item106_governance_disclosure_incomplete": "critical",
        "annual_8k_materiality_tabletop_overdue": "medium",
        "vendor_materiality_notification_sla_gaps": "medium",
    }
    assert next(f for f in x["findings"] if f["code"] == "item106_governance_disclosure_incomplete")["crosswalk_id"] == "SEC-Form20F-Item16K-FPI"
    x = m["SEC-03"]
    assert x["entity_name"] == "CobaltCloud Enterprise SaaS Inc" and x["filer_status"] == "accelerated"
    assert x["disclosure_committee_active"] == 1 and x["form8k_sla_business_days"] == 3 and x["item106_10k_ready"] == 1
    assert x["days_since_board_briefing"] == 110 and x["vendor_materiality_sla_gaps"] == 2 and x["score"] == 75
    x = m["SEC-04"]
    assert x["entity_name"] == "Silverline MedTech Systems Corp" and x["filer_status"] == "accelerated"
    assert x["ag_delay_requests_active"] == 1 and x["days_since_tabletop"] == 400
    assert x["ciso_bio_documented"] == 0 and x["score"] == 80
    assert _codes(d, "SEC-04") == {
        "item106_c2_management_expertise_undocumented": "medium",
        "annual_8k_materiality_tabletop_overdue": "medium",
    }
    assert m["SEC-05"]["entity_name"] == "NorthStar Aerospace & Defense Inc"
    assert m["SEC-05"]["score"] == 100 and m["SEC-05"]["days_since_board_briefing"] == 25
    assert m["SEC-05"]["days_since_tabletop"] == 90 and m["SEC-05"]["findings"] == []
    assert m["SEC-06"]["entity_name"] == "SummitBank Financial Group Inc"
    assert m["SEC-06"]["score"] == 100 and m["SEC-06"]["days_since_board_briefing"] == 15
    assert m["SEC-06"]["days_since_tabletop"] == 60 and m["SEC-06"]["findings"] == []
    assert s["unfiled_8k_total"] == 1 and s["sla_breach_count"] == 1
    assert s["inactive_committee_count"] == 1 and s["item106_gap_count"] == 1
    assert s["stale_board_briefing_count"] == 2 and s["overdue_tabletop_count"] == 2
    assert s["vendor_sla_gaps_total"] == 10 and s["active_ag_delays_total"] == 1
    assert s["avg_readiness_score"] == round((0 + 30 + 75 + 80 + 100 + 100) / 6, 1)
    main_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    main_src = main_src[main_src.index("def main(argv=None):"):]
    assert "seed_1410_sec_8k_10k_cyber_demo(s, org, A)" in main_src
    assert main_src.index("seed_1350_gdpr_cpra_privacy_demo(s, org, A)") < main_src.index("seed_1410_sec_8k_10k_cyber_demo(s, org, A)")
    td.cleanup()


def test_scoring_8k_item106_board_tabletop_vendor_rules(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _reg(c, "R-OK")
        _reg(c, "R-UNFILED", open_material_incidents_unfiled=1)
        _reg(c, "R-SLA-5", form8k_sla_business_days=5)
        _reg(c, "R-SLA-4", form8k_sla_business_days=4)
        _reg(c, "R-COMM", disclosure_committee_active=0)
        _reg(c, "R-106", item106_10k_ready=0)
        _reg(c, "R-106-FPI", item106_10k_ready=0, filer_status="foreign_private_issuer")
        _reg(c, "R-RUBRIC", materiality_rubric_approved=0)
        _reg(c, "R-CISO", ciso_bio_documented=0)
        _reg(c, "R-BOARD-MISS", board_cyber_briefing_date=None)
        _reg(c, "R-BOARD-91", board_cyber_briefing_date=_shift(-91))
        _reg(c, "R-BOARD-90", board_cyber_briefing_date=_shift(-90))
        _reg(c, "R-TT-MISS", tabletop_last_date=None)
        _reg(c, "R-TT-366", tabletop_last_date=_shift(-366))
        _reg(c, "R-TT-365", tabletop_last_date=_shift(-365))
        _reg(c, "R-VEND-4", vendor_materiality_sla_gaps=4)
        _reg(c, "R-VEND-3", vendor_materiality_sla_gaps=3)
        _reg(c, "R-AG", ag_delay_requests_active=2)
    d = _get(TestClient(fastapi_app))
    ok = _one(d, "R-OK")
    assert ok["score"] == 100 and ok["status"] == "pass" and ok["findings"] == []
    x = _one(d, "R-UNFILED")
    assert _codes(d, "R-UNFILED") == {"item105_form8k_material_incident_unfiled": "critical"}
    assert x["score"] == 65 and x["status"] == "fail" and x["has_unfiled_8k"] is True
    x = _one(d, "R-SLA-5")
    assert _codes(d, "R-SLA-5") == {"form8k_escalation_sla_exceeds_4_business_days": "critical"}
    assert x["score"] == 75 and x["status"] == "fail" and x["sla_breach"] is True
    assert _codes(d, "R-SLA-4") == {} and _one(d, "R-SLA-4")["status"] == "pass"
    x = _one(d, "R-COMM")
    assert _codes(d, "R-COMM") == {"cyber_disclosure_committee_inactive": "critical"}
    assert x["score"] == 75 and x["status"] == "fail"
    x = _one(d, "R-106")
    assert _codes(d, "R-106") == {"item106_governance_disclosure_incomplete": "critical"}
    assert x["score"] == 75 and x["status"] == "fail"
    assert x["findings"][0]["crosswalk_id"] == "SEC-RegSK-Item106-10K"
    assert _one(d, "R-106-FPI")["findings"][0]["crosswalk_id"] == "SEC-Form20F-Item16K-FPI"
    x = _one(d, "R-RUBRIC")
    assert _codes(d, "R-RUBRIC") == {"materiality_rubric_unapproved": "high"} and x["score"] == 85 and x["status"] == "warn"
    x = _one(d, "R-CISO")
    assert _codes(d, "R-CISO") == {"item106_c2_management_expertise_undocumented": "medium"}
    assert x["score"] == 90 and x["status"] == "warn"
    assert _codes(d, "R-BOARD-MISS") == {"board_cyber_briefing_stale_over_90_days": "high"}
    assert _one(d, "R-BOARD-MISS")["days_since_board_briefing"] is None
    x = _one(d, "R-BOARD-91")
    assert _codes(d, "R-BOARD-91") == {"board_cyber_briefing_stale_over_90_days": "high"}
    assert x["score"] == 85 and x["status"] == "warn" and x["days_since_board_briefing"] == 91
    assert _codes(d, "R-BOARD-90") == {} and _one(d, "R-BOARD-90")["days_since_board_briefing"] == 90
    assert _codes(d, "R-TT-MISS") == {"annual_8k_materiality_tabletop_overdue": "medium"}
    assert _one(d, "R-TT-MISS")["days_since_tabletop"] is None
    x = _one(d, "R-TT-366")
    assert _codes(d, "R-TT-366") == {"annual_8k_materiality_tabletop_overdue": "medium"}
    assert x["score"] == 90 and x["status"] == "warn" and x["days_since_tabletop"] == 366
    assert _codes(d, "R-TT-365") == {} and _one(d, "R-TT-365")["days_since_tabletop"] == 365
    x = _one(d, "R-VEND-4")
    assert _codes(d, "R-VEND-4") == {"vendor_materiality_notification_sla_gaps": "high"} and x["score"] == 85 and x["status"] == "warn"
    x = _one(d, "R-VEND-3")
    assert _codes(d, "R-VEND-3") == {"vendor_materiality_notification_sla_gaps": "medium"} and x["score"] == 90 and x["status"] == "warn"
    x = _one(d, "R-AG")
    assert x["findings"] == [] and x["score"] == 100 and x["status"] == "pass"
    assert d["summary"]["active_ag_delays_total"] == 2
    for p in d["entities"]:
        assert p["score"] == max(0, 100 - sum(f["penalty"] for f in p["findings"]))
        assert 0 <= p["score"] <= 100
        for f in p["findings"]:
            assert f["crosswalk_id"] in CROSSWALK


def test_score_below_60_without_critical_fails(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _reg(c, "R-LOW", materiality_rubric_approved=0, board_cyber_briefing_date=None,
             ciso_bio_documented=0, tabletop_last_date=None, vendor_materiality_sla_gaps=4)
    x = _one(_get(TestClient(fastapi_app)), "R-LOW")
    assert x["critical_findings"] == 0 and x["score"] == 35 and x["status"] == "fail"


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    _seed_demo_rows()[2].cleanup()
    client = TestClient(fastapi_app)
    d = _get(client, filer_status="LARGE-ACCELERATED")
    assert d["filters"]["filer_status"] == "large_accelerated"
    assert sorted(x["registrant_code"] for x in d["entities"]) == ["SEC-01", "SEC-05", "SEC-06"]
    d = _get(client, filer_status="accelerated")
    assert sorted(x["registrant_code"] for x in d["entities"]) == ["SEC-03", "SEC-04"]
    d = _get(client, filer_status="foreign private issuer")
    assert [x["registrant_code"] for x in d["entities"]] == ["SEC-02"]
    d = _get(client, filer_status="non_accelerated")
    assert d["entities"] == [] and d["summary"]["total_entities"] == 0
    for st, codes in (("FAIL", ["SEC-01", "SEC-02"]), ("warn", ["SEC-03", "SEC-04"]), ("pass", ["SEC-05", "SEC-06"])):
        d = _get(client, status=st)
        assert sorted(x["registrant_code"] for x in d["entities"]) == codes
    d = _get(client, item106_10k_ready="true")
    assert d["filters"]["item106_10k_ready"] is True
    assert sorted(x["registrant_code"] for x in d["entities"]) == ["SEC-01", "SEC-03", "SEC-04", "SEC-05", "SEC-06"]
    d = _get(client, item106_10k_ready="false")
    assert [x["registrant_code"] for x in d["entities"]] == ["SEC-02"]
    d = _get(client, has_unfiled_8k="true")
    assert d["filters"]["has_unfiled_8k"] is True
    assert [x["registrant_code"] for x in d["entities"]] == ["SEC-01"]
    d = _get(client, has_unfiled_8k="false")
    assert sorted(x["registrant_code"] for x in d["entities"]) == ["SEC-02", "SEC-03", "SEC-04", "SEC-05", "SEC-06"]
    d = _get(client, disclosure_committee_active="true")
    assert d["filters"]["disclosure_committee_active"] is True
    assert sorted(x["registrant_code"] for x in d["entities"]) == ["SEC-01", "SEC-03", "SEC-04", "SEC-05", "SEC-06"]
    d = _get(client, disclosure_committee_active="false")
    assert [x["registrant_code"] for x in d["entities"]] == ["SEC-02"]
    d = _get(client, q="meridian")
    assert [x["registrant_code"] for x in d["entities"]] == ["SEC-02"]
    d = _get(client, q="SUMMITBANK DISCLOSURE")
    assert [x["registrant_code"] for x in d["entities"]] == ["SEC-06"]
    d = _get(client, q="sec-0")
    assert d["summary"]["total_entities"] == 6
    d = _get(client, q="financial group")
    assert [x["registrant_code"] for x in d["entities"]] == ["SEC-06"]
    d = _get(client, filer_status="bogus", status="bogus", item106_10k_ready="maybe")
    assert d["summary"]["total_entities"] == 6
    d = _get(client, filer_status="large_accelerated", status="pass")
    assert sorted(x["registrant_code"] for x in d["entities"]) == ["SEC-05", "SEC-06"]
    assert d["summary"]["pass_count"] == 2


def test_markdown_rendering(monkeypatch):
    _auth(monkeypatch)
    _seed_demo_rows()[2].cleanup()
    client = TestClient(fastapi_app)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    assert "sec-8k-10k-cyber-disclosure-audit.md" in r.headers.get("content-disposition", "")
    body = r.text
    for code in SEED_CODES:
        assert code in body
    assert "ApexGrid Energy Holdings Corp" in body
    assert "item105_form8k_material_incident_unfiled" in body
    assert "form8k_escalation_sla_exceeds_4_business_days" in body
    assert "cyber_disclosure_committee_inactive" in body
    assert "item106_governance_disclosure_incomplete" in body
    for cid in CROSSWALK:
        assert cid in body
    assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "status": "pass"})
    assert "SEC-05" in r.text and "SEC-01" not in r.text


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def test_table_recreation_after_drop(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _reg(c, "R-01")
        c.execute("DROP TABLE k_sec_cyber_disclosure_programs")
    d = _get(TestClient(fastapi_app))
    assert d["summary"]["total_entities"] == 0
    kcontracts.ensure_sec_cyber_disclosure_table()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_sec_cyber_disclosure_programs)").fetchall()}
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
    txt = txt[txt.index("SEC_CYBER_DISC_SCHEMA = "):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1410_sec_8k_10k_cyber_demo"):seed_src.index("def main(argv=None):")]
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines() if "contracts/sec-8k-10k-cyber-disclosure-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = (ROOT / "tests/test_v1410_sec_8k_10k_cyber_disclosure_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
    assert "sec-8k-10k-cyber-disclosure-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "sec-8k-10k-cyber-disclosure-audit" in (ROOT / "docs/api/README.md").read_text()
