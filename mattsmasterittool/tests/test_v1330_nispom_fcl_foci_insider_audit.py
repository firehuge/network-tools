"""Tests for v13.30 NISPOM (32 CFR Part 117) FCL, FOCI Mitigation, Insider Threat Program & DCSA SVA Auditor."""
import datetime as dt
import importlib.util
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1330_nispom_foci_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/nispom-fcl-foci-insider-audit"
TABLE = "k_nispom_fcl_foci_facilities"
BANNED = "c" + "ov"
COLUMNS = (
    "id", "org_id", "cage_code", "facility_name", "fcl_level", "fso_assigned", "itpso_assigned",
    "foci_mitigation_type", "sf328_current", "last_self_inspection_date", "dcsa_sva_rating",
    "open_sva_findings", "cv_enrollment_pct", "dd254_flowdown_gaps", "annual_briefing_pct",
    "owner_name", "notes", "created_at",
)
SUMMARY_KEYS = (
    "total_facilities", "pass_count", "warn_count", "fail_count", "ts_or_sci_count", "missing_fso_count",
    "missing_itpso_count", "stale_sf328_count", "unsatisfactory_or_marginal_sva_count",
    "overdue_self_inspection_count", "open_sva_findings_total", "dd254_flowdown_gaps_total", "avg_readiness_score",
)
CROSSWALK = [
    "NISPOM-32CFR117.7-FSO-SelfInsp", "NISPOM-32CFR117.11-FOCI-SF328", "NISPOM-32CFR117.12-InsiderThreat",
    "NISPOM-32CFR117.15-DD254", "DCSA-SVA-CV-SEAD3",
]
SEED_CAGES = ["3C8V5", "4B3W9", "5R7T4", "6D2Q8", "7M9P2", "8K4N1"]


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
    kcontracts.ensure_nispom_fcl_foci_table()
    c.execute("DELETE FROM k_nispom_fcl_foci_facilities")


def _fac(c, cage, name="Generic Cleared Facility", **kw):
    row = dict(
        org_id=1, cage_code=cage, facility_name=name, fcl_level="secret", fso_assigned=1, itpso_assigned=1,
        foci_mitigation_type="none", sf328_current=1, last_self_inspection_date=_shift(-60),
        dcsa_sva_rating="satisfactory", open_sva_findings=0, cv_enrollment_pct=100, dd254_flowdown_gaps=0,
        annual_briefing_pct=100, owner_name="Example Facility Owner", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_nispom_fcl_foci_facilities(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, cage):
    return next(p for p in d["facilities"] if p["cage_code"] == cage)


def _codes(d, cage):
    return {f["code"]: f["severity"] for f in _one(d, cage)["findings"]}


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1330", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows():
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    mod.seed_1330_nispom_fcl_foci_demo(s, 1, {})
    mod.seed_1330_nispom_fcl_foci_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_nispom_fcl_foci_facilities ORDER BY cage_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_nispom_fcl_foci_facilities(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td


def test_migration_creates_table_and_schema_is_static():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(NISPOM_FOCI_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.NISPOM_FOCI_SCHEMA)
    scratch.executescript(kcontracts.NISPOM_FOCI_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_nispom_fcl_foci_facilities)").fetchall()]
    scratch.execute("INSERT INTO k_nispom_fcl_foci_facilities(org_id, cage_code, facility_name) VALUES(1, '9Z9Z9', 'A')")
    scratch.execute("INSERT INTO k_nispom_fcl_foci_facilities(org_id, cage_code, facility_name) VALUES(2, '9Z9Z9', 'B')")
    dup = False
    try:
        scratch.execute("INSERT INTO k_nispom_fcl_foci_facilities(org_id, cage_code, facility_name) VALUES(1, '9Z9Z9', 'C')")
    except sqlite3.IntegrityError:
        dup = True
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    block = src[src.index("NISPOM_FOCI_SCHEMA = "):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block
    assert "{TABLE" not in block


def test_empty_org(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_nispom_fcl_foci_facilities")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_facilities"] == 0 and s["avg_readiness_score"] == 100.0
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k != "avg_readiness_score")
    assert d["facilities"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_nispom_fcl_foci_facilities)").fetchall()}
    assert cols == set(COLUMNS)


def test_seeded_demo_six_facilities(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    assert [r["cage_code"] for r in rows] == SEED_CAGES
    assert all(len(r["cage_code"]) == 5 and not str(r["cage_code"]).startswith("RS-") for r in rows)
    d = _get(TestClient(fastapi_app))
    m = {x["cage_code"]: x for x in d["facilities"]}
    assert d["summary"]["total_facilities"] == 6
    assert m["8K4N1"]["status"] == "fail" and m["7M9P2"]["status"] == "fail"
    assert m["6D2Q8"]["status"] == "warn" and m["5R7T4"]["status"] == "warn"
    assert m["4B3W9"]["status"] == "pass" and m["3C8V5"]["status"] == "pass"
    s = d["summary"]
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["8K4N1"]["facility_name"] == "Redstone Tactical Integration Annex (Huntsville, AL)"
    assert m["8K4N1"]["fcl_level"] == "ts_sci" and m["8K4N1"]["itpso_assigned"] == 0 and m["8K4N1"]["sf328_current"] == 0
    assert m["8K4N1"]["dcsa_sva_rating"] == "unsatisfactory" and m["8K4N1"]["open_sva_findings"] == 4
    assert m["8K4N1"]["days_since_self_inspection"] == 435 and m["8K4N1"]["cv_enrollment_pct"] == 82
    assert m["8K4N1"]["score"] == 0
    assert m["7M9P2"]["fso_assigned"] == 0 and m["7M9P2"]["foci_mitigation_type"] == "ssa"
    assert m["7M9P2"]["dcsa_sva_rating"] == "marginal" and m["7M9P2"]["dd254_flowdown_gaps"] == 3
    assert m["7M9P2"]["annual_briefing_pct"] == 84 and m["7M9P2"]["score"] == 25
    assert m["6D2Q8"]["open_sva_findings"] == 1 and m["6D2Q8"]["days_since_self_inspection"] == 385
    assert m["6D2Q8"]["cv_enrollment_pct"] == 96 and m["6D2Q8"]["score"] == 70
    assert m["5R7T4"]["foci_mitigation_type"] == "board_resolution" and m["5R7T4"]["dd254_flowdown_gaps"] == 2
    assert m["5R7T4"]["annual_briefing_pct"] == 95 and m["5R7T4"]["score"] == 85
    assert m["4B3W9"]["score"] == 100 and m["4B3W9"]["days_since_self_inspection"] == 45 and m["4B3W9"]["dcsa_sva_rating"] == "superior"
    assert m["3C8V5"]["score"] == 100 and m["3C8V5"]["days_since_self_inspection"] == 90 and m["3C8V5"]["dcsa_sva_rating"] == "commendable"
    assert s["ts_or_sci_count"] == 4
    assert s["missing_fso_count"] == 1 and s["missing_itpso_count"] == 1 and s["stale_sf328_count"] == 1
    assert s["unsatisfactory_or_marginal_sva_count"] == 2
    assert s["overdue_self_inspection_count"] == 2
    assert s["open_sva_findings_total"] == 5 and s["dd254_flowdown_gaps_total"] == 5
    assert s["avg_readiness_score"] == round(sum(x["score"] for x in d["facilities"]) / 6, 1)
    main_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    main_src = main_src[main_src.index("def main(argv=None):"):]
    assert "seed_1330_nispom_fcl_foci_demo(s, org, A)" in main_src
    assert main_src.index("seed_1280_ferpa_coppa_edtech_demo(s, org, A)") < main_src.index("seed_1330_nispom_fcl_foci_demo(s, org, A)")
    td.cleanup()


def test_scoring_rules(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _fac(c, "F-OK")
        _fac(c, "F-FSO", fso_assigned=0)
        _fac(c, "F-ITPSO", itpso_assigned=0)
        _fac(c, "F-SF328", sf328_current=0)
        _fac(c, "F-UNSAT", dcsa_sva_rating="unsatisfactory")
        _fac(c, "F-MARG", dcsa_sva_rating="marginal")
        _fac(c, "F-SVA3", open_sva_findings=3)
        _fac(c, "F-SVA2", open_sva_findings=2)
        _fac(c, "F-INSP-MISS", last_self_inspection_date=None)
        _fac(c, "F-INSP-OLD", last_self_inspection_date=_shift(-366))
        _fac(c, "F-INSP-OK", last_self_inspection_date=_shift(-365))
        _fac(c, "F-CV-LOW", cv_enrollment_pct=89)
        _fac(c, "F-CV-MID", cv_enrollment_pct=90)
        _fac(c, "F-DD3", dd254_flowdown_gaps=3)
        _fac(c, "F-DD1", dd254_flowdown_gaps=1)
        _fac(c, "F-BR-LOW", annual_briefing_pct=89)
        _fac(c, "F-BR-MID", annual_briefing_pct=99)
        _fac(c, "F-SCORE", dcsa_sva_rating="marginal", open_sva_findings=3, last_self_inspection_date=_shift(-400),
             cv_enrollment_pct=50)
    d = _get(TestClient(fastapi_app))
    ok = _one(d, "F-OK")
    assert ok["score"] == 100 and ok["status"] == "pass" and ok["findings"] == []
    x = _one(d, "F-FSO")
    assert _codes(d, "F-FSO") == {"fso_unassigned": "critical"} and x["score"] == 70 and x["status"] == "fail"
    assert "117.7(b)(2)" in x["findings"][0]["detail"]
    x = _one(d, "F-ITPSO")
    assert _codes(d, "F-ITPSO") == {"itpso_unassigned": "critical"} and x["score"] == 75 and x["status"] == "fail"
    x = _one(d, "F-SF328")
    assert _codes(d, "F-SF328") == {"sf328_stale_or_incomplete": "critical"} and x["score"] == 75 and x["status"] == "fail"
    x = _one(d, "F-UNSAT")
    assert _codes(d, "F-UNSAT") == {"dcsa_sva_unsatisfactory": "critical"} and x["score"] == 65 and x["status"] == "fail"
    x = _one(d, "F-MARG")
    assert _codes(d, "F-MARG") == {"dcsa_sva_marginal": "high"} and x["score"] == 80 and x["status"] == "warn"
    x = _one(d, "F-SVA3")
    assert _codes(d, "F-SVA3") == {"open_sva_findings": "high"} and x["score"] == 80 and x["status"] == "warn"
    x = _one(d, "F-SVA2")
    assert _codes(d, "F-SVA2") == {"open_sva_findings": "medium"} and x["score"] == 90 and x["status"] == "warn"
    assert _codes(d, "F-INSP-MISS") == {"annual_self_inspection_overdue": "high"}
    assert _one(d, "F-INSP-MISS")["days_since_self_inspection"] is None
    x = _one(d, "F-INSP-OLD")
    assert _codes(d, "F-INSP-OLD") == {"annual_self_inspection_overdue": "high"} and x["score"] == 85 and x["status"] == "warn"
    assert x["days_since_self_inspection"] == 366 and "117.7(h)(2)" in x["findings"][0]["detail"]
    assert _codes(d, "F-INSP-OK") == {} and _one(d, "F-INSP-OK")["days_since_self_inspection"] == 365
    x = _one(d, "F-CV-LOW")
    assert _codes(d, "F-CV-LOW") == {"cv_enrollment_below_90": "high"} and x["score"] == 85
    x = _one(d, "F-CV-MID")
    assert _codes(d, "F-CV-MID") == {"cv_enrollment_incomplete": "medium"} and x["score"] == 95 and x["status"] == "warn"
    x = _one(d, "F-DD3")
    assert _codes(d, "F-DD3") == {"dd254_flowdown_gaps": "high"} and x["score"] == 85 and x["status"] == "warn"
    x = _one(d, "F-DD1")
    assert _codes(d, "F-DD1") == {"dd254_flowdown_gaps": "medium"} and x["score"] == 90 and x["status"] == "warn"
    x = _one(d, "F-BR-LOW")
    assert _codes(d, "F-BR-LOW") == {"annual_briefing_below_90": "high"} and x["score"] == 90
    x = _one(d, "F-BR-MID")
    assert _codes(d, "F-BR-MID") == {"annual_briefing_incomplete": "medium"} and x["score"] == 95
    x = _one(d, "F-SCORE")
    assert x["score"] == 30 and x["status"] == "fail" and x["critical_findings"] == 0
    for p in d["facilities"]:
        assert p["score"] == max(0, 100 - sum(f["penalty"] for f in p["findings"]))
        assert 0 <= p["score"] <= 100


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    _seed_demo_rows()[2].cleanup()
    client = TestClient(fastapi_app)
    d = _get(client, fcl_level="TS-SCI")
    assert d["filters"]["fcl_level"] == "ts_sci"
    assert sorted(x["cage_code"] for x in d["facilities"]) == ["4B3W9", "8K4N1"]
    d = _get(client, fcl_level="top secret")
    assert sorted(x["cage_code"] for x in d["facilities"]) == ["6D2Q8", "7M9P2"]
    d = _get(client, fcl_level="secret")
    assert sorted(x["cage_code"] for x in d["facilities"]) == ["3C8V5", "5R7T4"]
    d = _get(client, fcl_level="confidential")
    assert d["facilities"] == [] and d["summary"]["avg_readiness_score"] == 100.0
    for st, cages in (("FAIL", ["7M9P2", "8K4N1"]), ("warn", ["5R7T4", "6D2Q8"]), ("pass", ["3C8V5", "4B3W9"])):
        d = _get(client, status=st)
        assert sorted(x["cage_code"] for x in d["facilities"]) == cages
    d = _get(client, dcsa_sva_rating="Marginal")
    assert d["filters"]["dcsa_sva_rating"] == "marginal"
    assert [x["cage_code"] for x in d["facilities"]] == ["7M9P2"]
    d = _get(client, dcsa_sva_rating="satisfactory")
    assert sorted(x["cage_code"] for x in d["facilities"]) == ["5R7T4", "6D2Q8"]
    d = _get(client, foci_mitigation_type="SSA")
    assert d["filters"]["foci_mitigation_type"] == "ssa"
    assert [x["cage_code"] for x in d["facilities"]] == ["7M9P2"]
    d = _get(client, foci_mitigation_type="board-resolution")
    assert [x["cage_code"] for x in d["facilities"]] == ["5R7T4"]
    d = _get(client, foci_mitigation_type="none")
    assert d["summary"]["total_facilities"] == 4
    d = _get(client, sf328_current="false")
    assert d["filters"]["sf328_current"] is False
    assert [x["cage_code"] for x in d["facilities"]] == ["8K4N1"]
    d = _get(client, sf328_current="true")
    assert d["summary"]["total_facilities"] == 5
    d = _get(client, q="8k4n1")
    assert [x["cage_code"] for x in d["facilities"]] == ["8K4N1"]
    d = _get(client, q="PACIFIC NAVAL")
    assert [x["cage_code"] for x in d["facilities"]] == ["6D2Q8"]
    d = _get(client, q="lonestar defense cloud security")
    assert [x["cage_code"] for x in d["facilities"]] == ["3C8V5"]
    d = _get(client, q="dayton")
    assert [x["cage_code"] for x in d["facilities"]] == ["5R7T4"]
    d = _get(client, fcl_level="bogus", status="bogus", dcsa_sva_rating="bogus", foci_mitigation_type="bogus", sf328_current="maybe")
    assert d["summary"]["total_facilities"] == 6
    d = _get(client, fcl_level="secret", status="pass")
    assert [x["cage_code"] for x in d["facilities"]] == ["3C8V5"]


def test_markdown_rendering(monkeypatch):
    _auth(monkeypatch)
    _seed_demo_rows()[2].cleanup()
    client = TestClient(fastapi_app)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    assert "nispom-fcl-foci-insider-audit.md" in r.headers.get("content-disposition", "")
    body = r.text
    assert body.startswith("# NISPOM (32 CFR Part 117)")
    for cage in SEED_CAGES:
        assert cage in body
    assert "| CAGE | Facility |" in body
    assert "itpso_unassigned" in body and "fso_unassigned" in body and "sf328_stale_or_incomplete" in body
    assert "dcsa_sva_unsatisfactory" in body and "annual_self_inspection_overdue" in body and "dd254_flowdown_gaps" in body
    for cid in CROSSWALK:
        assert cid in body
    assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "status": "pass"})
    assert "4B3W9" in r.text and "8K4N1" not in r.text
    r = client.get(URL, params={"format": "markdown", "status": "pass"})
    assert r.headers["content-type"].startswith("text/markdown")


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def test_table_recreation_after_drop(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _fac(c, "F-01")
        c.execute("DROP TABLE k_nispom_fcl_foci_facilities")
    d = _get(TestClient(fastapi_app))
    assert d["summary"]["total_facilities"] == 0
    kcontracts.ensure_nispom_fcl_foci_table()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_nispom_fcl_foci_facilities)").fetchall()}
    assert cols == set(COLUMNS)


def test_existing_physical_nispom_table_untouched():
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_nispom_fcl_facilities)").fetchall()}
    if cols:
        assert "facility_code" in cols and "foci_mitigation_type" not in cols


def test_registered_in_apispec_and_sources_scrubbed():
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert key in apispec.SINGLE_OBJECTS
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index("NISPOM_FOCI_SCHEMA = "):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1330_nispom_fcl_foci_demo"):seed_src.index("def main(argv=None):")]
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines() if "contracts/nispom-fcl-foci-insider-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = (ROOT / "tests/test_v1330_nispom_fcl_foci_insider_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
    assert "nispom-fcl-foci-insider-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "nispom-fcl-foci-insider-audit" in (ROOT / "docs/api/README.md").read_text()
