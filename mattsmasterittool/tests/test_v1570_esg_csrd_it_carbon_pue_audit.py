"""Tests for v15.70 ESG / EU CSRD (ESRS E1) / ISSB IFRS S2 IT Data-Center Scope 1-2-3 Carbon, PUE & R2v3 E-Waste Disclosure Auditor."""
import datetime as dt
import importlib.util
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1570_esg_csrd_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/esg-csrd-it-carbon-pue-audit"
TABLE = "k_esg_csrd_it_facilities"
BANNED = "c" + "ov"
COLUMNS = (
    "id", "org_id", "facility_code", "facility_name", "facility_type", "reporting_framework",
    "annual_pue", "renewable_energy_pct", "scope1_2_tco2e", "scope3_it_supply_tracked",
    "ewaste_r2v3_certified", "limited_assurance_date", "water_wue_reported",
    "owner_name", "notes", "created_at",
)
SUMMARY_KEYS = (
    "total_facilities", "pass_count", "warn_count", "fail_count", "total_scope1_2_tco2e",
    "avg_pue", "avg_renewable_pct", "pue_breach_count", "scope3_gap_count", "ewaste_gap_count",
    "assurance_overdue_count", "wue_gap_count", "avg_esg_score",
)
CROSSWALK = [
    "EU-CSRD-ESRS-E1", "ISSB-IFRS-S2", "GHG-Protocol-Scope123", "ISO-30134-2-PUE", "SERI-R2v3-ITAD",
]
SEED_CODES = ["ESG-01", "ESG-02", "ESG-03", "ESG-04", "ESG-05", "ESG-06"]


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
    kcontracts.ensure_esg_csrd_it_carbon_table()
    c.execute("DELETE FROM k_esg_csrd_it_facilities")


def _fac(c, code, name="Generic IT Facility", **kw):
    row = dict(
        org_id=1, facility_code=code, facility_name=name, facility_type="on_prem_dc",
        reporting_framework="EU-CSRD-ESRS-E1", annual_pue=1.20, renewable_energy_pct=90.0,
        scope1_2_tco2e=500.0, scope3_it_supply_tracked=1, ewaste_r2v3_certified=1,
        limited_assurance_date=_shift(-30), water_wue_reported=1,
        owner_name="Example ESG Owner", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_esg_csrd_it_facilities(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["facilities"] if p["facility_code"] == code)


def _codes(d, code):
    return {f["code"]: f["severity"] for f in _one(d, code)["findings"]}


def _penalties(d, code):
    return {f["code"]: f["penalty"] for f in _one(d, code)["findings"]}


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1570", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows():
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    mod.seed_1570_esg_csrd_it_carbon_demo(s, 1, {})
    mod.seed_1570_esg_csrd_it_carbon_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_esg_csrd_it_facilities ORDER BY facility_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_esg_csrd_it_facilities(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td


def test_migration_creates_table_and_schema_is_static():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(ESG_CSRD_IT_CARBON_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.ESG_CSRD_IT_CARBON_SCHEMA)
    scratch.executescript(kcontracts.ESG_CSRD_IT_CARBON_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_esg_csrd_it_facilities)").fetchall()]
    scratch.execute("INSERT INTO k_esg_csrd_it_facilities(org_id, facility_code, facility_name) VALUES(1, 'ESG-X', 'A')")
    scratch.execute("INSERT INTO k_esg_csrd_it_facilities(org_id, facility_code, facility_name) VALUES(2, 'ESG-X', 'B')")
    dup = False
    try:
        scratch.execute("INSERT INTO k_esg_csrd_it_facilities(org_id, facility_code, facility_name) VALUES(1, 'ESG-X', 'C')")
    except sqlite3.IntegrityError:
        dup = True
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    block = src[src.index("ESG_CSRD_IT_CARBON_SCHEMA = "):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block
    assert "{TABLE" not in block


def test_empty_org(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_esg_csrd_it_facilities")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_facilities"] == 0 and s["avg_esg_score"] == 100.0
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k != "avg_esg_score")
    assert d["facilities"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_esg_csrd_it_facilities)").fetchall()}
    assert cols == set(COLUMNS)


def test_seeded_demo_six_facilities(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    assert [r["facility_code"] for r in rows] == SEED_CODES
    assert all(not str(r["facility_code"]).startswith("RS-") for r in rows)
    d = _get(TestClient(fastapi_app))
    m = {x["facility_code"]: x for x in d["facilities"]}
    assert d["summary"]["total_facilities"] == 6
    assert m["ESG-01"]["status"] == "fail" and m["ESG-02"]["status"] == "fail"
    assert m["ESG-03"]["status"] == "warn" and m["ESG-04"]["status"] == "warn"
    assert m["ESG-05"]["status"] == "pass" and m["ESG-06"]["status"] == "pass"
    s = d["summary"]
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)

    f1 = m["ESG-01"]
    assert f1["facility_name"] == "Legacy Midwest Mainframe Vault"
    assert f1["facility_type"] == "on_prem_dc" and f1["reporting_framework"] == "EU-CSRD-ESRS-E1"
    assert f1["annual_pue"] == 1.92 and f1["renewable_energy_pct"] == 18.0 and f1["scope1_2_tco2e"] == 4850.0
    assert f1["days_since_assurance"] == 520 and f1["score"] == 0
    assert _codes(d, "ESG-01") == {
        "esg_pue_exceeds_1_70": "critical",
        "esg_scope3_it_supply_untracked": "critical",
        "esg_ewaste_r2v3_not_certified": "critical",
        "esg_limited_assurance_missing_or_overdue": "high",
        "esg_renewable_energy_below_50_pct": "high",
        "esg_water_wue_not_reported": "medium",
    }
    assert _penalties(d, "ESG-01") == {
        "esg_pue_exceeds_1_70": 30,
        "esg_scope3_it_supply_untracked": 25,
        "esg_ewaste_r2v3_not_certified": 25,
        "esg_limited_assurance_missing_or_overdue": 20,
        "esg_renewable_energy_below_50_pct": 15,
        "esg_water_wue_not_reported": 10,
    }
    f2 = m["ESG-02"]
    assert f2["facility_name"] == "Harbor Regional Edge Hub"
    assert f2["facility_type"] == "edge_campus" and f2["reporting_framework"] == "ISSB-IFRS-S2"
    assert f2["days_since_assurance"] == 160 and f2["score"] == 45 and f2["status"] == "fail"
    assert _penalties(d, "ESG-02") == {
        "esg_pue_exceeds_1_40_target": 15,
        "esg_scope3_it_supply_untracked": 25,
        "esg_renewable_energy_below_50_pct": 15,
    }
    f3 = m["ESG-03"]
    assert f3["facility_name"] == "Crestline Tier-3 Colocation East"
    assert f3["facility_type"] == "colocation" and f3["reporting_framework"] == "EU-CSRD-ESRS-E1"
    assert f3["days_since_assurance"] == 415 and f3["score"] == 65
    assert _penalties(d, "ESG-03") == {
        "esg_pue_exceeds_1_40_target": 15,
        "esg_limited_assurance_missing_or_overdue": 20,
    }
    f4 = m["ESG-04"]
    assert f4["facility_name"] == "Summit Federal Cloud Footprint"
    assert f4["facility_type"] == "cloud_region" and f4["reporting_framework"] == "GSA-FAR-Green"
    assert f4["days_since_assurance"] == 90 and f4["score"] == 75
    assert _codes(d, "ESG-04") == {
        "esg_renewable_energy_below_50_pct": "high",
        "esg_water_wue_not_reported": "medium",
    }
    for code, pue, ren, days in (("ESG-05", 1.16, 98.0, 60), ("ESG-06", 1.22, 94.0, 45)):
        x = m[code]
        assert x["score"] == 100 and x["findings"] == [] and x["status"] == "pass"
        assert x["annual_pue"] == pue and x["renewable_energy_pct"] == ren and x["days_since_assurance"] == days
    assert m["ESG-05"]["facility_name"] == "Pacific Hydro Hyperscale Pod"
    assert m["ESG-05"]["facility_type"] == "cloud_region" and m["ESG-05"]["reporting_framework"] == "EU-CSRD-ESRS-E1"
    assert m["ESG-06"]["facility_name"] == "Nordic Wind Primary Colo"
    assert m["ESG-06"]["facility_type"] == "colocation" and m["ESG-06"]["reporting_framework"] == "GHG-Protocol-Corp"

    assert s["total_scope1_2_tco2e"] == 11020.0
    assert s["avg_pue"] == round((1.92 + 1.48 + 1.54 + 1.24 + 1.16 + 1.22) / 6, 2)
    assert s["avg_renewable_pct"] == 60.5
    assert s["pue_breach_count"] == 3
    assert s["scope3_gap_count"] == 2
    assert s["ewaste_gap_count"] == 1
    assert s["assurance_overdue_count"] == 2
    assert s["wue_gap_count"] == 2
    assert s["avg_esg_score"] == round((0 + 45 + 65 + 75 + 100 + 100) / 6, 1)


def test_all_six_filters(monkeypatch):
    _auth(monkeypatch)
    _seed_demo_rows()
    client = TestClient(fastapi_app)
    d = _get(client, facility_type="CLOUD_REGION")
    assert d["filters"]["facility_type"] == "cloud_region"
    assert [x["facility_code"] for x in d["facilities"]] == ["ESG-04", "ESG-05"]
    d = _get(client, facility_type="colocation")
    assert [x["facility_code"] for x in d["facilities"]] == ["ESG-03", "ESG-06"]
    d = _get(client, facility_type="edge_campus")
    assert [x["facility_code"] for x in d["facilities"]] == ["ESG-02"]
    d = _get(client, reporting_framework="eu-csrd-esrs-e1")
    assert d["filters"]["reporting_framework"] == "EU-CSRD-ESRS-E1"
    assert [x["facility_code"] for x in d["facilities"]] == ["ESG-01", "ESG-03", "ESG-05"]
    d = _get(client, reporting_framework="GHG-Protocol-Corp")
    assert [x["facility_code"] for x in d["facilities"]] == ["ESG-06"]
    for st, codes in (("FAIL", ["ESG-01", "ESG-02"]), ("warn", ["ESG-03", "ESG-04"]), ("pass", ["ESG-05", "ESG-06"])):
        d = _get(client, status=st)
        assert sorted(x["facility_code"] for x in d["facilities"]) == codes
    d = _get(client, scope3_it_supply_tracked="true")
    assert d["filters"]["scope3_it_supply_tracked"] is True
    assert sorted(x["facility_code"] for x in d["facilities"]) == ["ESG-03", "ESG-04", "ESG-05", "ESG-06"]
    d = _get(client, scope3_it_supply_tracked="false")
    assert sorted(x["facility_code"] for x in d["facilities"]) == ["ESG-01", "ESG-02"]
    d = _get(client, ewaste_r2v3_certified="true")
    assert d["filters"]["ewaste_r2v3_certified"] is True
    assert sorted(x["facility_code"] for x in d["facilities"]) == ["ESG-02", "ESG-03", "ESG-04", "ESG-05", "ESG-06"]
    d = _get(client, ewaste_r2v3_certified="false")
    assert [x["facility_code"] for x in d["facilities"]] == ["ESG-01"]
    d = _get(client, q="harbor")
    assert [x["facility_code"] for x in d["facilities"]] == ["ESG-02"]
    d = _get(client, q="SUMMIT FEDERAL CLOUD SUSTAINABILITY")
    assert [x["facility_code"] for x in d["facilities"]] == ["ESG-04"]
    d = _get(client, q="esg-0")
    assert d["summary"]["total_facilities"] == 6
    d = _get(client, q="issb-ifrs")
    assert [x["facility_code"] for x in d["facilities"]] == ["ESG-02"]
    d = _get(client, q="nordic wind colocation owner")
    assert [x["facility_code"] for x in d["facilities"]] == ["ESG-06"]
    d = _get(client, facility_type="bogus", status="bogus", reporting_framework="bogus", scope3_it_supply_tracked="maybe")
    assert d["summary"]["total_facilities"] == 6
    d = _get(client, status="fail", scope3_it_supply_tracked="false", ewaste_r2v3_certified="false")
    assert [x["facility_code"] for x in d["facilities"]] == ["ESG-01"]


def test_markdown_rendering(monkeypatch):
    _auth(monkeypatch)
    _seed_demo_rows()
    client = TestClient(fastapi_app)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    assert "esg-csrd-it-carbon-pue-audit.md" in r.headers.get("content-disposition", "")
    body = r.text
    assert body.startswith("# ESG / EU CSRD (ESRS E1)")
    for code in SEED_CODES:
        assert code in body
    assert "## Summary" in body and "## Facilities" in body and "## Findings" in body and "## Crosswalk" in body
    assert "esg_scope3_it_supply_untracked" in body
    assert "[MEDIUM] ESG-04 esg_water_wue_not_reported" in body
    assert "[CRITICAL] ESG-01 esg_pue_exceeds_1_70" in body
    for cid in CROSSWALK:
        assert f"- {cid}" in body
    assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "status": "pass"})
    assert "ESG-05" in r.text and "ESG-01" not in r.text
    with conn() as c:
        _reset(c)
    r = client.get(URL, params={"format": "markdown"})
    assert r.status_code == 200 and "No findings." in r.text


def test_pue_scope3_and_ewaste_rules(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _fac(c, "T-P140", annual_pue=1.40)
        _fac(c, "T-P141", annual_pue=1.41)
        _fac(c, "T-P170", annual_pue=1.70)
        _fac(c, "T-P171", annual_pue=1.71)
        _fac(c, "T-S3", scope3_it_supply_tracked=0)
        _fac(c, "T-EW", ewaste_r2v3_certified=0)
    d = _get(TestClient(fastapi_app))
    assert _one(d, "T-P140")["findings"] == [] and _one(d, "T-P140")["status"] == "pass"
    assert _one(d, "T-P140")["pue_breach"] is False
    assert _penalties(d, "T-P141") == {"esg_pue_exceeds_1_40_target": 15}
    assert _codes(d, "T-P141") == {"esg_pue_exceeds_1_40_target": "high"}
    assert _one(d, "T-P141")["score"] == 85 and _one(d, "T-P141")["status"] == "warn"
    assert _penalties(d, "T-P170") == {"esg_pue_exceeds_1_40_target": 15}
    assert _one(d, "T-P170")["status"] == "warn"
    assert _codes(d, "T-P171") == {"esg_pue_exceeds_1_70": "critical"}
    assert _penalties(d, "T-P171") == {"esg_pue_exceeds_1_70": 30}
    assert _one(d, "T-P171")["score"] == 70 and _one(d, "T-P171")["status"] == "fail"
    assert "exceeds 1.70 efficiency threshold" in _one(d, "T-P171")["findings"][0]["detail"]
    assert _codes(d, "T-S3") == {"esg_scope3_it_supply_untracked": "critical"}
    assert _one(d, "T-S3")["score"] == 75 and _one(d, "T-S3")["status"] == "fail"
    assert _codes(d, "T-EW") == {"esg_ewaste_r2v3_not_certified": "critical"}
    assert _one(d, "T-EW")["score"] == 75 and _one(d, "T-EW")["status"] == "fail"
    assert d["summary"]["pue_breach_count"] == 3
    assert d["summary"]["scope3_gap_count"] == 1
    assert d["summary"]["ewaste_gap_count"] == 1


def test_assurance_renewable_and_wue_rules(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _fac(c, "T-A365", limited_assurance_date=_shift(-365))
        _fac(c, "T-A366", limited_assurance_date=_shift(-366))
        _fac(c, "T-AMISS", limited_assurance_date=None)
        _fac(c, "T-R50", renewable_energy_pct=50.0)
        _fac(c, "T-R499", renewable_energy_pct=49.9)
        _fac(c, "T-WUE", water_wue_reported=0)
        _fac(c, "T-LOW", renewable_energy_pct=40.0, water_wue_reported=0, limited_assurance_date=_shift(-400))
    d = _get(TestClient(fastapi_app))
    a365 = _one(d, "T-A365")
    assert a365["days_since_assurance"] == 365 and a365["findings"] == [] and a365["status"] == "pass"
    assert a365["assurance_overdue"] is False
    assert _codes(d, "T-A366") == {"esg_limited_assurance_missing_or_overdue": "high"}
    assert _one(d, "T-A366")["days_since_assurance"] == 366 and _one(d, "T-A366")["score"] == 80
    assert _one(d, "T-A366")["status"] == "warn"
    miss = _one(d, "T-AMISS")
    assert miss["days_since_assurance"] is None and miss["limited_assurance_date"] is None
    assert _penalties(d, "T-AMISS") == {"esg_limited_assurance_missing_or_overdue": 20}
    assert miss["status"] == "warn" and miss["assurance_overdue"] is True
    assert _one(d, "T-R50")["findings"] == [] and _one(d, "T-R50")["status"] == "pass"
    assert _codes(d, "T-R499") == {"esg_renewable_energy_below_50_pct": "high"}
    assert _one(d, "T-R499")["score"] == 85 and _one(d, "T-R499")["status"] == "warn"
    assert _codes(d, "T-WUE") == {"esg_water_wue_not_reported": "medium"}
    assert _penalties(d, "T-WUE") == {"esg_water_wue_not_reported": 10}
    assert _one(d, "T-WUE")["score"] == 90 and _one(d, "T-WUE")["status"] == "warn"
    low = _one(d, "T-LOW")
    assert low["score"] == 55 and low["status"] == "fail"
    assert low["critical_findings"] == 0 and low["high_findings"] == 2 and low["medium_findings"] == 1
    assert d["summary"]["assurance_overdue_count"] == 3
    assert d["summary"]["wue_gap_count"] == 2


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def test_table_recreation_after_drop(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _fac(c, "E-01")
        c.execute("DROP TABLE k_esg_csrd_it_facilities")
    d = _get(TestClient(fastapi_app))
    assert d["summary"]["total_facilities"] == 0
    kcontracts.ensure_esg_csrd_it_carbon_table()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_esg_csrd_it_facilities)").fetchall()}
    assert cols == set(COLUMNS)


def test_crosswalk_ids_and_registered_in_apispec_and_sources_scrubbed(monkeypatch):
    _auth(monkeypatch)
    d = _get(TestClient(fastapi_app))
    assert d["crosswalk_ids"] == CROSSWALK
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert apispec.PUBLIC[key]["kind"] == "object"
    assert key in apispec.SINGLE_OBJECTS
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index("ESG_CSRD_IT_CARBON_SCHEMA = "):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1570_esg_csrd_it_carbon_demo"):seed_src.index("def main(argv=None):")]
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines() if "contracts/esg-csrd-it-carbon-pue-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = (ROOT / "tests/test_v1570_esg_csrd_it_carbon_pue_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
    assert "esg-csrd-it-carbon-pue-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "esg-csrd-it-carbon-pue-audit" in (ROOT / "docs/api/README.md").read_text()
