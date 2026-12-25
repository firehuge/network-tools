"""Tests for v16.30 Physical Facility Security, SCIF / Classified-Area Access, Visitor-Escort & CCTV Retention Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1630_physical_pe_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/physical-facility-scif-pe-audit"
TABLE = "k_physical_facility_pe_sites"
BANNED = "c" + "ov"
MARKER = "# ---------------- v16.30 physical facility"
COLUMNS = (
    "id", "org_id", "site_code", "site_name", "facility_class", "badge_mfa_server_room",
    "cctv_retention_days", "visitor_escort_log_verified", "badge_recert_date", "env_fire_hvac_monitored",
    "tailgate_pentest_date", "open_tailgate_findings", "facility_officer", "notes", "created_at",
)
SUMMARY_KEYS = (
    "total_sites", "pass_count", "warn_count", "fail_count", "tailgate_sites_count", "total_tailgate_findings",
    "badge_mfa_gap_count", "cctv_gap_count", "visitor_log_gap_count", "badge_recert_overdue_count",
    "env_monitor_gap_count", "pentest_overdue_count", "avg_pe_score",
)
CROSSWALK = [
    "NIST-SP-800-53-PE-2-PE-3-PE-6", "ICD-705-SCIF-Physical", "NISPOM-32-CFR-117-Physical",
    "PCI-DSS-v4-Req-9", "ISO-27001-A7-Physical",
]
SEED_CODES = ["PHY-01", "PHY-02", "PHY-03", "PHY-04", "PHY-05", "PHY-06"]


def _auth(monkeypatch):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": 1, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _ago(n):
    return (dt.date.today() - dt.timedelta(days=n)).isoformat()


def _reset(c):
    kcontracts.ensure_physical_facility_pe_sites_table()
    c.execute("DELETE FROM k_physical_facility_pe_sites")


def _site(c, code, name="Generic Facility Site", **kw):
    row = dict(
        org_id=1, site_code=code, site_name=name, facility_class="hq_office",
        badge_mfa_server_room=1, cctv_retention_days=120, visitor_escort_log_verified=1,
        badge_recert_date=_ago(20), env_fire_hvac_monitored=1, tailgate_pentest_date=_ago(60),
        open_tailgate_findings=0, facility_officer="Example Facility Officer", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_physical_facility_pe_sites(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["sites"] if p["site_code"] == code)


def _codes(d, code):
    return {f["code"]: f["severity"] for f in _one(d, code)["findings"]}


def _penalties(d, code):
    return {f["code"]: f["penalty"] for f in _one(d, code)["findings"]}


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1630", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows():
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    mod.seed_1630_physical_facility_pe_demo(s, 1, {})
    mod.seed_1630_physical_facility_pe_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute(
        "SELECT * FROM k_physical_facility_pe_sites ORDER BY site_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_physical_facility_pe_sites(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td


def test_table_created_in_migrate_idempotently_and_static_sql():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(PHYSICAL_FACILITY_PE_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.PHYSICAL_FACILITY_PE_SCHEMA)
    scratch.executescript(kcontracts.PHYSICAL_FACILITY_PE_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_physical_facility_pe_sites)").fetchall()]
    scratch.execute("INSERT INTO k_physical_facility_pe_sites(org_id, site_code, site_name) VALUES(1, 'U-1', 'Unique One')")
    scratch.execute("INSERT INTO k_physical_facility_pe_sites(org_id, site_code, site_name) VALUES(2, 'U-1', 'Other Org')")
    try:
        scratch.execute("INSERT INTO k_physical_facility_pe_sites(org_id, site_code, site_name) VALUES(1, 'U-1', 'Unique Two')")
        dup = False
    except sqlite3.IntegrityError:
        dup = True
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    block = src[src.index(MARKER):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block and 'f"ALTER' not in block
    assert "{TABLE" not in block and "{table" not in block


def test_empty_org(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_physical_facility_pe_sites_table()
        c.execute("DROP TABLE IF EXISTS k_physical_facility_pe_sites")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_sites"] == 0 and s["avg_pe_score"] == 100.0
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k != "avg_pe_score")
    assert d["sites"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_physical_facility_pe_sites)").fetchall()}
    assert cols == set(COLUMNS)
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "No findings." in r.text and "Sites audited: 0" in r.text
    d = _get(TestClient(fastapi_app), status="bogus", facility_class="bogus", badge_mfa_server_room="maybe")
    assert d["filters"] == {"facility_class": None, "status": None, "badge_mfa_server_room": None,
                            "visitor_escort_log_verified": None, "has_open_tailgate_findings": None, "q": None}
    assert d["summary"]["total_sites"] == 0


def test_seeded_demo_six_sites(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        assert [r["site_code"] for r in rows] == SEED_CODES
        assert len(rows) == 6
        assert all(not str(r["site_code"]).startswith("RS-") for r in rows)
        main_src = inspect.getsource(mod.main)
        assert "seed_1630_physical_facility_pe_demo(s, org, A)" in main_src
        assert main_src.index("seed_1620_iam_jml_access_review_demo(s, org, A)") < main_src.index("seed_1630_physical_facility_pe_demo(s, org, A)")
    d = _get(TestClient(fastapi_app))
    m = {x["site_code"]: x for x in d["sites"]}
    s = d["summary"]
    assert s["total_sites"] == 6
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["PHY-01"]["status"] == "fail" and m["PHY-02"]["status"] == "fail"
    assert m["PHY-03"]["status"] == "warn" and m["PHY-04"]["status"] == "warn"
    assert m["PHY-05"]["status"] == "pass" and m["PHY-06"]["status"] == "pass"

    e1 = m["PHY-01"]
    assert e1["site_name"] == "Midwest Legacy Server Annex" and e1["facility_class"] == "data_center"
    assert e1["badge_mfa_server_room"] == 0 and e1["cctv_retention_days"] == 14
    assert e1["days_since_badge_recert"] == 140 and e1["days_since_tailgate_pentest"] == 450
    assert e1["open_tailgate_findings"] == 2 and e1["score"] == 0
    assert _codes(d, "PHY-01") == {
        "physical_open_tailgate_findings": "critical",
        "physical_badge_mfa_server_room_missing": "critical",
        "physical_cctv_retention_below_30d": "critical",
        "physical_visitor_escort_log_unverified": "high",
        "physical_badge_recert_overdue_90d": "high",
        "physical_env_fire_hvac_unmonitored": "high",
        "physical_tailgate_pentest_overdue_365d": "medium",
    }
    assert _penalties(d, "PHY-01") == {
        "physical_open_tailgate_findings": 35,
        "physical_badge_mfa_server_room_missing": 30,
        "physical_cctv_retention_below_30d": 30,
        "physical_visitor_escort_log_unverified": 20,
        "physical_badge_recert_overdue_90d": 20,
        "physical_env_fire_hvac_unmonitored": 15,
        "physical_tailgate_pentest_overdue_365d": 10,
    }

    e2 = m["PHY-02"]
    assert e2["site_name"] == "Regional Assembly Plant OT" and e2["facility_class"] == "manufacturing_ot"
    assert e2["open_tailgate_findings"] == 1 and e2["cctv_retention_days"] == 95
    assert e2["score"] == 35
    assert _codes(d, "PHY-02") == {
        "physical_open_tailgate_findings": "critical",
        "physical_badge_mfa_server_room_missing": "critical",
    }

    e3 = m["PHY-03"]
    assert e3["site_name"] == "Downtown Corporate HQ" and e3["facility_class"] == "hq_office"
    assert e3["cctv_retention_days"] == 60 and e3["days_since_badge_recert"] == 110 and e3["score"] == 65
    assert _codes(d, "PHY-03") == {
        "physical_cctv_retention_below_90d": "high",
        "physical_badge_recert_overdue_90d": "high",
    }

    e4 = m["PHY-04"]
    assert e4["site_name"] == "West Satellite Engineering Office" and e4["facility_class"] == "branch_office"
    assert e4["visitor_escort_log_verified"] == 0 and e4["days_since_tailgate_pentest"] == 400 and e4["score"] == 70
    assert _codes(d, "PHY-04") == {
        "physical_visitor_escort_log_unverified": "high",
        "physical_tailgate_pentest_overdue_365d": "medium",
    }

    for code, cctv, recert, pentest in (("PHY-05", 180, 20, 90), ("PHY-06", 120, 30, 75)):
        assert m[code]["score"] == 100 and m[code]["findings"] == []
        assert m[code]["cctv_retention_days"] == cctv
        assert m[code]["days_since_badge_recert"] == recert and m[code]["days_since_tailgate_pentest"] == pentest
    assert m["PHY-05"]["site_name"] == "Defense Program SCIF Vault-A" and m["PHY-05"]["facility_class"] == "scif_classified"
    assert m["PHY-06"]["site_name"] == "Primary Tier-4 Production DC" and m["PHY-06"]["facility_class"] == "data_center"

    assert s["tailgate_sites_count"] == 2 and s["total_tailgate_findings"] == 3
    assert s["badge_mfa_gap_count"] == 2
    assert s["cctv_gap_count"] == 2
    assert s["visitor_log_gap_count"] == 2
    assert s["badge_recert_overdue_count"] == 2
    assert s["env_monitor_gap_count"] == 1
    assert s["pentest_overdue_count"] == 2
    assert s["avg_pe_score"] == round((0 + 35 + 65 + 70 + 100 + 100) / 6, 1)


def test_filters(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    td.cleanup()
    client = TestClient(fastapi_app)

    def codes(**params):
        return sorted(x["site_code"] for x in _get(client, **params)["sites"])

    assert codes(facility_class="data_center") == ["PHY-01", "PHY-06"]
    assert codes(facility_class="manufacturing_ot") == ["PHY-02"]
    assert codes(facility_class="hq_office") == ["PHY-03"]
    assert codes(facility_class="branch_office") == ["PHY-04"]
    assert codes(facility_class="scif_classified") == ["PHY-05"]
    assert codes(facility_class="warehouse") == SEED_CODES
    assert codes(status="fail") == ["PHY-01", "PHY-02"]
    assert codes(status="warn") == ["PHY-03", "PHY-04"]
    assert codes(status="pass") == ["PHY-05", "PHY-06"]
    assert codes(badge_mfa_server_room="false") == ["PHY-01", "PHY-02"]
    assert codes(badge_mfa_server_room="true") == ["PHY-03", "PHY-04", "PHY-05", "PHY-06"]
    assert codes(visitor_escort_log_verified="false") == ["PHY-01", "PHY-04"]
    assert codes(visitor_escort_log_verified="true") == ["PHY-02", "PHY-03", "PHY-05", "PHY-06"]
    assert codes(has_open_tailgate_findings="true") == ["PHY-01", "PHY-02"]
    assert codes(has_open_tailgate_findings="false") == ["PHY-03", "PHY-04", "PHY-05", "PHY-06"]
    assert codes(q="downtown") == ["PHY-03"]
    assert codes(q="SCIF") == ["PHY-05"]
    assert codes(q="plant security manager") == ["PHY-02"]
    assert codes(q="phy-0") == SEED_CODES
    d = _get(client, status="fail", badge_mfa_server_room="false")
    assert d["filters"]["status"] == "fail" and d["filters"]["badge_mfa_server_room"] is False
    assert d["summary"]["total_sites"] == 2


def test_markdown_rendering(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    td.cleanup()
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# Physical Facility Security, SCIF / Classified-Area Access, Visitor-Escort & CCTV Retention Audit")
    for code in SEED_CODES:
        assert "| " + code + " |" in body
    assert "physical_open_tailgate_findings" in body
    assert "physical_badge_mfa_server_room_missing" in body
    assert "physical_cctv_retention_below_30d" in body
    for cid in CROSSWALK:
        assert "- " + cid in body


def test_scoring_rules_and_boundaries(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _site(c, "R-TAIL", open_tailgate_findings=3)
        _site(c, "R-MFA", badge_mfa_server_room=0)
        _site(c, "R-CCTV29", cctv_retention_days=29)
        _site(c, "R-CCTV30", cctv_retention_days=30)
        _site(c, "R-CCTV89", cctv_retention_days=89)
        _site(c, "R-CCTV90", cctv_retention_days=90)
        _site(c, "R-VIS", visitor_escort_log_verified=0)
        _site(c, "R-REC90", badge_recert_date=_ago(90))
        _site(c, "R-REC91", badge_recert_date=_ago(91))
        _site(c, "R-REC-MISS", badge_recert_date=None)
        _site(c, "R-REC-BAD", badge_recert_date="not-a-date")
        _site(c, "R-ENV", env_fire_hvac_monitored=0)
        _site(c, "R-PT365", tailgate_pentest_date=_ago(365))
        _site(c, "R-PT366", tailgate_pentest_date=_ago(366))
        _site(c, "R-PT-MISS", tailgate_pentest_date=None)
        _site(c, "R-LOW", visitor_escort_log_verified=0, env_fire_hvac_monitored=0, tailgate_pentest_date=_ago(400))
        _site(c, "R-CLEAN")
    d = _get(TestClient(fastapi_app))

    t = _one(d, "R-TAIL")
    assert _penalties(d, "R-TAIL") == {"physical_open_tailgate_findings": 35}
    assert t["score"] == 65 and t["status"] == "fail" and t["has_open_tailgate_findings"] is True
    assert t["open_tailgate_findings"] == 3

    assert _codes(d, "R-MFA") == {"physical_badge_mfa_server_room_missing": "critical"}
    assert _one(d, "R-MFA")["score"] == 70 and _one(d, "R-MFA")["status"] == "fail"

    assert _codes(d, "R-CCTV29") == {"physical_cctv_retention_below_30d": "critical"}
    assert _one(d, "R-CCTV29")["score"] == 70 and _one(d, "R-CCTV29")["status"] == "fail"
    for code in ("R-CCTV30", "R-CCTV89"):
        assert _penalties(d, code) == {"physical_cctv_retention_below_90d": 15}
        assert _one(d, code)["score"] == 85 and _one(d, code)["status"] == "warn"
        assert _one(d, code)["cctv_gap"] is True
    assert _one(d, "R-CCTV90")["findings"] == [] and _one(d, "R-CCTV90")["status"] == "pass"
    assert _one(d, "R-CCTV90")["cctv_gap"] is False

    assert _penalties(d, "R-VIS") == {"physical_visitor_escort_log_unverified": 20}
    assert _one(d, "R-VIS")["score"] == 80 and _one(d, "R-VIS")["status"] == "warn"

    assert _one(d, "R-REC90")["findings"] == [] and _one(d, "R-REC90")["badge_recert_overdue"] is False
    for code in ("R-REC91", "R-REC-MISS", "R-REC-BAD"):
        assert _penalties(d, code) == {"physical_badge_recert_overdue_90d": 20}
        assert _one(d, code)["score"] == 80 and _one(d, code)["status"] == "warn"
        assert _one(d, code)["badge_recert_overdue"] is True
    assert _one(d, "R-REC-MISS")["days_since_badge_recert"] is None
    assert _one(d, "R-REC-BAD")["days_since_badge_recert"] is None
    assert _one(d, "R-REC91")["days_since_badge_recert"] == 91

    assert _penalties(d, "R-ENV") == {"physical_env_fire_hvac_unmonitored": 15}
    assert _one(d, "R-ENV")["score"] == 85 and _one(d, "R-ENV")["status"] == "warn"

    assert _one(d, "R-PT365")["findings"] == [] and _one(d, "R-PT365")["pentest_overdue"] is False
    for code in ("R-PT366", "R-PT-MISS"):
        assert _penalties(d, code) == {"physical_tailgate_pentest_overdue_365d": 10}
        assert _one(d, code)["score"] == 90 and _one(d, code)["status"] == "warn"
        assert _one(d, code)["pentest_overdue"] is True
    assert _one(d, "R-PT-MISS")["days_since_tailgate_pentest"] is None

    low = _one(d, "R-LOW")
    assert low["score"] == 55 and low["status"] == "fail" and low["critical_findings"] == 0

    clean = _one(d, "R-CLEAN")
    assert clean["score"] == 100 and clean["status"] == "pass" and clean["findings"] == []

    s = d["summary"]
    assert s["total_sites"] == 17
    assert s["tailgate_sites_count"] == 1 and s["total_tailgate_findings"] == 3
    assert s["badge_mfa_gap_count"] == 1
    assert s["cctv_gap_count"] == 3
    assert s["visitor_log_gap_count"] == 2
    assert s["badge_recert_overdue_count"] == 3
    assert s["env_monitor_gap_count"] == 2
    assert s["pentest_overdue_count"] == 3


def test_markdown_respects_filters(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    td.cleanup()
    r = TestClient(fastapi_app).get(URL, params={"format": "markdown", "status": "pass"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "attachment" in r.headers.get("content-disposition", "")
    body = r.text
    assert "| PHY-05 |" in body and "| PHY-06 |" in body
    for code in ("PHY-01", "PHY-02", "PHY-03", "PHY-04"):
        assert "| " + code + " |" not in body
    assert "Sites audited: 2 (pass 2, warn 0, fail 0)" in body
    assert "No findings." in body


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def test_crosswalk_ids_and_registered_in_apispec_and_sources_scrubbed(monkeypatch):
    _auth(monkeypatch)
    d = _get(TestClient(fastapi_app))
    assert d["crosswalk_ids"] == CROSSWALK
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert apispec.PUBLIC[key]["kind"] == "object"
    assert key in apispec.SINGLE_OBJECTS
    assert key in apispec._EXTRA_TREES
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index(MARKER):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1630_physical_facility_pe_demo"):seed_src.index("def main(argv=None):")]
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines()
                         if "contracts/physical-facility-scif-pe-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = (ROOT / "tests/test_v1630_physical_facility_scif_pe_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
    assert "physical-facility-scif-pe-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "physical-facility-scif-pe-audit" in (ROOT / "docs/api/README.md").read_text()
