"""Tests for v20.10 Enterprise FedRAMP High / DoD IL5 / CMMC Level 2 Continuous Monitoring (ConMon), POA&M SLA Aging, Significant-Change Request (SCR) & Annual 3PAO Assessment Readiness Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2010_fedramp_conmon_poam_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/fedramp-conmon-poam-3pao-audit"
LEGACY_URL = "/api/v1/contracts/fedramp-conmon-3pao-audit"
TABLE = "k_fedramp_conmon_packages"
BANNED = "c" + "ov"
MARKER = "# ---------------- v20.10 enterprise FedRAMP High"
NEW_COLUMNS = (
    "package_name", "boundary_tier", "business_unit", "regime", "in_scope_assets", "monthly_conmon_scans_submitted",
    "overdue_high_poams", "overdue_moderate_poams", "overdue_low_poams", "inventory_boundary_verified_pct",
    "last_3pao_assessment_date", "owner_team", "notes", "created_at",
)
SUMMARY_KEYS = (
    "total_packages", "total_in_scope_assets", "pass_count", "warn_count", "fail_count", "scans_missing_count",
    "total_overdue_high_poams", "total_overdue_moderate_poams", "total_overdue_low_poams",
    "total_expired_deviation_requests", "total_unapproved_significant_changes", "avg_inventory_boundary_verified_pct",
    "overall_status", "compliance_crosswalk",
)
CROSSWALK = [
    "FEDRAMP-REV5-CA-7", "FEDRAMP-REV5-CA-5-POAM", "FEDRAMP-REV5-CM-3-SCR", "FEDRAMP-REV5-RA-5",
    "DOD-SRG-IL5-CONMON", "CMMC-L2-CA.L2-3.12.2", "NIST-800-53R5-CA-7", "STATERAMP-CONMON",
]
SEED_CODES = ["CON-01", "CON-02", "CON-03", "CON-04", "CON-05", "CON-06"]
TIERS = {"fedramp_high", "dod_il5", "fedramp_moderate", "cmmc_l2", "stateramp_high"}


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
    kcontracts.ensure_fedramp_conmon_poam_packages_table()
    c.execute("DELETE FROM k_fedramp_conmon_packages")


def _pkg(c, code, name="Generic Authorization Package", **kw):
    row = dict(
        org_id=1, package_code=code, cso_name=name, package_name=name, boundary_tier="fedramp_high",
        business_unit="Mission Systems", regime="fedramp_rev5", in_scope_assets=100,
        monthly_conmon_scans_submitted=1, overdue_high_poams=0, overdue_moderate_poams=0, overdue_low_poams=0,
        expired_deviation_requests=0, unapproved_significant_changes=0, inventory_boundary_verified_pct=99.0,
        last_3pao_assessment_date=_ago(30), owner_team="Compliance", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_fedramp_conmon_packages(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _legacy(c, code, org=1):
    c.execute(
        "INSERT INTO k_fedramp_conmon_packages(org_id, package_code, cso_name, impact_level, last_monthly_conmon_date, "
        "last_annual_3pao_date, ir_tabletop_date) VALUES(?, ?, ?, 'high', ?, ?, ?)",
        (org, code, "Legacy Offering " + code, _ago(5), _ago(50), _ago(40)),
    )


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(z for z in d["packages"] if z["package_code"] == code)


def _codes(d):
    return [x["package_code"] for x in d["packages"]]


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2010", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows(runs=2, legacy=True):
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    for _ in range(runs):
        if legacy:
            mod.seed_1130_fedramp_conmon_3pao_demo(s, 1, {})
        mod.seed_2010_fedramp_conmon_packages_demo(s, 1, {})
    s.db.commit()
    s.db.row_factory = sqlite3.Row
    rows = [dict(r) for r in s.db.execute(
        "SELECT * FROM k_fedramp_conmon_packages WHERE TRIM(COALESCE(boundary_tier, '')) != '' ORDER BY package_code").fetchall()]
    legacy_n = s.db.execute(
        "SELECT COUNT(*) FROM k_fedramp_conmon_packages WHERE TRIM(COALESCE(boundary_tier, '')) = ''").fetchone()[0]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_fedramp_conmon_packages(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td, legacy_n


def test_auth_scope_and_schema_in_migrate(monkeypatch):
    assert TestClient(fastapi_app).get(URL).status_code in (401, 403)
    seen = _auth(monkeypatch)
    _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "ensure_fedramp_conmon_poam_packages_table()" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.FEDRAMP_CONMON_SCHEMA)
    scratch.executescript(kcontracts.FEDRAMP_CONMON_POAM_PACKAGES_SCHEMA)
    have = {r[1] for r in scratch.execute("PRAGMA table_info(k_fedramp_conmon_packages)").fetchall()}
    for col, stmt in kcontracts.FEDRAMP_CONMON_POAM_ADD_COLUMNS:
        if stmt and col not in have:
            scratch.execute(stmt)
    cols = {r[1] for r in scratch.execute("PRAGMA table_info(k_fedramp_conmon_packages)").fetchall()}
    scratch.close()
    for col in NEW_COLUMNS:
        assert col in cols, col
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_fedramp_conmon_packages")
    kcontracts.ensure_fedramp_conmon_poam_packages_table()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_fedramp_conmon_packages)").fetchall()}
    for col in NEW_COLUMNS + ("cso_name", "overdue_high_poam_30d"):
        assert col in cols, col
    block = src[src.index(MARKER):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block and 'f"ALTER' not in block
    assert 'authenticate(request, "compliance:read")' in block
    assert "date.today()" in block and "utcnow" not in block


def test_empty_org_zero_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_fedramp_conmon_poam_packages_table()
        c.execute("DROP TABLE IF EXISTS k_fedramp_conmon_packages")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_packages"] == 0 and s["overall_status"] == "pass"
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k not in ("overall_status", "compliance_crosswalk"))
    assert s["compliance_crosswalk"] == CROSSWALK
    assert d["packages"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_fedramp_conmon_packages)").fetchall()}
    for col in NEW_COLUMNS:
        assert col in cols, col
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "No findings." in r.text and "Packages audited: 0" in r.text


def test_legacy_rows_are_kept_apart(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _legacy(c, "FR-LEG-01")
        _pkg(c, "CON-NEW-01")
    d = _get(TestClient(fastapi_app))
    assert _codes(d) == ["CON-NEW-01"]
    r = TestClient(fastapi_app).get(LEGACY_URL)
    assert r.status_code == 200, r.text
    legacy_codes = [x["package_code"] for x in r.json()["packages"]]
    assert "FR-LEG-01" in legacy_codes and "CON-NEW-01" not in legacy_codes


def test_seeded_demo_idempotent_and_verdicts(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td, legacy_n = _seed_demo_rows(runs=3)
    with td:
        assert [r["package_code"] for r in rows] == SEED_CODES
        assert {r["boundary_tier"] for r in rows} == TIERS
        assert legacy_n == 6
        assert all(r["package_name"] == r["cso_name"] for r in rows)
        main_src = inspect.getsource(mod.main)
        assert "seed_2010_fedramp_conmon_packages_demo(s, org, A)" in main_src
        assert main_src.index("seed_1990_dora_ict_resilience_demo(s, org, A)") < main_src.index("seed_2010_fedramp_conmon_packages_demo(s, org, A)")
    d = _get(TestClient(fastapi_app))
    m = {x["package_code"]: x for x in d["packages"]}
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_packages"] == 6
    assert s["total_in_scope_assets"] == sum(r["in_scope_assets"] for r in rows)
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["CON-01"]["status"] == "fail" and m["CON-01"]["boundary_tier"] == "fedramp_high"
    assert m["CON-02"]["status"] == "fail" and m["CON-02"]["boundary_tier"] == "dod_il5"
    assert m["CON-03"]["status"] == "warn" and m["CON-03"]["boundary_tier"] == "fedramp_moderate"
    assert m["CON-04"]["status"] == "warn" and m["CON-04"]["boundary_tier"] == "cmmc_l2"
    assert m["CON-05"]["status"] == "pass" and m["CON-05"]["boundary_tier"] == "stateramp_high"
    assert m["CON-06"]["status"] == "pass" and m["CON-06"]["boundary_tier"] == "fedramp_high"
    assert s["overall_status"] == "fail"
    assert set(m["CON-01"]["gaps"]) == {"monthly_conmon_scans_missing", "high_poam_30d_sla_breach", "unapproved_significant_change"}
    assert set(m["CON-02"]["gaps"]) == {"deviation_request_expired", "moderate_poam_90d_sla_breach", "annual_3pao_assessment_overdue"}
    assert m["CON-02"]["assessment_age_days"] == 400
    assert set(m["CON-03"]["gaps"]) == {"inventory_boundary_partial", "low_poam_180d_sla_breach"}
    assert m["CON-03"]["inventory_boundary_verified_pct"] == 95.0
    assert m["CON-04"]["gaps"] == ["annual_3pao_assessment_expiring"] and m["CON-04"]["assessment_age_days"] == 345
    assert m["CON-05"]["gaps"] == [] and m["CON-06"]["gaps"] == []
    assert m["CON-06"]["inventory_boundary_verified_pct"] == 98.0 and m["CON-06"]["assessment_age_days"] == 330
    assert s["scans_missing_count"] == 1
    assert s["total_overdue_high_poams"] == 3 and s["total_overdue_moderate_poams"] == 2 and s["total_overdue_low_poams"] == 1
    assert s["total_expired_deviation_requests"] == 1 and s["total_unapproved_significant_changes"] == 2
    exp = round(sum(r["inventory_boundary_verified_pct"] for r in rows) / 6, 1)
    assert s["avg_inventory_boundary_verified_pct"] == exp
    assert d["as_of_date"] == dt.date.today().isoformat()

    mod2 = _load_seed()
    with tempfile.TemporaryDirectory() as t2:
        db = os.path.join(t2, "demo.db")
        sqlite3.connect(db).close()
        sd = mod2.Seeder(db)
        mod2.seed_2010_fedramp_conmon_packages_demo(sd, 1, {})
        first = [tuple(r) for r in sd.db.execute("SELECT * FROM k_fedramp_conmon_packages ORDER BY package_code").fetchall()]
        mod2.seed_2010_fedramp_conmon_packages_demo(sd, 1, {})
        mod2.seed_1130_fedramp_conmon_3pao_demo(sd, 1, {})
        mod2.seed_2010_fedramp_conmon_packages_demo(sd, 1, {})
        again = [tuple(r) for r in sd.db.execute("SELECT * FROM k_fedramp_conmon_packages ORDER BY package_code").fetchall()]
        sd.db.close()
    assert len(first) == 6 and len(again) == 12


def test_all_seven_filters(monkeypatch):
    seen = _auth(monkeypatch)
    mod, rows, td, legacy_n = _seed_demo_rows()
    with td:
        pass
    client = TestClient(fastapi_app)
    assert _codes(_get(client, boundary_tier="fedramp_high")) == ["CON-01", "CON-06"]
    assert _codes(_get(client, boundary_tier="DOD_IL5")) == ["CON-02"]
    assert _codes(_get(client, boundary_tier="fedramp_moderate")) == ["CON-03"]
    assert _codes(_get(client, boundary_tier="cmmc_l2")) == ["CON-04"]
    assert _codes(_get(client, boundary_tier="stateramp_high")) == ["CON-05"]
    assert _codes(_get(client, business_unit="Identity Services")) == ["CON-06"]
    assert _codes(_get(client, business_unit="engineering")) == ["CON-04"]
    assert _codes(_get(client, regime="fedramp_rev5")) == ["CON-01", "CON-03", "CON-06"]
    assert _codes(_get(client, regime="dod_srg_il5")) == ["CON-02"]
    assert _codes(_get(client, regime="cmmc_2_0")) == ["CON-04"]
    assert _codes(_get(client, regime="stateramp_rev5")) == ["CON-05"]
    assert _codes(_get(client, status="fail")) == ["CON-01", "CON-02"]
    assert _codes(_get(client, status="warn")) == ["CON-03", "CON-04"]
    assert _codes(_get(client, status="pass")) == ["CON-05", "CON-06"]
    for v in ("1", "true", "yes"):
        d = _get(client, scans_submitted_only=v)
        assert _codes(d) == ["CON-02", "CON-03", "CON-04", "CON-05", "CON-06"], v
        assert d["filters"]["scans_submitted_only"] is True
    for v in ("1", "true", "yes"):
        d = _get(client, poam_overdue_only=v)
        assert _codes(d) == ["CON-01", "CON-02", "CON-03"], v
        assert d["filters"]["poam_overdue_only"] is True
    d = _get(client, boundary_tier="bogus", regime="bogus", status="bogus", scans_submitted_only="0", poam_overdue_only="no")
    assert d["summary"]["total_packages"] == 6
    assert d["filters"]["boundary_tier"] is None and d["filters"]["scans_submitted_only"] is None
    d = _get(client, status="pass", boundary_tier="fedramp_high")
    assert _codes(d) == ["CON-06"]
    r = client.get(URL, params={"format": "md", "status": "pass"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/markdown")
    assert "CON-05" in r.text and "CON-06" in r.text and "CON-01" not in r.text
    r = client.get(URL, params={"format": "json"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/json")
    assert seen and seen[-1] == "compliance:read"


def test_exact_boundary_conditions(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _pkg(c, "B-EXACT", inventory_boundary_verified_pct=98.0, last_3pao_assessment_date=_ago(330))
        _pkg(c, "B-INV979", inventory_boundary_verified_pct=97.9)
        _pkg(c, "B-INV90", inventory_boundary_verified_pct=90.0)
        _pkg(c, "B-INV899", inventory_boundary_verified_pct=89.9)
        _pkg(c, "B-AGE331", last_3pao_assessment_date=_ago(331))
        _pkg(c, "B-AGE365", last_3pao_assessment_date=_ago(365))
        _pkg(c, "B-AGE366", last_3pao_assessment_date=_ago(366))
        _pkg(c, "B-NODATE", last_3pao_assessment_date=None)
        _pkg(c, "B-BADDATE", last_3pao_assessment_date="not-a-date")
    d = _get(TestClient(fastapi_app))
    x = _one(d, "B-EXACT")
    assert x["status"] == "pass" and x["gaps"] == [] and x["assessment_age_days"] == 330
    assert _one(d, "B-INV979")["status"] == "warn" and _one(d, "B-INV979")["gaps"] == ["inventory_boundary_partial"]
    assert _one(d, "B-INV90")["status"] == "warn" and _one(d, "B-INV90")["gaps"] == ["inventory_boundary_partial"]
    assert _one(d, "B-INV899")["status"] == "fail" and _one(d, "B-INV899")["gaps"] == ["inventory_boundary_critical"]
    assert _one(d, "B-AGE331")["status"] == "warn" and _one(d, "B-AGE331")["gaps"] == ["annual_3pao_assessment_expiring"]
    assert _one(d, "B-AGE365")["status"] == "warn" and _one(d, "B-AGE365")["assessment_age_days"] == 365
    assert _one(d, "B-AGE366")["status"] == "fail" and "annual_3pao_assessment_overdue" in _one(d, "B-AGE366")["gaps"]
    assert _one(d, "B-NODATE")["status"] == "fail" and _one(d, "B-NODATE")["assessment_age_days"] is None
    assert "annual_3pao_assessment_overdue" in _one(d, "B-NODATE")["gaps"]
    assert _one(d, "B-BADDATE")["status"] == "fail" and _one(d, "B-BADDATE")["assessment_age_days"] is None


def test_gap_flags_for_poam_scr_dr_scans_and_3pao(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _pkg(c, "G-OK")
        _pkg(c, "G-SCANS", monthly_conmon_scans_submitted=0)
        _pkg(c, "G-HIGH", overdue_high_poams=2)
        _pkg(c, "G-MOD", overdue_moderate_poams=1)
        _pkg(c, "G-LOW", overdue_low_poams=4)
        _pkg(c, "G-DR", expired_deviation_requests=1)
        _pkg(c, "G-SCR", unapproved_significant_changes=3)
        _pkg(c, "G-3PAO", last_3pao_assessment_date=_ago(500))
        _pkg(c, "G-MIXED", overdue_high_poams=1, overdue_low_poams=1, inventory_boundary_verified_pct=93.0,
             last_3pao_assessment_date=_ago(340))
    d = _get(TestClient(fastapi_app))
    assert _one(d, "G-OK")["status"] == "pass" and _one(d, "G-OK")["gaps"] == []
    for code, gap in (("G-SCANS", "monthly_conmon_scans_missing"), ("G-HIGH", "high_poam_30d_sla_breach"),
                      ("G-MOD", "moderate_poam_90d_sla_breach"), ("G-DR", "deviation_request_expired"),
                      ("G-SCR", "unapproved_significant_change"), ("G-3PAO", "annual_3pao_assessment_overdue")):
        x = _one(d, code)
        assert x["status"] == "fail" and gap in x["gaps"], code
    low = _one(d, "G-LOW")
    assert low["status"] == "warn" and low["gaps"] == ["low_poam_180d_sla_breach"]
    mixed = _one(d, "G-MIXED")
    assert mixed["status"] == "fail"
    assert "high_poam_30d_sla_breach" in mixed["gaps"]
    assert "low_poam_180d_sla_breach" in mixed["gaps"] and "inventory_boundary_partial" in mixed["gaps"]
    assert "annual_3pao_assessment_expiring" in mixed["gaps"]
    s = d["summary"]
    assert s["overall_status"] == "fail"
    assert s["scans_missing_count"] == 1
    assert s["total_overdue_high_poams"] == 3 and s["total_overdue_moderate_poams"] == 1 and s["total_overdue_low_poams"] == 5
    assert s["total_expired_deviation_requests"] == 1 and s["total_unapproved_significant_changes"] == 3


def test_warn_only_overall_status(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _pkg(c, "W-01", overdue_low_poams=1)
        _pkg(c, "W-02")
    d = _get(TestClient(fastapi_app))
    assert d["summary"]["overall_status"] == "warn"
    assert (d["summary"]["fail_count"], d["summary"]["warn_count"], d["summary"]["pass_count"]) == (0, 1, 1)


def test_multi_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _pkg(c, "A-01", org_id=1)
        _pkg(c, "A-02", org_id=1, overdue_high_poams=2)
        _pkg(c, "B-01", org_id=2, monthly_conmon_scans_submitted=0)
        _pkg(c, "B-02", org_id=2)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert _codes(d) == ["B-01", "B-02"]
    assert d["summary"]["total_packages"] == 2 and d["summary"]["total_overdue_high_poams"] == 0
    assert d["summary"]["scans_missing_count"] == 1
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert "B-01" in r.text and "A-01" not in r.text and "A-02" not in r.text
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _codes(d) == ["A-01", "A-02"]
    assert d["summary"]["total_overdue_high_poams"] == 2


def test_markdown_report(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td, legacy_n = _seed_demo_rows()
    with td:
        pass
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "mmit-fedramp-conmon-poam-3pao-audit.md" in r.headers.get("content-disposition", "")
    txt = r.text
    assert txt.startswith("# Enterprise FedRAMP High / DoD IL5 / CMMC Level 2 Continuous Monitoring (ConMon)")
    assert "## Summary" in txt and "## Packages" in txt and "| Package | Name |" in txt
    assert "Packages audited: 6 (pass 2, warn 2, fail 2)" in txt
    for code in SEED_CODES:
        assert code in txt
    assert "## Findings" in txt and "high_poam_30d_sla_breach" in txt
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
    assert "fedramp-conmon-poam-3pao-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "fedramp-conmon-poam-3pao-audit" in (ROOT / "docs/api/README.md").read_text()
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index(MARKER):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_2010_fedramp_conmon_packages_demo"):seed_src.index("\ndef main(argv=None):")]
    spec_lines = "\n".join(l for l in spec_src.splitlines()
                            if "contracts/fedramp-conmon-poam-3pao-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = Path(__file__).read_text()
    for blob in (txt, seed_src, spec_lines, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
