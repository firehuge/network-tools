"""Tests for v20.60 Enterprise CMMC 2.0 / NIST SP 800-171 Rev. 3 SPRS Score, FCI/CUI Enclave Boundary, SSP, 180-Day Conditional POA&M & ESP/CSP FedRAMP-Equivalency Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2060_cmmc_cui_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/cmmc2-nist800171r3-sprs-cui-audit"
TABLE = "k_cmmc_cui_enclaves"
BANNED = "c" + "ov"
MARKER = "# ---------------- v20.60 enterprise CMMC 2.0 / NIST SP 800-171 Rev. 3"
COLUMNS = (
    "id", "org_id", "enclave_code", "enclave_name", "cmmc_level", "hosting_model", "sprs_score",
    "ssp_current", "fips_140_crypto_validated", "esp_fedramp_mod_equiv", "dfars_7012_incident_72h_ready",
    "open_poam_items", "poam_180d_overdue_items", "last_sprs_filing_date", "cage_code",
    "owner_team", "notes", "created_at", "updated_at",
)
SUMMARY_KEYS = (
    "total_enclaves", "pass_count", "warn_count", "fail_count", "below_88_count", "ssp_stale_count",
    "fips_unvalidated_count", "esp_equiv_missing_count", "dfars_7012_unready_count", "enclaves_with_overdue_poam",
    "total_open_poam_items", "total_poam_180d_overdue", "avg_sprs_score", "min_sprs_score",
    "overall_status", "compliance_crosswalk",
)
CROSSWALK = [
    "32-CFR-170-CMMC-2.0", "NIST-SP-800-171-R3", "NIST-SP-800-171A", "DFARS-252.204-7012",
    "DFARS-252.204-7019-SPRS", "DFARS-252.204-7020-DIBCAC", "DFARS-252.204-7021-CMMC", "FEDRAMP-MOD-EQUIV-2023",
]
SEED_CODES = ["CUI-01", "CUI-02", "CUI-03", "CUI-04", "CUI-05", "CUI-06"]
LEVELS = {"level_1_fci", "level_2_self", "level_2_c3pao", "level_3_dibcac"}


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
    kcontracts.ensure_cmmc_cui_enclaves_table()
    c.execute("DELETE FROM k_cmmc_cui_enclaves")


def _enclave(c, code, name="Generic CUI Enclave", **kw):
    row = dict(
        org_id=1, enclave_code=code, enclave_name=name, cmmc_level="level_2_c3pao", hosting_model="on_prem_enclave",
        sprs_score=110, ssp_current=1, fips_140_crypto_validated=1, esp_fedramp_mod_equiv=1,
        dfars_7012_incident_72h_ready=1, open_poam_items=0, poam_180d_overdue_items=0,
        last_sprs_filing_date=_ago(10), cage_code="0ZZ00", owner_team="Information Security", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_cmmc_cui_enclaves(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(z for z in d["enclaves"] if z["enclave_code"] == code)


def _codes(d):
    return [x["enclave_code"] for x in d["enclaves"]]


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2060_cmmc_cui", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows(runs=2):
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    for _ in range(runs):
        mod.seed_2060_cmmc_cui_enclaves_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_cmmc_cui_enclaves ORDER BY enclave_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_cmmc_cui_enclaves(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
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
    assert "ensure_cmmc_cui_enclaves_table()" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.CMMC_CUI_ENCLAVES_SCHEMA)
    scratch.executescript(kcontracts.CMMC_CUI_ENCLAVES_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_cmmc_cui_enclaves)").fetchall()]
    scratch.execute("INSERT INTO k_cmmc_cui_enclaves(org_id, enclave_code, enclave_name, cmmc_level, hosting_model) VALUES(1, 'U-1', 'Unique One', 'level_1_fci', 'on_prem_enclave')")
    scratch.execute("INSERT INTO k_cmmc_cui_enclaves(org_id, enclave_code, enclave_name, cmmc_level, hosting_model) VALUES(2, 'U-1', 'Other Org', 'level_1_fci', 'on_prem_enclave')")
    try:
        scratch.execute("INSERT INTO k_cmmc_cui_enclaves(org_id, enclave_code, enclave_name, cmmc_level, hosting_model) VALUES(1, 'U-1', 'Unique Two', 'level_1_fci', 'on_prem_enclave')")
        dup = False
    except sqlite3.IntegrityError:
        dup = True
    defaults = scratch.execute("SELECT sprs_score, ssp_current, cage_code FROM k_cmmc_cui_enclaves WHERE org_id=1").fetchone()
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    assert tuple(defaults) == (0, 0, "")
    block = src[src.index(MARKER):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block and 'f"ALTER' not in block
    assert 'authenticate(request, "compliance:read")' in block
    assert "date.today()" in block and "utcnow" not in block


def test_empty_org_zero_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_cmmc_cui_enclaves_table()
        c.execute("DROP TABLE IF EXISTS k_cmmc_cui_enclaves")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_enclaves"] == 0 and s["overall_status"] == "pass"
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k not in ("overall_status", "compliance_crosswalk"))
    assert s["compliance_crosswalk"] == CROSSWALK
    assert d["enclaves"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_cmmc_cui_enclaves)").fetchall()}
    assert cols == set(COLUMNS)
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "No findings." in r.text and "Enclaves audited: 0" in r.text


def test_seeded_demo_idempotent_and_verdicts(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows(runs=3)
    with td:
        assert [r["enclave_code"] for r in rows] == SEED_CODES
        assert {r["cmmc_level"] for r in rows} == LEVELS
        main_src = inspect.getsource(mod.main)
        assert "seed_2060_cmmc_cui_enclaves_demo(s, org, A)" in main_src
        assert main_src.index("seed_2040_iso27001_isms_scopes_demo(s, org, A)") < main_src.index("seed_2060_cmmc_cui_enclaves_demo(s, org, A)")
    d = _get(TestClient(fastapi_app))
    m = {x["enclave_code"]: x for x in d["enclaves"]}
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_enclaves"] == 6
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["CUI-01"]["status"] == "fail" and m["CUI-01"]["cmmc_level"] == "level_2_c3pao"
    assert m["CUI-01"]["sprs_score"] == 74 and m["CUI-01"]["poam_180d_overdue_items"] == 2
    assert m["CUI-01"]["fips_140_crypto_validated"] == 0
    assert m["CUI-02"]["status"] == "fail" and m["CUI-02"]["cmmc_level"] == "level_3_dibcac"
    assert m["CUI-03"]["status"] == "warn" and m["CUI-03"]["cmmc_level"] == "level_2_self"
    assert m["CUI-03"]["sprs_score"] == 96 and m["CUI-03"]["open_poam_items"] == 3
    assert m["CUI-04"]["status"] == "warn" and m["CUI-04"]["cmmc_level"] == "level_2_c3pao"
    assert m["CUI-04"]["sprs_score"] == 110 and m["CUI-04"]["filing_age_days"] == 345
    assert m["CUI-05"]["status"] == "pass" and m["CUI-05"]["cmmc_level"] == "level_1_fci"
    assert m["CUI-05"]["filing_age_days"] == 45
    assert m["CUI-06"]["status"] == "pass" and m["CUI-06"]["cmmc_level"] == "level_2_c3pao"
    assert s["overall_status"] == "fail"
    assert "sprs_below_88_conditional_floor" in m["CUI-01"]["gaps"]
    assert "poam_180d_window_breached" in m["CUI-01"]["gaps"]
    assert "fips_140_crypto_unvalidated" in m["CUI-01"]["gaps"]
    assert "esp_csp_fedramp_equiv_missing" in m["CUI-02"]["gaps"]
    assert "dfars_7012_72h_dibnet_unready" in m["CUI-02"]["gaps"]
    assert "sprs_annual_affirmation_overdue" in m["CUI-02"]["gaps"]
    assert m["CUI-02"]["filing_age_days"] == 400
    assert m["CUI-03"]["gaps"] == ["sprs_conditional_below_110", "open_conditional_poam_items"]
    assert m["CUI-04"]["gaps"] == ["sprs_affirmation_expiring"]
    assert m["CUI-05"]["gaps"] == [] and m["CUI-06"]["gaps"] == []
    assert m["CUI-06"]["sprs_score"] == 110 and m["CUI-06"]["filing_age_days"] == 330
    assert all(m["CUI-06"][k] == 1 for k in ("ssp_current", "fips_140_crypto_validated", "esp_fedramp_mod_equiv", "dfars_7012_incident_72h_ready"))
    assert m["CUI-06"]["open_poam_items"] == 0 and m["CUI-06"]["poam_180d_overdue_items"] == 0
    assert s["below_88_count"] == 1 and s["ssp_stale_count"] == 0
    assert s["fips_unvalidated_count"] == 1 and s["esp_equiv_missing_count"] == 1
    assert s["dfars_7012_unready_count"] == 1 and s["enclaves_with_overdue_poam"] == 1
    assert s["total_open_poam_items"] == 7 and s["total_poam_180d_overdue"] == 2
    exp = round(sum(r["sprs_score"] for r in rows) / 6, 1)
    assert s["avg_sprs_score"] == exp
    assert s["min_sprs_score"] == 74
    assert d["as_of_date"] == dt.date.today().isoformat()

    mod2 = _load_seed()
    with tempfile.TemporaryDirectory() as t2:
        db = os.path.join(t2, "demo.db")
        sqlite3.connect(db).close()
        sd = mod2.Seeder(db)
        mod2.seed_2060_cmmc_cui_enclaves_demo(sd, 1, {})
        first = [tuple(r) for r in sd.db.execute("SELECT * FROM k_cmmc_cui_enclaves ORDER BY enclave_code").fetchall()]
        mod2.seed_2060_cmmc_cui_enclaves_demo(sd, 1, {})
        mod2.seed_2060_cmmc_cui_enclaves_demo(sd, 1, {})
        again = [tuple(r) for r in sd.db.execute("SELECT * FROM k_cmmc_cui_enclaves ORDER BY enclave_code").fetchall()]
        sd.db.close()
    assert len(first) == 6 and first == again


def test_all_seven_filters(monkeypatch):
    seen = _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    client = TestClient(fastapi_app)
    assert _codes(_get(client, cmmc_level="level_1_fci")) == ["CUI-05"]
    assert _codes(_get(client, cmmc_level="LEVEL_2_SELF")) == ["CUI-03"]
    assert _codes(_get(client, cmmc_level="level_2_c3pao")) == ["CUI-01", "CUI-04", "CUI-06"]
    assert _codes(_get(client, cmmc_level="level_3_dibcac")) == ["CUI-02"]
    assert _codes(_get(client, hosting_model="on_prem_enclave")) == ["CUI-01", "CUI-06"]
    assert _codes(_get(client, hosting_model="managed_esp_enclave")) == ["CUI-02"]
    assert _codes(_get(client, hosting_model="hybrid_vdi_enclave")) == ["CUI-03"]
    assert _codes(_get(client, hosting_model="GOVCLOUD_IAAS")) == ["CUI-04"]
    assert _codes(_get(client, hosting_model="commercial_csp_fedramp_eq")) == ["CUI-05"]
    assert _codes(_get(client, status="fail")) == ["CUI-01", "CUI-02"]
    assert _codes(_get(client, status="warn")) == ["CUI-03", "CUI-04"]
    assert _codes(_get(client, status="pass")) == ["CUI-05", "CUI-06"]
    d = _get(client, sprs_below="88")
    assert _codes(d) == ["CUI-01"] and d["filters"]["sprs_below"] == 88
    assert _codes(_get(client, sprs_below="110")) == ["CUI-01", "CUI-03"]
    assert _codes(_get(client, sprs_below="97")) == ["CUI-01", "CUI-03"]
    assert _get(client, sprs_below="abc")["summary"]["total_enclaves"] == 6
    for v in ("1", "true", "yes"):
        d = _get(client, poam_overdue_only=v)
        assert _codes(d) == ["CUI-01"], v
        assert d["filters"]["poam_overdue_only"] is True
    for v in ("1", "true", "yes"):
        d = _get(client, fips_only=v)
        assert _codes(d) == ["CUI-02", "CUI-03", "CUI-04", "CUI-05", "CUI-06"], v
        assert d["filters"]["fips_only"] is True
    d = _get(client, cmmc_level="bogus", hosting_model="bogus", status="bogus", poam_overdue_only="0", fips_only="no")
    assert d["summary"]["total_enclaves"] == 6
    assert d["filters"]["cmmc_level"] is None and d["filters"]["poam_overdue_only"] is None
    d = _get(client, status="pass", cmmc_level="level_1_fci")
    assert _codes(d) == ["CUI-05"]
    r = client.get(URL, params={"format": "md", "status": "pass"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/markdown")
    assert "CUI-05" in r.text and "CUI-06" in r.text and "CUI-01" not in r.text
    r = client.get(URL, params={"format": "json"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/json")
    assert seen and seen[-1] == "compliance:read"


def test_exact_boundary_conditions(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _enclave(c, "B-EXACT", sprs_score=110, last_sprs_filing_date=_ago(330))
        _enclave(c, "B-SPRS109", sprs_score=109)
        _enclave(c, "B-SPRS88", sprs_score=88)
        _enclave(c, "B-SPRS87", sprs_score=87)
        _enclave(c, "B-SPRSNEG", sprs_score=-203)
        _enclave(c, "B-AGE331", last_sprs_filing_date=_ago(331))
        _enclave(c, "B-AGE365", last_sprs_filing_date=_ago(365))
        _enclave(c, "B-AGE366", last_sprs_filing_date=_ago(366))
        _enclave(c, "B-NODATE", last_sprs_filing_date=None)
        _enclave(c, "B-BADDATE", last_sprs_filing_date="not-a-date")
    d = _get(TestClient(fastapi_app))
    x = _one(d, "B-EXACT")
    assert x["status"] == "pass" and x["gaps"] == [] and x["sprs_score"] == 110 and x["filing_age_days"] == 330
    assert _one(d, "B-SPRS109")["status"] == "warn" and _one(d, "B-SPRS109")["gaps"] == ["sprs_conditional_below_110"]
    assert _one(d, "B-SPRS88")["status"] == "warn" and _one(d, "B-SPRS88")["gaps"] == ["sprs_conditional_below_110"]
    assert _one(d, "B-SPRS87")["status"] == "fail" and _one(d, "B-SPRS87")["gaps"] == ["sprs_below_88_conditional_floor"]
    assert _one(d, "B-SPRSNEG")["status"] == "fail" and "sprs_below_88_conditional_floor" in _one(d, "B-SPRSNEG")["gaps"]
    assert _one(d, "B-AGE331")["status"] == "warn" and _one(d, "B-AGE331")["gaps"] == ["sprs_affirmation_expiring"]
    assert _one(d, "B-AGE365")["status"] == "warn" and _one(d, "B-AGE365")["filing_age_days"] == 365
    assert _one(d, "B-AGE365")["gaps"] == ["sprs_affirmation_expiring"]
    assert _one(d, "B-AGE366")["status"] == "fail" and "sprs_annual_affirmation_overdue" in _one(d, "B-AGE366")["gaps"]
    assert _one(d, "B-NODATE")["status"] == "fail" and _one(d, "B-NODATE")["filing_age_days"] is None
    assert "sprs_annual_affirmation_overdue" in _one(d, "B-NODATE")["gaps"]
    assert _one(d, "B-BADDATE")["status"] == "fail" and _one(d, "B-BADDATE")["filing_age_days"] is None


def test_gap_flags_for_cmmc_failures(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _enclave(c, "G-OK")
        _enclave(c, "G-SSP", ssp_current=0)
        _enclave(c, "G-FIPS", fips_140_crypto_validated=0)
        _enclave(c, "G-ESP", esp_fedramp_mod_equiv=0)
        _enclave(c, "G-DFARS", dfars_7012_incident_72h_ready=0)
        _enclave(c, "G-POAM180", poam_180d_overdue_items=2)
        _enclave(c, "G-OPEN", open_poam_items=3)
        _enclave(c, "G-SPRS", sprs_score=40)
        _enclave(c, "G-FILING", last_sprs_filing_date=_ago(400))
        _enclave(c, "G-MIXED", ssp_current=0, sprs_score=95, last_sprs_filing_date=_ago(340), open_poam_items=1)
    d = _get(TestClient(fastapi_app))
    assert _one(d, "G-OK")["status"] == "pass" and _one(d, "G-OK")["gaps"] == []
    for code, gap in (("G-SSP", "ssp_missing_or_stale"), ("G-FIPS", "fips_140_crypto_unvalidated"),
                      ("G-ESP", "esp_csp_fedramp_equiv_missing"), ("G-DFARS", "dfars_7012_72h_dibnet_unready"),
                      ("G-POAM180", "poam_180d_window_breached"), ("G-SPRS", "sprs_below_88_conditional_floor"),
                      ("G-FILING", "sprs_annual_affirmation_overdue")):
        x = _one(d, code)
        assert x["status"] == "fail" and gap in x["gaps"], code
    op = _one(d, "G-OPEN")
    assert op["status"] == "warn" and op["gaps"] == ["open_conditional_poam_items"]
    mixed = _one(d, "G-MIXED")
    assert mixed["status"] == "fail"
    assert "ssp_missing_or_stale" in mixed["gaps"]
    assert "sprs_conditional_below_110" in mixed["gaps"]
    assert "sprs_affirmation_expiring" in mixed["gaps"]
    assert "open_conditional_poam_items" in mixed["gaps"]
    s = d["summary"]
    assert s["ssp_stale_count"] == 2 and s["fips_unvalidated_count"] == 1
    assert s["esp_equiv_missing_count"] == 1 and s["dfars_7012_unready_count"] == 1
    assert s["below_88_count"] == 1 and s["enclaves_with_overdue_poam"] == 1
    assert s["total_open_poam_items"] == 4 and s["total_poam_180d_overdue"] == 2
    assert s["min_sprs_score"] == 40
    assert s["overall_status"] == "fail"
    client = TestClient(fastapi_app)
    assert "G-FIPS" not in _codes(_get(client, fips_only="1"))
    assert "G-OK" in _codes(_get(client, fips_only="yes"))
    assert _codes(_get(client, poam_overdue_only="true")) == ["G-POAM180"]


def test_warn_only_overall_status(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _enclave(c, "W-01", open_poam_items=1)
        _enclave(c, "W-02")
    d = _get(TestClient(fastapi_app))
    assert d["summary"]["overall_status"] == "warn"
    assert (d["summary"]["fail_count"], d["summary"]["warn_count"], d["summary"]["pass_count"]) == (0, 1, 1)


def test_multi_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _enclave(c, "A-01", org_id=1)
        _enclave(c, "A-02", org_id=1, poam_180d_overdue_items=1)
        _enclave(c, "B-01", org_id=2, ssp_current=0)
        _enclave(c, "B-02", org_id=2)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert _codes(d) == ["B-01", "B-02"]
    assert d["summary"]["total_enclaves"] == 2 and d["summary"]["enclaves_with_overdue_poam"] == 0
    assert d["summary"]["ssp_stale_count"] == 1
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert "B-01" in r.text and "A-01" not in r.text and "A-02" not in r.text
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _codes(d) == ["A-01", "A-02"]
    assert d["summary"]["enclaves_with_overdue_poam"] == 1


def test_markdown_report(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "mmit-cmmc2-nist800171r3-sprs-cui-audit.md" in r.headers.get("content-disposition", "")
    txt = r.text
    assert txt.startswith("# Enterprise CMMC 2.0 / NIST SP 800-171 Rev. 3 SPRS Score")
    assert "## Summary" in txt and "## Enclaves" in txt and "| Enclave | Name |" in txt
    assert "Enclaves audited: 6 (pass 2, warn 2, fail 2)" in txt
    for code in SEED_CODES:
        assert code in txt
    assert "## Findings" in txt and "sprs_below_88_conditional_floor" in txt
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
    assert "cmmc2-nist800171r3-sprs-cui-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "cmmc2-nist800171r3-sprs-cui-audit" in (ROOT / "docs/api/README.md").read_text()
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index(MARKER):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_2060_cmmc_cui_enclaves_demo"):seed_src.index("\ndef main(argv=None):")]
    spec_lines = "\n".join(l for l in spec_src.splitlines()
                            if "contracts/cmmc2-nist800171r3-sprs-cui-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = Path(__file__).read_text()
    for blob in (txt, seed_src, spec_lines, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
