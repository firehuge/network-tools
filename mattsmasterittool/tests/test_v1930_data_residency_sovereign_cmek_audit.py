"""Tests for v19.30 Enterprise Data Residency, Sovereign Cloud Zone, CMEK/HYOK & Cross-Border Transfer Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1930_data_residency_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/data-residency-sovereign-cmek-audit"
TABLE = "k_data_residency_sovereign_zones"
BANNED = "c" + "ov"
MARKER = "# ---------------- v19.30 enterprise data residency"
COLUMNS = (
    "id", "org_id", "zone_code", "zone_name", "jurisdiction_regime", "status", "total_data_stores",
    "approved_region_pinned_pct", "cmek_hyok_encrypted_pct", "us_person_support_enforced",
    "unauthorized_crossborder_flows", "backup_residency_parity_verified", "geo_fencing_scp_enforced",
    "scc_tia_review_date", "notes",
)
SUMMARY_KEYS = (
    "total_zones", "total_data_stores", "pass_count", "warn_count", "fail_count",
    "residency_pin_gap_count", "cmek_sovereign_gap_count", "crossborder_egress_gap_count", "tia_review_gap_count",
    "total_unauthorized_crossborder_flows", "weighted_region_pinned_pct", "weighted_cmek_hyok_pct",
    "overall_readiness_status",
)
CROSSWALK = [
    "NIST-SP-800-53-SC-7", "NIST-SP-800-53-SC-12", "NIST-SP-800-53-SC-28", "NIST-SP-800-53-MP-5", "NIST-SP-800-53-SA-9",
    "DFARS-252.204-7012", "ITAR-22-CFR-120-130",
    "FEDRAMP-HIGH", "DOD-CC-SRG-IL4-IL5",
    "EU-GDPR-CH5-ART-44-49",
    "ISO-27001-A.5.31", "ISO-27001-A.5.34", "ISO-27001-A.8.24",
    "SOC2-CC6.1", "SOC2-CC6.7", "SOC2-P4.1",
]
SEED_CODES = ["SOV-01", "SOV-02", "SOV-03", "SOV-04", "SOV-05", "SOV-06"]
STORES = {"SOV-01": 120, "SOV-02": 80, "SOV-03": 200, "SOV-04": 150, "SOV-05": 300, "SOV-06": 90}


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
    kcontracts.ensure_data_residency_sovereign_zones_table()
    c.execute("DELETE FROM k_data_residency_sovereign_zones")


def _zone(c, code, name="Generic Sovereign Zone", **kw):
    row = dict(
        org_id=1, zone_code=code, zone_name=name, jurisdiction_regime="us_commercial", status="active",
        total_data_stores=100, approved_region_pinned_pct=99.5, cmek_hyok_encrypted_pct=98.0,
        us_person_support_enforced=1, unauthorized_crossborder_flows=0, backup_residency_parity_verified=1,
        geo_fencing_scp_enforced=1, scc_tia_review_date=_ago(30), notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_data_residency_sovereign_zones(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(z for z in d["zones"] if z["zone_code"] == code)


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1930", ROOT / "scripts" / "seed_full_demo.py")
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
        mod.seed_1930_data_residency_sovereign_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute(
        "SELECT * FROM k_data_residency_sovereign_zones ORDER BY zone_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_data_residency_sovereign_zones(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td


def test_auth_scope_and_schema_in_migrate(monkeypatch):
    assert TestClient(fastapi_app).get(URL).status_code == 401
    seen = _auth(monkeypatch)
    _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(DATA_RESIDENCY_SOVEREIGN_ZONES_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.DATA_RESIDENCY_SOVEREIGN_ZONES_SCHEMA)
    scratch.executescript(kcontracts.DATA_RESIDENCY_SOVEREIGN_ZONES_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_data_residency_sovereign_zones)").fetchall()]
    scratch.execute("INSERT INTO k_data_residency_sovereign_zones(org_id, zone_code, zone_name) VALUES(1, 'U-1', 'Unique One')")
    scratch.execute("INSERT INTO k_data_residency_sovereign_zones(org_id, zone_code, zone_name) VALUES(2, 'U-1', 'Other Org')")
    try:
        scratch.execute("INSERT INTO k_data_residency_sovereign_zones(org_id, zone_code, zone_name) VALUES(1, 'U-1', 'Unique Two')")
        dup = False
    except sqlite3.IntegrityError:
        dup = True
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    block = src[src.index(MARKER):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block and 'f"ALTER' not in block
    assert "{TABLE" not in block and "{table" not in block


def test_empty_org_zero_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_data_residency_sovereign_zones_table()
        c.execute("DROP TABLE IF EXISTS k_data_residency_sovereign_zones")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_zones"] == 0 and s["overall_readiness_status"] == "pass"
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k != "overall_readiness_status")
    assert d["zones"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_data_residency_sovereign_zones)").fetchall()}
    assert cols == set(COLUMNS)
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "No findings." in r.text and "Zones audited: 0" in r.text


def test_seeded_demo_summary_weighted_and_verdicts(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        assert [r["zone_code"] for r in rows] == SEED_CODES
        assert {r["jurisdiction_regime"] for r in rows} == {"itar_dfars_il5", "fedramp_govcloud", "eu_gdpr_schrems2", "uk_gdpr", "us_commercial"}
        main_src = inspect.getsource(mod.main)
        assert "seed_1930_data_residency_sovereign_demo(s, org, A)" in main_src
        assert main_src.index("seed_1910_sec_awareness_board_demo(s, org, A)") < main_src.index("seed_1930_data_residency_sovereign_demo(s, org, A)")
    d = _get(TestClient(fastapi_app))
    m = {x["zone_code"]: x for x in d["zones"]}
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_zones"] == 6
    assert s["total_data_stores"] == sum(STORES.values())
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["SOV-01"]["verdict"] == "fail" and m["SOV-02"]["verdict"] == "fail"
    assert m["SOV-03"]["verdict"] == "warn" and m["SOV-04"]["verdict"] == "warn"
    assert m["SOV-05"]["verdict"] == "pass" and m["SOV-06"]["verdict"] == "pass"
    assert s["overall_readiness_status"] == "fail"
    assert m["SOV-01"]["residency_pin_gap"] and m["SOV-01"]["cmek_sovereign_gap"]
    assert m["SOV-01"]["crossborder_egress_gap"] and m["SOV-01"]["tia_review_gap"]
    assert m["SOV-01"]["tia_age_days"] == 400
    assert m["SOV-02"]["cmek_sovereign_gap"] and not m["SOV-02"]["residency_pin_gap"]
    assert m["SOV-03"]["residency_pin_gap"] and not m["SOV-03"]["cmek_sovereign_gap"]
    assert m["SOV-04"]["cmek_sovereign_gap"] and m["SOV-04"]["tia_review_gap"] and m["SOV-04"]["tia_age_days"] == 300
    assert not m["SOV-06"]["tia_review_gap"] and m["SOV-06"]["tia_age_days"] == 270
    assert m["SOV-05"]["findings"] == [] and m["SOV-06"]["findings"] == []
    assert s["residency_pin_gap_count"] == 2
    assert s["cmek_sovereign_gap_count"] == 3
    assert s["crossborder_egress_gap_count"] == 1
    assert s["tia_review_gap_count"] == 2
    assert s["total_unauthorized_crossborder_flows"] == 4
    total = sum(STORES.values())
    by = {r["zone_code"]: r for r in rows}
    for key, field in (("weighted_region_pinned_pct", "approved_region_pinned_pct"),
                       ("weighted_cmek_hyok_pct", "cmek_hyok_encrypted_pct")):
        exp = round(sum(by[c][field] * STORES[c] for c in SEED_CODES) / total, 1)
        assert s[key] == exp, key
    assert d["as_of_date"] == dt.date.today().isoformat()


def test_gap_regime_and_status_filters(monkeypatch):
    seen = _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    client = TestClient(fastapi_app)
    d = _get(client, jurisdiction_regime="itar_dfars_il5")
    assert [x["zone_code"] for x in d["zones"]] == ["SOV-01", "SOV-06"]
    assert d["filters"]["jurisdiction_regime"] == "itar_dfars_il5"
    d = _get(client, jurisdiction_regime="FEDRAMP_GOVCLOUD")
    assert [x["zone_code"] for x in d["zones"]] == ["SOV-02"]
    d = _get(client, jurisdiction_regime="eu_gdpr_schrems2")
    assert [x["zone_code"] for x in d["zones"]] == ["SOV-03"]
    d = _get(client, jurisdiction_regime="uk_gdpr")
    assert [x["zone_code"] for x in d["zones"]] == ["SOV-04"]
    d = _get(client, jurisdiction_regime="us_commercial")
    assert [x["zone_code"] for x in d["zones"]] == ["SOV-05"]
    d = _get(client, status="remediating")
    assert [x["zone_code"] for x in d["zones"]] == ["SOV-01", "SOV-02"]
    d = _get(client, status="migrating")
    assert [x["zone_code"] for x in d["zones"]] == ["SOV-03"]
    d = _get(client, status="active")
    assert [x["zone_code"] for x in d["zones"]] == ["SOV-04", "SOV-05", "SOV-06"]
    d = _get(client, residency_pin_gap="true")
    assert [x["zone_code"] for x in d["zones"]] == ["SOV-01", "SOV-03"]
    d = _get(client, residency_pin_gap="0")
    assert len(d["zones"]) == 4
    d = _get(client, cmek_sovereign_gap="yes")
    assert [x["zone_code"] for x in d["zones"]] == ["SOV-01", "SOV-02", "SOV-04"]
    d = _get(client, cmek_sovereign_gap="false")
    assert len(d["zones"]) == 3
    d = _get(client, crossborder_egress_gap="1")
    assert [x["zone_code"] for x in d["zones"]] == ["SOV-01"]
    d = _get(client, crossborder_egress_gap="no")
    assert len(d["zones"]) == 5
    d = _get(client, tia_review_gap="true")
    assert [x["zone_code"] for x in d["zones"]] == ["SOV-01", "SOV-04"]
    d = _get(client, tia_review_gap="false")
    assert len(d["zones"]) == 4
    d = _get(client, jurisdiction_regime="bogus", status="bogus", residency_pin_gap="maybe")
    assert d["filters"] == {"jurisdiction_regime": None, "status": None, "residency_pin_gap": None,
                            "cmek_sovereign_gap": None, "crossborder_egress_gap": None, "tia_review_gap": None}
    assert d["summary"]["total_zones"] == 6
    assert seen and seen[-1] == "compliance:read"


def test_markdown_report(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "mmit-data-residency-sovereign-cmek-audit.md" in r.headers.get("content-disposition", "")
    txt = r.text
    assert txt.startswith("# Enterprise Data Residency")
    assert "Zones audited: 6 (pass 2, warn 2, fail 2)" in txt
    assert "## Summary" in txt and "## Zones" in txt and "| Zone | Name |" in txt
    for code in SEED_CODES:
        assert code in txt
    assert "## Findings" in txt and "data_residency_unauthorized_crossborder_flows" in txt
    assert "## Crosswalk" in txt
    for cid in CROSSWALK:
        assert cid in txt


def test_us_person_support_and_crossborder_flow_fail_rules(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _zone(c, "U-OK")
        _zone(c, "U-ITAR", jurisdiction_regime="itar_dfars_il5", us_person_support_enforced=0)
        _zone(c, "U-FED", jurisdiction_regime="fedramp_govcloud", us_person_support_enforced=0)
        _zone(c, "U-EU", jurisdiction_regime="eu_gdpr_schrems2", us_person_support_enforced=0)
        _zone(c, "U-UK", jurisdiction_regime="uk_gdpr", us_person_support_enforced=0)
        _zone(c, "U-COM", jurisdiction_regime="us_commercial", us_person_support_enforced=0)
        _zone(c, "U-FLOW1", unauthorized_crossborder_flows=1)
        _zone(c, "U-GEO", geo_fencing_scp_enforced=0)
        _zone(c, "U-PIN96", approved_region_pinned_pct=96.0)
        _zone(c, "U-PIN94", approved_region_pinned_pct=94.9)
        _zone(c, "U-CMEK90", cmek_hyok_encrypted_pct=90.0)
        _zone(c, "U-CMEK84", cmek_hyok_encrypted_pct=84.9)
    d = _get(TestClient(fastapi_app))
    v = {x["zone_code"]: x["verdict"] for x in d["zones"]}
    assert v["U-OK"] == "pass"
    assert v["U-ITAR"] == "fail" and v["U-FED"] == "fail"
    assert _one(d, "U-ITAR")["cmek_sovereign_gap"] is True
    assert v["U-EU"] == "pass" and v["U-UK"] == "pass" and v["U-COM"] == "pass"
    assert _one(d, "U-COM")["cmek_sovereign_gap"] is False
    assert v["U-FLOW1"] == "fail" and _one(d, "U-FLOW1")["crossborder_egress_gap"] is True
    assert v["U-GEO"] == "fail" and _one(d, "U-GEO")["residency_pin_gap"] is True
    assert v["U-PIN96"] == "warn" and v["U-PIN94"] == "fail"
    assert v["U-CMEK90"] == "warn" and v["U-CMEK84"] == "fail"


def test_scc_tia_review_age_and_backup_parity_rules(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _zone(c, "T-270", scc_tia_review_date=_ago(270))
        _zone(c, "T-271", scc_tia_review_date=_ago(271))
        _zone(c, "T-365", scc_tia_review_date=_ago(365))
        _zone(c, "T-366", scc_tia_review_date=_ago(366))
        _zone(c, "T-NONE", scc_tia_review_date="")
        _zone(c, "T-BACKUP", backup_residency_parity_verified=0)
        _zone(c, "T-PIN99", approved_region_pinned_pct=99.0)
        _zone(c, "T-PIN95", approved_region_pinned_pct=95.0)
        _zone(c, "T-CMEK95", cmek_hyok_encrypted_pct=95.0)
        _zone(c, "T-CMEK85", cmek_hyok_encrypted_pct=85.0)
    d = _get(TestClient(fastapi_app))
    v = {x["zone_code"]: x["verdict"] for x in d["zones"]}
    assert v["T-270"] == "pass" and _one(d, "T-270")["tia_review_gap"] is False
    assert v["T-271"] == "warn" and _one(d, "T-271")["tia_age_days"] == 271
    assert v["T-365"] == "warn" and _one(d, "T-365")["tia_review_gap"] is True
    assert v["T-366"] == "fail" and _one(d, "T-366")["tia_age_days"] == 366
    assert v["T-NONE"] == "fail" and _one(d, "T-NONE")["tia_age_days"] is None
    assert v["T-BACKUP"] == "fail" and _one(d, "T-BACKUP")["residency_pin_gap"] is True
    assert v["T-PIN99"] == "pass" and v["T-PIN95"] == "warn"
    assert v["T-CMEK95"] == "pass" and v["T-CMEK85"] == "warn"


def test_idempotent_seeder_rerun():
    mod = _load_seed()
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "demo.db")
        sqlite3.connect(db).close()
        s = mod.Seeder(db)
        mod.seed_1930_data_residency_sovereign_demo(s, 1, {})
        first = [tuple(r) for r in s.db.execute("SELECT * FROM k_data_residency_sovereign_zones ORDER BY zone_code").fetchall()]
        mod.seed_1930_data_residency_sovereign_demo(s, 1, {})
        mod.seed_1930_data_residency_sovereign_demo(s, 1, {})
        again = [tuple(r) for r in s.db.execute("SELECT * FROM k_data_residency_sovereign_zones ORDER BY zone_code").fetchall()]
        s.db.close()
    assert len(first) == 6 and first == again


def test_crosswalk_ids_and_spec_registration(monkeypatch):
    _auth(monkeypatch)
    d = _get(TestClient(fastapi_app))
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["crosswalk"] == CROSSWALK
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert apispec.PUBLIC[key]["kind"] == "object"
    assert key in apispec.SINGLE_OBJECTS
    assert key in apispec._EXTRA_TREES
    spec_src = (ROOT / "app/p4/apispec.py").read_text()
    assert spec_src.count("SINGLE_OBJECTS = ") == 1
    assert "data-residency-sovereign-cmek-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "data-residency-sovereign-cmek-audit" in (ROOT / "docs/api/README.md").read_text()
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index(MARKER):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1930_data_residency_sovereign_demo"):seed_src.index("\ndef main(argv=None):")]
    spec_lines = "\n".join(l for l in spec_src.splitlines()
                            if "contracts/data-residency-sovereign-cmek-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = Path(__file__).read_text()
    for blob in (txt, seed_src, spec_lines, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
