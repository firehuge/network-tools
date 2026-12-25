"""Tests for v21.00 Enterprise NIST SP 800-82 Rev. 3 / IEC 62443 / NERC CIP OT & ICS Purdue-Level Segmentation, Jump-Host MFA, Unidirectional Data-Diode & Safety-PLC Air-Gap Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2100_ot_ics_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/ot-ics-iec62443-nerc-cip-purdue-audit"
TABLE = "k_ot_ics_purdue_zones"
BANNED = "c" + "ov"
MARKER = "# ---------------- v21.00 enterprise NIST SP 800-82 Rev. 3 / IEC 62443 / NERC CIP OT and ICS"
COLUMNS = (
    "id", "org_id", "zone_code", "zone_name", "purdue_level", "sector_profile", "plc_rtu_asset_count",
    "idmz_conduit_enforced", "jump_host_mfa_enforced", "safety_sis_isolated", "removable_media_kiosk_enforced",
    "direct_internet_egress_paths", "unpatched_critical_ics_cves", "passive_ot_sensor_pct",
    "last_esp_walkdown_date", "site_owner", "notes", "created_at", "updated_at",
)
SUMMARY_KEYS = (
    "total_zones", "total_plc_rtu_assets", "pass_count", "warn_count", "fail_count", "idmz_bypass_count",
    "jump_mfa_missing_count", "sis_unisolated_count", "media_kiosk_missing_count", "zones_with_internet_egress",
    "total_internet_egress_paths", "total_unpatched_critical_ics_cves", "avg_passive_ot_sensor_pct",
    "overall_status", "compliance_crosswalk",
)
CROSSWALK = [
    "NIST-SP-800-82-R3", "IEC-62443-3-3", "IEC-62443-2-1", "NERC-CIP-005-ESP",
    "NERC-CIP-007-R4", "NERC-CIP-010-TCA", "TSA-PIPELINE-SD02", "CISA-ICS-PURDUE",
]
SEED_CODES = ["OTZ-01", "OTZ-02", "OTZ-03", "OTZ-04", "OTZ-05", "OTZ-06"]
LEVELS = {"level_0_process", "level_1_basic_control", "level_2_supervisory", "level_3_site_ops", "level_3_5_idmz"}
SECTORS = {"electric_nerc_cip", "water_wastewater", "defense_manufacturing", "oil_gas_pipeline", "building_bms_hvac"}
BOOLS = ("idmz_conduit_enforced", "jump_host_mfa_enforced", "safety_sis_isolated", "removable_media_kiosk_enforced")

INSERT_SQL = (
    "INSERT INTO k_ot_ics_purdue_zones(org_id, zone_code, zone_name, purdue_level, sector_profile, "
    "plc_rtu_asset_count, idmz_conduit_enforced, jump_host_mfa_enforced, safety_sis_isolated, "
    "removable_media_kiosk_enforced, direct_internet_egress_paths, unpatched_critical_ics_cves, "
    "passive_ot_sensor_pct, last_esp_walkdown_date, site_owner, notes) "
    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
)
INSERT_COLS = (
    "org_id", "zone_code", "zone_name", "purdue_level", "sector_profile", "plc_rtu_asset_count",
    "idmz_conduit_enforced", "jump_host_mfa_enforced", "safety_sis_isolated", "removable_media_kiosk_enforced",
    "direct_internet_egress_paths", "unpatched_critical_ics_cves", "passive_ot_sensor_pct",
    "last_esp_walkdown_date", "site_owner", "notes",
)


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
    kcontracts.ensure_ot_ics_purdue_zones_table()
    c.execute("DELETE FROM k_ot_ics_purdue_zones")


def _zone(c, code, name="Generic OT Zone", **kw):
    row = dict(
        org_id=1, zone_code=code, zone_name=name, purdue_level="level_2_supervisory", sector_profile="water_wastewater",
        plc_rtu_asset_count=10, idmz_conduit_enforced=1, jump_host_mfa_enforced=1, safety_sis_isolated=1,
        removable_media_kiosk_enforced=1, direct_internet_egress_paths=0, unpatched_critical_ics_cves=0,
        passive_ot_sensor_pct=100.0, last_esp_walkdown_date=_ago(10), site_owner="Plant Operations", notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(z for z in d["zones"] if z["zone_code"] == code)


def _codes(d):
    return [x["zone_code"] for x in d["zones"]]


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2100_ot_ics", ROOT / "scripts" / "seed_full_demo.py")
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
        mod.seed_2100_ot_ics_purdue_zones_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_ot_ics_purdue_zones ORDER BY zone_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            c.execute(INSERT_SQL, tuple(r[k] for k in INSERT_COLS))
    return mod, rows, td


def test_auth_scope_and_schema_in_migrate(monkeypatch):
    assert TestClient(fastapi_app).get(URL).status_code in (401, 403)
    seen = _auth(monkeypatch)
    _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "ensure_ot_ics_purdue_zones_table()" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.OT_ICS_PURDUE_ZONES_SCHEMA)
    scratch.executescript(kcontracts.OT_ICS_PURDUE_ZONES_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_ot_ics_purdue_zones)").fetchall()]
    scratch.execute("INSERT INTO k_ot_ics_purdue_zones(org_id, zone_code, zone_name, purdue_level, sector_profile) VALUES(1, 'U-1', 'Unique One', 'level_0_process', 'electric_nerc_cip')")
    scratch.execute("INSERT INTO k_ot_ics_purdue_zones(org_id, zone_code, zone_name, purdue_level, sector_profile) VALUES(2, 'U-1', 'Other Org', 'level_0_process', 'electric_nerc_cip')")
    try:
        scratch.execute("INSERT INTO k_ot_ics_purdue_zones(org_id, zone_code, zone_name, purdue_level, sector_profile) VALUES(1, 'U-1', 'Unique Two', 'level_0_process', 'electric_nerc_cip')")
        dup = False
    except sqlite3.IntegrityError:
        dup = True
    defaults = scratch.execute("SELECT idmz_conduit_enforced, passive_ot_sensor_pct, site_owner, notes FROM k_ot_ics_purdue_zones WHERE org_id=1").fetchone()
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    assert tuple(defaults) == (0, 0.0, "", "")
    block = src[src.index(MARKER):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block and 'f"ALTER' not in block
    assert 'authenticate(request, "compliance:read")' in block
    assert "contracts:read" not in block
    assert "date.today()" in block and "utcnow" not in block


def test_empty_org_zero_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_ot_ics_purdue_zones_table()
        c.execute("DROP TABLE IF EXISTS k_ot_ics_purdue_zones")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_zones"] == 0 and s["overall_status"] == "pass"
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k not in ("overall_status", "compliance_crosswalk"))
    assert s["compliance_crosswalk"] == CROSSWALK
    assert d["zones"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_ot_ics_purdue_zones)").fetchall()}
    assert cols == set(COLUMNS)
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "No findings." in r.text and "Zones audited: 0" in r.text


def test_seeded_demo_idempotent_and_verdicts(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows(runs=3)
    with td:
        assert [r["zone_code"] for r in rows] == SEED_CODES
        assert {r["purdue_level"] for r in rows} == LEVELS
        assert {r["sector_profile"] for r in rows} == SECTORS
        main_src = inspect.getsource(mod.main)
        assert "seed_2100_ot_ics_purdue_zones_demo(s, org, A)" in main_src
        assert main_src.index("seed_2080_sox_itgc_financial_apps_demo(s, org, A)") < main_src.index("seed_2100_ot_ics_purdue_zones_demo(s, org, A)")
    d = _get(TestClient(fastapi_app))
    m = {x["zone_code"]: x for x in d["zones"]}
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_zones"] == 6
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    z1 = m["OTZ-01"]
    assert z1["status"] == "fail" and z1["purdue_level"] == "level_1_basic_control"
    assert z1["safety_sis_isolated"] == 0 and z1["direct_internet_egress_paths"] == 2 and z1["idmz_conduit_enforced"] == 0
    assert "safety_sis_unisolated" in z1["gaps"] and "direct_internet_egress_exposed" in z1["gaps"]
    assert "idmz_conduit_bypassed" in z1["gaps"]
    z2 = m["OTZ-02"]
    assert z2["status"] == "fail" and z2["purdue_level"] == "level_2_supervisory"
    assert z2["jump_host_mfa_enforced"] == 0 and z2["removable_media_kiosk_enforced"] == 0
    assert z2["walkdown_age_days"] == 410 and z2["passive_ot_sensor_pct"] == 72.0
    assert "ot_jump_host_mfa_missing" in z2["gaps"] and "removable_media_kiosk_missing" in z2["gaps"]
    assert "esp_walkdown_overdue" in z2["gaps"] and "passive_ot_monitoring_critical" in z2["gaps"]
    z3 = m["OTZ-03"]
    assert z3["status"] == "warn" and z3["purdue_level"] == "level_3_site_ops"
    assert z3["unpatched_critical_ics_cves"] == 3 and z3["passive_ot_sensor_pct"] == 89.5
    assert z3["gaps"] == ["passive_ot_monitoring_partial", "unpatched_critical_ics_cves"]
    z4 = m["OTZ-04"]
    assert z4["status"] == "warn" and z4["purdue_level"] == "level_3_5_idmz"
    assert z4["walkdown_age_days"] == 345 and z4["gaps"] == ["esp_walkdown_due_soon"]
    z5 = m["OTZ-05"]
    assert z5["status"] == "pass" and z5["purdue_level"] == "level_0_process"
    assert z5["passive_ot_sensor_pct"] == 100.0 and z5["walkdown_age_days"] == 30 and z5["gaps"] == []
    z6 = m["OTZ-06"]
    assert z6["status"] == "pass" and z6["purdue_level"] == "level_1_basic_control"
    assert z6["passive_ot_sensor_pct"] == 95.0 and z6["walkdown_age_days"] == 330 and z6["gaps"] == []
    assert all(z6[k] == 1 for k in BOOLS)
    assert z6["direct_internet_egress_paths"] == 0 and z6["unpatched_critical_ics_cves"] == 0
    assert s["overall_status"] == "fail"
    assert s["total_plc_rtu_assets"] == sum(r["plc_rtu_asset_count"] for r in rows)
    assert s["idmz_bypass_count"] == 1 and s["jump_mfa_missing_count"] == 1
    assert s["sis_unisolated_count"] == 1 and s["media_kiosk_missing_count"] == 1
    assert s["zones_with_internet_egress"] == 1 and s["total_internet_egress_paths"] == 2
    assert s["total_unpatched_critical_ics_cves"] == 3
    exp = round(sum(r["passive_ot_sensor_pct"] for r in rows) / 6, 1)
    assert s["avg_passive_ot_sensor_pct"] == exp
    assert d["as_of_date"] == dt.date.today().isoformat()

    mod2 = _load_seed()
    with tempfile.TemporaryDirectory() as t2:
        db = os.path.join(t2, "demo.db")
        sqlite3.connect(db).close()
        sd = mod2.Seeder(db)
        mod2.seed_2100_ot_ics_purdue_zones_demo(sd, 1, {})
        first = [tuple(r) for r in sd.db.execute("SELECT * FROM k_ot_ics_purdue_zones ORDER BY zone_code").fetchall()]
        mod2.seed_2100_ot_ics_purdue_zones_demo(sd, 1, {})
        mod2.seed_2100_ot_ics_purdue_zones_demo(sd, 1, {})
        again = [tuple(r) for r in sd.db.execute("SELECT * FROM k_ot_ics_purdue_zones ORDER BY zone_code").fetchall()]
        sd.db.close()
    assert len(first) == 6 and first == again


def test_all_seven_filters(monkeypatch):
    seen = _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    client = TestClient(fastapi_app)
    assert _codes(_get(client, purdue_level="level_1_basic_control")) == ["OTZ-01", "OTZ-06"]
    assert _codes(_get(client, purdue_level="LEVEL_2_SUPERVISORY")) == ["OTZ-02"]
    assert _codes(_get(client, purdue_level="level_0_process")) == ["OTZ-05"]
    assert _codes(_get(client, purdue_level="level_3_site_ops")) == ["OTZ-03"]
    assert _codes(_get(client, purdue_level="level_3_5_idmz")) == ["OTZ-04"]
    sectors = {}
    for r in rows:
        sectors.setdefault(r["sector_profile"], []).append(r["zone_code"])
    for sector, codes in sectors.items():
        assert _codes(_get(client, sector_profile=sector)) == sorted(codes), sector
    assert _codes(_get(client, sector_profile="WATER_WASTEWATER")) == ["OTZ-02"]
    assert _codes(_get(client, status="fail")) == ["OTZ-01", "OTZ-02"]
    assert _codes(_get(client, status="warn")) == ["OTZ-03", "OTZ-04"]
    assert _codes(_get(client, status="pass")) == ["OTZ-05", "OTZ-06"]
    for v in ("1", "true", "yes"):
        d = _get(client, internet_egress_only=v)
        assert _codes(d) == ["OTZ-01"], v
        assert d["filters"]["internet_egress_only"] is True
    for v in ("1", "true", "yes"):
        d = _get(client, sis_isolated_only=v)
        assert _codes(d) == ["OTZ-02", "OTZ-03", "OTZ-04", "OTZ-05", "OTZ-06"], v
        assert d["filters"]["sis_isolated_only"] is True
    for v in ("1", "true", "yes"):
        d = _get(client, unpatched_cves_only=v)
        assert _codes(d) == ["OTZ-03"], v
        assert d["filters"]["unpatched_cves_only"] is True
    d = _get(client, purdue_level="bogus", sector_profile="bogus", status="bogus",
             internet_egress_only="0", sis_isolated_only="no", unpatched_cves_only="false")
    assert d["summary"]["total_zones"] == 6
    assert d["filters"]["purdue_level"] is None and d["filters"]["internet_egress_only"] is None
    d = _get(client, status="pass", purdue_level="level_1_basic_control")
    assert _codes(d) == ["OTZ-06"]
    r = client.get(URL, params={"format": "md", "status": "pass"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/markdown")
    assert "OTZ-05" in r.text and "OTZ-06" in r.text and "OTZ-01" not in r.text
    r = client.get(URL, params={"format": "json"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/json")
    assert seen and seen[-1] == "compliance:read"


def test_exact_boundary_conditions(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _zone(c, "B-EXACT", passive_ot_sensor_pct=95.0, last_esp_walkdown_date=_ago(330))
        _zone(c, "B-PCT949", passive_ot_sensor_pct=94.9)
        _zone(c, "B-PCT80", passive_ot_sensor_pct=80.0)
        _zone(c, "B-PCT799", passive_ot_sensor_pct=79.9)
        _zone(c, "B-AGE331", last_esp_walkdown_date=_ago(331))
        _zone(c, "B-AGE365", last_esp_walkdown_date=_ago(365))
        _zone(c, "B-AGE366", last_esp_walkdown_date=_ago(366))
        _zone(c, "B-NODATE", last_esp_walkdown_date=None)
        _zone(c, "B-BADDATE", last_esp_walkdown_date="not-a-date")
    d = _get(TestClient(fastapi_app))
    x = _one(d, "B-EXACT")
    assert x["status"] == "pass" and x["gaps"] == [] and x["passive_ot_sensor_pct"] == 95.0
    assert x["walkdown_age_days"] == 330 and all(x[k] == 1 for k in BOOLS)
    assert x["direct_internet_egress_paths"] == 0 and x["unpatched_critical_ics_cves"] == 0
    assert _one(d, "B-PCT949")["status"] == "warn" and _one(d, "B-PCT949")["gaps"] == ["passive_ot_monitoring_partial"]
    assert _one(d, "B-PCT80")["status"] == "warn" and _one(d, "B-PCT80")["gaps"] == ["passive_ot_monitoring_partial"]
    assert _one(d, "B-PCT799")["status"] == "fail" and _one(d, "B-PCT799")["gaps"] == ["passive_ot_monitoring_critical"]
    assert _one(d, "B-AGE331")["status"] == "warn" and _one(d, "B-AGE331")["gaps"] == ["esp_walkdown_due_soon"]
    assert _one(d, "B-AGE365")["status"] == "warn" and _one(d, "B-AGE365")["walkdown_age_days"] == 365
    assert _one(d, "B-AGE365")["gaps"] == ["esp_walkdown_due_soon"]
    assert _one(d, "B-AGE366")["status"] == "fail" and "esp_walkdown_overdue" in _one(d, "B-AGE366")["gaps"]
    assert _one(d, "B-NODATE")["status"] == "fail" and _one(d, "B-NODATE")["walkdown_age_days"] is None
    assert "esp_walkdown_overdue" in _one(d, "B-NODATE")["gaps"]
    assert _one(d, "B-BADDATE")["status"] == "fail" and _one(d, "B-BADDATE")["walkdown_age_days"] is None


def test_gap_flags_for_ot_ics_failures(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _zone(c, "G-OK")
        _zone(c, "G-IDMZ", idmz_conduit_enforced=0)
        _zone(c, "G-JUMP", jump_host_mfa_enforced=0)
        _zone(c, "G-SIS", safety_sis_isolated=0)
        _zone(c, "G-MEDIA", removable_media_kiosk_enforced=0)
        _zone(c, "G-EGRESS", direct_internet_egress_paths=2)
        _zone(c, "G-CVE", unpatched_critical_ics_cves=3)
        _zone(c, "G-PCT", passive_ot_sensor_pct=50.0)
        _zone(c, "G-WALK", last_esp_walkdown_date=_ago(400))
        _zone(c, "G-MIXED", idmz_conduit_enforced=0, passive_ot_sensor_pct=90.0,
              last_esp_walkdown_date=_ago(340), unpatched_critical_ics_cves=1)
    d = _get(TestClient(fastapi_app))
    assert _one(d, "G-OK")["status"] == "pass" and _one(d, "G-OK")["gaps"] == []
    for code, gap in (("G-IDMZ", "idmz_conduit_bypassed"), ("G-JUMP", "ot_jump_host_mfa_missing"),
                      ("G-SIS", "safety_sis_unisolated"), ("G-MEDIA", "removable_media_kiosk_missing"),
                      ("G-EGRESS", "direct_internet_egress_exposed"), ("G-PCT", "passive_ot_monitoring_critical"),
                      ("G-WALK", "esp_walkdown_overdue")):
        x = _one(d, code)
        assert x["status"] == "fail" and gap in x["gaps"], code
    cve = _one(d, "G-CVE")
    assert cve["status"] == "warn" and cve["gaps"] == ["unpatched_critical_ics_cves"]
    mixed = _one(d, "G-MIXED")
    assert mixed["status"] == "fail"
    assert "idmz_conduit_bypassed" in mixed["gaps"]
    assert "passive_ot_monitoring_partial" in mixed["gaps"]
    assert "esp_walkdown_due_soon" in mixed["gaps"]
    assert "unpatched_critical_ics_cves" in mixed["gaps"]
    s = d["summary"]
    assert s["idmz_bypass_count"] == 2 and s["jump_mfa_missing_count"] == 1
    assert s["sis_unisolated_count"] == 1 and s["media_kiosk_missing_count"] == 1
    assert s["zones_with_internet_egress"] == 1 and s["total_internet_egress_paths"] == 2
    assert s["total_unpatched_critical_ics_cves"] == 4
    assert s["total_plc_rtu_assets"] == 100
    assert s["overall_status"] == "fail"
    client = TestClient(fastapi_app)
    assert "G-EGRESS" in _codes(_get(client, internet_egress_only="1"))
    assert "G-OK" not in _codes(_get(client, internet_egress_only="yes"))
    assert "G-SIS" not in _codes(_get(client, sis_isolated_only="true"))
    assert _codes(_get(client, unpatched_cves_only="1")) == ["G-CVE", "G-MIXED"]


def test_warn_only_overall_status(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _zone(c, "W-01", unpatched_critical_ics_cves=1)
        _zone(c, "W-02")
    d = _get(TestClient(fastapi_app))
    assert d["summary"]["overall_status"] == "warn"
    assert (d["summary"]["fail_count"], d["summary"]["warn_count"], d["summary"]["pass_count"]) == (0, 1, 1)


def test_multi_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _zone(c, "A-01", org_id=1)
        _zone(c, "A-02", org_id=1, direct_internet_egress_paths=1)
        _zone(c, "B-01", org_id=2, safety_sis_isolated=0)
        _zone(c, "B-02", org_id=2)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert _codes(d) == ["B-01", "B-02"]
    assert d["summary"]["total_zones"] == 2 and d["summary"]["zones_with_internet_egress"] == 0
    assert d["summary"]["sis_unisolated_count"] == 1
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert "B-01" in r.text and "A-01" not in r.text and "A-02" not in r.text
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _codes(d) == ["A-01", "A-02"]
    assert d["summary"]["zones_with_internet_egress"] == 1


def test_markdown_report(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "mmit-ot-ics-iec62443-nerc-cip-purdue-audit.md" in r.headers.get("content-disposition", "")
    txt = r.text
    assert txt.startswith("# Enterprise NIST SP 800-82 Rev. 3 / IEC 62443 / NERC CIP OT & ICS Purdue-Level Segmentation")
    assert "## Summary" in txt and "## Zones" in txt and "| Zone | Name |" in txt
    assert "Zones audited: 6 (pass 2, warn 2, fail 2)" in txt
    for code in SEED_CODES:
        assert code in txt
    assert "## Findings" in txt and "idmz_conduit_bypassed" in txt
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
    assert "ot-ics-iec62443-nerc-cip-purdue-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "ot-ics-iec62443-nerc-cip-purdue-audit" in (ROOT / "docs/api/README.md").read_text()
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index(MARKER):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_2100_ot_ics_purdue_zones_demo"):seed_src.index("\ndef main(argv=None):")]
    spec_lines = "\n".join(l for l in spec_src.splitlines()
                            if "contracts/ot-ics-iec62443-nerc-cip-purdue-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = Path(__file__).read_text()
    for blob in (txt, seed_src, spec_lines, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
