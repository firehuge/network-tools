"""Tests for v18.20 Enterprise OT / ICS / Purdue-Model Segmentation, NERC CIP / IEC 62443 / NIST SP 800-82r3 & Safety-Instrumented System (SIS) Governance Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1820_ot_ics_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/ot-ics-nerc-cip-iec62443-audit"
TABLE = "k_ot_ics_iec62443_zones"
BANNED = "c" + "ov"
MARKER = "# ---------------- v18.20 enterprise OT / ICS"
COLUMNS = (
    "id", "org_id", "zone_code", "zone_name", "plant_site", "zone_owner", "purdue_level",
    "iec62443_target_sl", "iec62443_achieved_sl", "esp_dmz_enforced", "data_diode_unidirectional",
    "sis_physically_isolated", "tca_usb_scan_kiosk_enforced", "vendor_remote_mfa_recorded",
    "ot_passive_ids_enabled", "plc_firmware_inventoried_pct", "unpatched_kev_ot_assets",
    "last_cip010_baseline_date", "status", "notes", "created_at", "updated_at",
)
SUMMARY_KEYS = (
    "total_zones", "pass_count", "warn_count", "fail_count", "sl_gap_count",
    "esp_dmz_gap_count", "sis_isolation_gap_count", "tca_scan_gap_count", "vendor_mfa_gap_count",
    "passive_ids_gap_count", "baseline_overdue_count", "unpatched_kev_ot_assets_total",
    "avg_plc_firmware_inventoried_pct", "compliance_score_pct", "crosswalk_ids",
)
CROSSWALK = [
    "NIST-SP-800-82r3-OT-Security", "IEC-62443-3-3-SL1-SL4", "NERC-CIP-005-ESP",
    "NERC-CIP-007-Systems-Security", "NERC-CIP-010-Config-Baseline", "CISA-OT-CPGs",
]
SEED_CODES = ["OTZ-01", "OTZ-02", "OTZ-03", "OTZ-04", "OTZ-05", "OTZ-06"]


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
    kcontracts.ensure_ot_ics_iec62443_zones_table()
    c.execute("DELETE FROM k_ot_ics_iec62443_zones")


def _zone(c, code, name="Generic OT Zone", **kw):
    row = dict(
        org_id=1, zone_code=code, zone_name=name, plant_site="Example Plant",
        zone_owner="Example OT Owner", purdue_level="L2", iec62443_target_sl="SL2", iec62443_achieved_sl="SL2",
        esp_dmz_enforced=1, data_diode_unidirectional=1, sis_physically_isolated=1,
        tca_usb_scan_kiosk_enforced=1, vendor_remote_mfa_recorded=1, ot_passive_ids_enabled=1,
        plc_firmware_inventoried_pct=98.0, unpatched_kev_ot_assets=0, last_cip010_baseline_date=_ago(30),
        status="active", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_ot_ics_iec62443_zones(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(z for z in d["zones"] if z["zone_code"] == code)


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1820", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows():
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    mod.seed_1820_ot_ics_iec62443_demo(s, 1, {})
    mod.seed_1820_ot_ics_iec62443_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute(
        "SELECT * FROM k_ot_ics_iec62443_zones ORDER BY zone_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_ot_ics_iec62443_zones(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td


def test_schema_created_in_migrate_idempotently_and_static_sql():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(OT_ICS_IEC62443_ZONES_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.OT_ICS_IEC62443_ZONES_SCHEMA)
    scratch.executescript(kcontracts.OT_ICS_IEC62443_ZONES_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_ot_ics_iec62443_zones)").fetchall()]
    scratch.execute("INSERT INTO k_ot_ics_iec62443_zones(org_id, zone_code, zone_name) VALUES(1, 'U-1', 'Unique One')")
    scratch.execute("INSERT INTO k_ot_ics_iec62443_zones(org_id, zone_code, zone_name) VALUES(2, 'U-1', 'Other Org')")
    try:
        scratch.execute("INSERT INTO k_ot_ics_iec62443_zones(org_id, zone_code, zone_name) VALUES(1, 'U-1', 'Unique Two')")
        dup = False
    except sqlite3.IntegrityError:
        dup = True
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    block = src[src.index(MARKER):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block and 'f"ALTER' not in block
    assert "{TABLE" not in block and "{table" not in block


def test_seeded_demo_six_zones_two_fail_two_warn_two_pass(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        assert [r["zone_code"] for r in rows] == SEED_CODES
        assert len(rows) == 6
        assert all(not str(r["zone_code"]).startswith("RS-") for r in rows)
        main_src = inspect.getsource(mod.main)
        assert "seed_1820_ot_ics_iec62443_demo(s, org, A)" in main_src
        assert main_src.index("seed_1780_soc_siem_m2131_demo(s, org, A)") < main_src.index("seed_1820_ot_ics_iec62443_demo(s, org, A)")
    d = _get(TestClient(fastapi_app))
    m = {x["zone_code"]: x for x in d["zones"]}
    s = d["summary"]
    assert s["total_zones"] == 6
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["OTZ-01"]["verdict"] == "fail" and m["OTZ-02"]["verdict"] == "fail"
    assert m["OTZ-03"]["verdict"] == "warn" and m["OTZ-04"]["verdict"] == "warn"
    assert m["OTZ-05"]["verdict"] == "pass" and m["OTZ-06"]["verdict"] == "pass"
    assert m["OTZ-01"]["sl_gap"] and m["OTZ-01"]["sis_isolation_gap"] and m["OTZ-01"]["unpatched_kev_ot_assets"] == 4
    assert m["OTZ-02"]["esp_dmz_gap"] and not m["OTZ-02"]["sl_gap"]
    assert m["OTZ-03"]["tca_scan_gap"] and not m["OTZ-03"]["data_diode_gap"]
    assert m["OTZ-04"]["passive_ids_gap"] and m["OTZ-04"]["baseline_overdue"] and m["OTZ-04"]["days_since_cip010_baseline"] == 210
    assert m["OTZ-05"]["findings"] == [] and m["OTZ-06"]["findings"] == []


def test_summary_kpis_and_crosswalk_ids(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    d = _get(TestClient(fastapi_app))
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["sl_gap_count"] == 1
    assert s["esp_dmz_gap_count"] == 2
    assert s["sis_isolation_gap_count"] == 1
    assert s["tca_scan_gap_count"] == 2
    assert s["vendor_mfa_gap_count"] == 1
    assert s["passive_ids_gap_count"] == 2
    assert s["baseline_overdue_count"] == 2
    assert s["unpatched_kev_ot_assets_total"] == 4
    assert s["avg_plc_firmware_inventoried_pct"] == round((62 + 96 + 97 + 90 + 99 + 96) / 6, 1)
    assert s["compliance_score_pct"] == 50.0
    assert s["crosswalk_ids"] == CROSSWALK
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()


def test_query_filters(monkeypatch):
    seen = _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    client = TestClient(fastapi_app)
    d = _get(client, target_sl="SL3")
    assert [x["zone_code"] for x in d["zones"]] == ["OTZ-01", "OTZ-04"]
    assert d["filters"]["target_sl"] == "SL3"
    d = _get(client, target_sl="sl2")
    assert [x["zone_code"] for x in d["zones"]] == ["OTZ-02", "OTZ-03", "OTZ-06"]
    d = _get(client, target_sl="SL4")
    assert [x["zone_code"] for x in d["zones"]] == ["OTZ-05"]
    d = _get(client, status="remediation")
    assert [x["zone_code"] for x in d["zones"]] == ["OTZ-01", "OTZ-02"]
    d = _get(client, status="active")
    assert [x["zone_code"] for x in d["zones"]] == ["OTZ-03", "OTZ-04", "OTZ-05", "OTZ-06"]
    d = _get(client, status="archived")
    assert d["zones"] == [] and d["summary"]["total_zones"] == 0
    d = _get(client, esp_dmz_gap="true")
    assert [x["zone_code"] for x in d["zones"]] == ["OTZ-01", "OTZ-02"]
    d = _get(client, esp_dmz_gap="false")
    assert len(d["zones"]) == 4
    d = _get(client, sis_isolation_gap="true")
    assert [x["zone_code"] for x in d["zones"]] == ["OTZ-01"]
    d = _get(client, sis_isolation_gap="false")
    assert len(d["zones"]) == 5
    d = _get(client, tca_scan_gap="true")
    assert [x["zone_code"] for x in d["zones"]] == ["OTZ-01", "OTZ-03"]
    d = _get(client, tca_scan_gap="false")
    assert len(d["zones"]) == 4
    d = _get(client, vendor_mfa_gap="true")
    assert [x["zone_code"] for x in d["zones"]] == ["OTZ-01"]
    d = _get(client, vendor_mfa_gap="false")
    assert len(d["zones"]) == 5
    d = _get(client, target_sl="bogus", status="bogus", esp_dmz_gap="maybe")
    assert d["filters"] == {"target_sl": None, "status": None, "esp_dmz_gap": None,
                            "sis_isolation_gap": None, "tca_scan_gap": None, "vendor_mfa_gap": None}
    assert d["summary"]["total_zones"] == 6
    assert seen and seen[-1] == "compliance:read"


def test_verdict_rules_boundaries(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _zone(c, "Z-OK")
        _zone(c, "Z-SL", iec62443_target_sl="SL3", iec62443_achieved_sl="SL2")
        _zone(c, "Z-SL0", iec62443_target_sl="SL1", iec62443_achieved_sl="SL0")
        _zone(c, "Z-ABOVE", iec62443_achieved_sl="SL3")
        _zone(c, "Z-ESP", esp_dmz_enforced=0)
        _zone(c, "Z-SIS", sis_physically_isolated=0)
        _zone(c, "Z-MFA", vendor_remote_mfa_recorded=0)
        _zone(c, "Z-KEV", unpatched_kev_ot_assets=1)
        _zone(c, "Z-PLC79", plc_firmware_inventoried_pct=79.9)
        _zone(c, "Z-PLC80", plc_firmware_inventoried_pct=80.0)
        _zone(c, "Z-PLC95", plc_firmware_inventoried_pct=95.0)
        _zone(c, "Z-TCA", tca_usb_scan_kiosk_enforced=0)
        _zone(c, "Z-IDS", ot_passive_ids_enabled=0)
        _zone(c, "Z-DIODE-SL2", data_diode_unidirectional=0)
        _zone(c, "Z-DIODE-SL3", iec62443_target_sl="SL3", iec62443_achieved_sl="SL3", data_diode_unidirectional=0)
        _zone(c, "Z-BASE180", last_cip010_baseline_date=_ago(180))
        _zone(c, "Z-BASE181", last_cip010_baseline_date=_ago(181))
        _zone(c, "Z-BASE-NONE", last_cip010_baseline_date=None)
    d = _get(TestClient(fastapi_app))
    v = {x["zone_code"]: x["verdict"] for x in d["zones"]}
    for code in ("Z-OK", "Z-ABOVE", "Z-PLC95", "Z-DIODE-SL2", "Z-BASE180"):
        assert v[code] == "pass", code
    for code in ("Z-SL", "Z-SL0", "Z-ESP", "Z-SIS", "Z-MFA", "Z-KEV", "Z-PLC79"):
        assert v[code] == "fail", code
    for code in ("Z-PLC80", "Z-TCA", "Z-IDS", "Z-DIODE-SL3", "Z-BASE181", "Z-BASE-NONE"):
        assert v[code] == "warn", code
    assert _one(d, "Z-BASE-NONE")["days_since_cip010_baseline"] is None
    assert _one(d, "Z-DIODE-SL3")["data_diode_gap"] is True


def test_markdown_report(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "mmit-ot-ics-nerc-cip-iec62443-audit.md" in r.headers.get("content-disposition", "")
    txt = r.text
    assert txt.startswith("# Enterprise OT / ICS / Purdue-Model Segmentation")
    assert "Zones audited: 6 (pass 2, warn 2, fail 2)" in txt
    for code in SEED_CODES:
        assert code in txt
    assert "## Findings" in txt and "ot_iec62443_sl_below_target" in txt
    for cid in CROSSWALK:
        assert cid in txt


def test_empty_org_zero_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_ot_ics_iec62443_zones_table()
        c.execute("DROP TABLE IF EXISTS k_ot_ics_iec62443_zones")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_zones"] == 0 and s["compliance_score_pct"] == 100.0
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k not in ("compliance_score_pct", "crosswalk_ids"))
    assert d["zones"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_ot_ics_iec62443_zones)").fetchall()}
    assert cols == set(COLUMNS)
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "No findings." in r.text and "Zones audited: 0" in r.text


def test_openapi_spec_and_single_objects_registration(monkeypatch):
    _auth(monkeypatch)
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert apispec.PUBLIC[key]["kind"] == "object"
    assert key in apispec.SINGLE_OBJECTS
    assert key in apispec._EXTRA_TREES
    assert "ot-ics-nerc-cip-iec62443-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "ot-ics-nerc-cip-iec62443-audit" in (ROOT / "docs/api/README.md").read_text()


def test_new_sources_scrubbed(monkeypatch):
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index(MARKER):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1820_ot_ics_iec62443_demo"):seed_src.index("\ndef main(argv=None):")]
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines()
                         if "contracts/ot-ics-nerc-cip-iec62443-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = (ROOT / "tests/test_v1820_ot_ics_nerc_cip_iec62443_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
