"""Tests for v19.70 Enterprise Hardware & ICT Supply-Chain Risk Management (C-SCRM / NDAA Sec. 889 / DFARS 252.246-7007 Counterfeit Parts / FIPS 140-3 Hardware Root of Trust) Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1970_cscrm_hw_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/cscrm-ndaa889-counterfeit-hw-audit"
TABLE = "k_cscrm_hardware_lots"
BANNED = "c" + "ov"
MARKER = "# ---------------- v19.70 enterprise hardware"
COLUMNS = (
    "id", "org_id", "lot_code", "lot_name", "hardware_category", "business_unit", "regime", "unit_count",
    "authorized_distributor_verified", "ndaa889_prohibited_oem_count", "hbom_attested_pct", "hw_rot_attestation_pct",
    "tamper_seal_chain_verified", "counterfeit_test_passed", "gidep_open_alerts", "last_provenance_audit_date",
    "owner_team", "notes", "created_at", "updated_at",
)
SUMMARY_KEYS = (
    "total_lots", "total_units", "pass_count", "warn_count", "fail_count", "ndaa889_violation_lots",
    "total_ndaa889_prohibited_oems", "total_gidep_open_alerts", "unauthorized_channel_lots",
    "counterfeit_failed_lots", "tamper_unverified_lots", "avg_hbom_attested_pct", "avg_hw_rot_attestation_pct",
    "overall_status", "compliance_crosswalk",
)
CROSSWALK = [
    "NIST-SP-800-161r1-SR-3", "NIST-SP-800-161r1-SR-6", "NIST-SP-800-161r1-SR-9", "NIST-SP-800-161r1-SR-11",
    "DFARS-252.246-7007", "NDAA-SEC-889", "SAE-AS5553", "FIPS-140-3",
]
SEED_CODES = ["SCM-01", "SCM-02", "SCM-03", "SCM-04", "SCM-05", "SCM-06"]
CATEGORIES = {"datacenter_server", "network_appliance", "crypto_hsm", "endpoint_workstation", "edge_sensor"}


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
    kcontracts.ensure_cscrm_hardware_lots_table()
    c.execute("DELETE FROM k_cscrm_hardware_lots")


def _lot(c, code, name="Generic Hardware Lot", **kw):
    row = dict(
        org_id=1, lot_code=code, lot_name=name, hardware_category="datacenter_server", business_unit="Infrastructure",
        regime="enterprise_nist_161", unit_count=10, authorized_distributor_verified=1, ndaa889_prohibited_oem_count=0,
        hbom_attested_pct=98.0, hw_rot_attestation_pct=99.0, tamper_seal_chain_verified=1, counterfeit_test_passed=1,
        gidep_open_alerts=0, last_provenance_audit_date=_ago(5), owner_team="Supply Chain", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_cscrm_hardware_lots(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(z for z in d["lots"] if z["lot_code"] == code)


def _codes(d):
    return [x["lot_code"] for x in d["lots"]]


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1970", ROOT / "scripts" / "seed_full_demo.py")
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
        mod.seed_1970_cscrm_hardware_lots_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_cscrm_hardware_lots ORDER BY lot_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_cscrm_hardware_lots(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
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
    assert "c.executescript(CSCRM_HARDWARE_LOTS_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.CSCRM_HARDWARE_LOTS_SCHEMA)
    scratch.executescript(kcontracts.CSCRM_HARDWARE_LOTS_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_cscrm_hardware_lots)").fetchall()]
    scratch.execute("INSERT INTO k_cscrm_hardware_lots(org_id, lot_code, lot_name, hardware_category, business_unit, regime) VALUES(1, 'U-1', 'Unique One', 'crypto_hsm', 'Sec', 'enterprise_nist_161')")
    scratch.execute("INSERT INTO k_cscrm_hardware_lots(org_id, lot_code, lot_name, hardware_category, business_unit, regime) VALUES(2, 'U-1', 'Other Org', 'crypto_hsm', 'Sec', 'enterprise_nist_161')")
    try:
        scratch.execute("INSERT INTO k_cscrm_hardware_lots(org_id, lot_code, lot_name, hardware_category, business_unit, regime) VALUES(1, 'U-1', 'Unique Two', 'crypto_hsm', 'Sec', 'enterprise_nist_161')")
        dup = False
    except sqlite3.IntegrityError:
        dup = True
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    block = src[src.index(MARKER):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block and 'f"ALTER' not in block
    assert 'authenticate(request, "compliance:read")' in block


def test_empty_org_zero_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_cscrm_hardware_lots_table()
        c.execute("DROP TABLE IF EXISTS k_cscrm_hardware_lots")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_lots"] == 0 and s["overall_status"] == "pass"
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k not in ("overall_status", "compliance_crosswalk"))
    assert s["compliance_crosswalk"] == CROSSWALK
    assert d["lots"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_cscrm_hardware_lots)").fetchall()}
    assert cols == set(COLUMNS)
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "No findings." in r.text and "Lots audited: 0" in r.text


def test_seeded_demo_idempotent_and_verdicts(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows(runs=3)
    with td:
        assert [r["lot_code"] for r in rows] == SEED_CODES
        assert {r["hardware_category"] for r in rows} == CATEGORIES
        main_src = inspect.getsource(mod.main)
        assert "seed_1970_cscrm_hardware_lots_demo(s, org, A)" in main_src
        assert main_src.index("seed_1940_cloud_cspm_accounts_demo(s, org, A)") < main_src.index("seed_1970_cscrm_hardware_lots_demo(s, org, A)")
    d = _get(TestClient(fastapi_app))
    m = {x["lot_code"]: x for x in d["lots"]}
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_lots"] == 6
    assert s["total_units"] == sum(r["unit_count"] for r in rows)
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["SCM-01"]["status"] == "fail" and m["SCM-02"]["status"] == "fail"
    assert m["SCM-03"]["status"] == "warn" and m["SCM-04"]["status"] == "warn"
    assert m["SCM-05"]["status"] == "pass" and m["SCM-06"]["status"] == "pass"
    assert s["overall_status"] == "fail"
    assert "ndaa889_prohibited_oem_present" in m["SCM-01"]["gaps"]
    assert "unauthorized_distributor_channel" in m["SCM-01"]["gaps"]
    assert "gidep_alerts_unresolved" in m["SCM-02"]["gaps"]
    assert "counterfeit_inspection_failed" in m["SCM-02"]["gaps"]
    assert "hbom_attestation_critical" in m["SCM-02"]["gaps"]
    assert "hbom_attestation_partial" in m["SCM-03"]["gaps"] and "hw_rot_attestation_partial" in m["SCM-03"]["gaps"]
    assert m["SCM-04"]["gaps"] == ["provenance_audit_aging"] and m["SCM-04"]["audit_age_days"] == 120
    assert m["SCM-05"]["gaps"] == [] and m["SCM-06"]["gaps"] == []
    assert m["SCM-06"]["hbom_attested_pct"] == 95.0 and m["SCM-06"]["hw_rot_attestation_pct"] == 95.0
    assert m["SCM-06"]["audit_age_days"] == 90
    assert s["ndaa889_violation_lots"] == 1 and s["total_ndaa889_prohibited_oems"] == 3
    assert s["total_gidep_open_alerts"] == 2
    assert s["unauthorized_channel_lots"] == 1
    assert s["counterfeit_failed_lots"] == 1
    assert s["tamper_unverified_lots"] == 0
    exp_h = round(sum(r["hbom_attested_pct"] for r in rows) / 6, 1)
    exp_r = round(sum(r["hw_rot_attestation_pct"] for r in rows) / 6, 1)
    assert s["avg_hbom_attested_pct"] == exp_h and s["avg_hw_rot_attestation_pct"] == exp_r
    assert d["as_of_date"] == dt.date.today().isoformat()

    mod2 = _load_seed()
    with tempfile.TemporaryDirectory() as t2:
        db = os.path.join(t2, "demo.db")
        sqlite3.connect(db).close()
        sd = mod2.Seeder(db)
        mod2.seed_1970_cscrm_hardware_lots_demo(sd, 1, {})
        first = [tuple(r) for r in sd.db.execute("SELECT * FROM k_cscrm_hardware_lots ORDER BY lot_code").fetchall()]
        mod2.seed_1970_cscrm_hardware_lots_demo(sd, 1, {})
        mod2.seed_1970_cscrm_hardware_lots_demo(sd, 1, {})
        again = [tuple(r) for r in sd.db.execute("SELECT * FROM k_cscrm_hardware_lots ORDER BY lot_code").fetchall()]
        sd.db.close()
    assert len(first) == 6 and first == again


def test_all_seven_filters(monkeypatch):
    seen = _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    client = TestClient(fastapi_app)
    assert _codes(_get(client, hardware_category="crypto_hsm")) == ["SCM-03", "SCM-05"]
    assert _codes(_get(client, hardware_category="EDGE_SENSOR")) == ["SCM-06"]
    assert _codes(_get(client, hardware_category="datacenter_server")) == ["SCM-02"]
    assert _codes(_get(client, hardware_category="network_appliance")) == ["SCM-01"]
    assert _codes(_get(client, hardware_category="endpoint_workstation")) == ["SCM-04"]
    assert _codes(_get(client, business_unit="Security Engineering")) == ["SCM-03", "SCM-05"]
    assert _codes(_get(client, business_unit="field operations")) == ["SCM-06"]
    assert _codes(_get(client, regime="critical_infra")) == ["SCM-02", "SCM-06"]
    assert _codes(_get(client, regime="federal_dfars_ndaa889")) == ["SCM-01", "SCM-05"]
    assert _codes(_get(client, regime="enterprise_nist_161")) == ["SCM-03"]
    assert _codes(_get(client, regime="commercial_soc2")) == ["SCM-04"]
    assert _codes(_get(client, status="fail")) == ["SCM-01", "SCM-02"]
    assert _codes(_get(client, status="warn")) == ["SCM-03", "SCM-04"]
    assert _codes(_get(client, status="pass")) == ["SCM-05", "SCM-06"]
    for v in ("1", "true", "yes"):
        d = _get(client, authorized_only=v)
        assert _codes(d) == ["SCM-02", "SCM-03", "SCM-04", "SCM-05", "SCM-06"], v
        assert d["filters"]["authorized_only"] is True
    for v in ("1", "true", "yes"):
        d = _get(client, ndaa889_violation_only=v)
        assert _codes(d) == ["SCM-01"], v
        assert d["filters"]["ndaa889_violation_only"] is True
    d = _get(client, hardware_category="bogus", regime="bogus", status="bogus", authorized_only="0")
    assert d["summary"]["total_lots"] == 6
    assert d["filters"]["hardware_category"] is None and d["filters"]["authorized_only"] is None
    d = _get(client, status="fail", regime="critical_infra")
    assert _codes(d) == ["SCM-02"]
    r = client.get(URL, params={"format": "md", "status": "pass"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/markdown")
    assert "SCM-05" in r.text and "SCM-06" in r.text and "SCM-01" not in r.text
    assert seen and seen[-1] == "compliance:read"


def test_exact_boundary_conditions(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _lot(c, "B-EXACT", hbom_attested_pct=95.0, hw_rot_attestation_pct=95.0, last_provenance_audit_date=_ago(90))
        _lot(c, "B-HBOM949", hbom_attested_pct=94.9)
        _lot(c, "B-ROT949", hw_rot_attestation_pct=94.9)
        _lot(c, "B-AGE91", last_provenance_audit_date=_ago(91))
        _lot(c, "B-AGE180", last_provenance_audit_date=_ago(180))
        _lot(c, "B-HBOM80", hbom_attested_pct=80.0)
        _lot(c, "B-ROT85", hw_rot_attestation_pct=85.0)
        _lot(c, "B-HBOM799", hbom_attested_pct=79.9)
        _lot(c, "B-ROT849", hw_rot_attestation_pct=84.9)
        _lot(c, "B-AGE181", last_provenance_audit_date=_ago(181))
        _lot(c, "B-NODATE", last_provenance_audit_date=None)
        _lot(c, "B-BADDATE", last_provenance_audit_date="not-a-date")
    d = _get(TestClient(fastapi_app))
    x = _one(d, "B-EXACT")
    assert x["status"] == "pass" and x["gaps"] == [] and x["audit_age_days"] == 90
    assert _one(d, "B-HBOM949")["status"] == "warn" and _one(d, "B-HBOM949")["gaps"] == ["hbom_attestation_partial"]
    assert _one(d, "B-ROT949")["status"] == "warn" and _one(d, "B-ROT949")["gaps"] == ["hw_rot_attestation_partial"]
    assert _one(d, "B-AGE91")["status"] == "warn" and _one(d, "B-AGE91")["gaps"] == ["provenance_audit_aging"]
    assert _one(d, "B-AGE180")["status"] == "warn"
    assert _one(d, "B-HBOM80")["status"] == "warn" and _one(d, "B-ROT85")["status"] == "warn"
    assert _one(d, "B-HBOM799")["status"] == "fail" and "hbom_attestation_critical" in _one(d, "B-HBOM799")["gaps"]
    assert _one(d, "B-ROT849")["status"] == "fail" and "hw_rot_attestation_critical" in _one(d, "B-ROT849")["gaps"]
    assert _one(d, "B-AGE181")["status"] == "fail" and "provenance_audit_overdue" in _one(d, "B-AGE181")["gaps"]
    assert _one(d, "B-NODATE")["status"] == "fail" and _one(d, "B-NODATE")["audit_age_days"] is None
    assert _one(d, "B-BADDATE")["status"] == "fail" and _one(d, "B-BADDATE")["audit_age_days"] is None


def test_gap_flags_for_supply_chain_failures(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _lot(c, "G-OK")
        _lot(c, "G-NDAA", ndaa889_prohibited_oem_count=2)
        _lot(c, "G-UNAUTH", authorized_distributor_verified=0)
        _lot(c, "G-GIDEP", gidep_open_alerts=1)
        _lot(c, "G-CFT", counterfeit_test_passed=0)
        _lot(c, "G-TAMPER", tamper_seal_chain_verified=0)
        _lot(c, "G-MIXED", authorized_distributor_verified=0, hbom_attested_pct=90.0, last_provenance_audit_date=_ago(100))
    d = _get(TestClient(fastapi_app))
    assert _one(d, "G-OK")["status"] == "pass" and _one(d, "G-OK")["gaps"] == []
    for code, gap in (("G-NDAA", "ndaa889_prohibited_oem_present"), ("G-UNAUTH", "unauthorized_distributor_channel"),
                      ("G-GIDEP", "gidep_alerts_unresolved"), ("G-CFT", "counterfeit_inspection_failed"),
                      ("G-TAMPER", "tamper_chain_unverified")):
        x = _one(d, code)
        assert x["status"] == "fail" and gap in x["gaps"], code
    mixed = _one(d, "G-MIXED")
    assert mixed["status"] == "fail"
    assert "unauthorized_distributor_channel" in mixed["gaps"]
    assert "hbom_attestation_partial" in mixed["gaps"] and "provenance_audit_aging" in mixed["gaps"]
    s = d["summary"]
    assert s["ndaa889_violation_lots"] == 1 and s["total_ndaa889_prohibited_oems"] == 2
    assert s["unauthorized_channel_lots"] == 2 and s["total_gidep_open_alerts"] == 1
    assert s["counterfeit_failed_lots"] == 1 and s["tamper_unverified_lots"] == 1
    assert s["overall_status"] == "fail"


def test_multi_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _lot(c, "A-01", org_id=1)
        _lot(c, "A-02", org_id=1, ndaa889_prohibited_oem_count=1)
        _lot(c, "B-01", org_id=2, authorized_distributor_verified=0)
        _lot(c, "B-02", org_id=2)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert _codes(d) == ["B-01", "B-02"]
    assert d["summary"]["total_lots"] == 2 and d["summary"]["ndaa889_violation_lots"] == 0
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert "B-01" in r.text and "A-01" not in r.text and "A-02" not in r.text
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _codes(d) == ["A-01", "A-02"]
    assert d["summary"]["ndaa889_violation_lots"] == 1


def test_markdown_report(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "mmit-cscrm-ndaa889-counterfeit-hw-audit.md" in r.headers.get("content-disposition", "")
    txt = r.text
    assert txt.startswith("# Enterprise Hardware & ICT Supply-Chain Risk Management")
    assert "## Summary" in txt and "## Lots" in txt and "| Lot | Name |" in txt
    assert "Lots audited: 6 (pass 2, warn 2, fail 2)" in txt
    for code in SEED_CODES:
        assert code in txt
    assert "## Findings" in txt and "ndaa889_prohibited_oem_present" in txt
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
    assert "cscrm-ndaa889-counterfeit-hw-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "cscrm-ndaa889-counterfeit-hw-audit" in (ROOT / "docs/api/README.md").read_text()
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index(MARKER):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1970_cscrm_hardware_lots_demo"):seed_src.index("\ndef main(argv=None):")]
    spec_lines = "\n".join(l for l in spec_src.splitlines()
                            if "contracts/cscrm-ndaa889-counterfeit-hw-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = Path(__file__).read_text()
    for blob in (txt, seed_src, spec_lines, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
