"""Tests for v14.40 TISAX (VDA ISA 6.0) Automotive / Manufacturing Information Security & ISO/SAE 21434 Vehicle CSMS / UNECE WP.29 R155-R156 Supplier Auditor."""
import datetime as dt
import importlib.util
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1440_tisax_csms_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/tisax-vda-iso21434-csms-audit"
TABLE = "k_tisax_vda_csms_suppliers"
BANNED = "c" + "ov"
COLUMNS = (
    "id", "org_id", "supplier_code", "supplier_name", "supply_tier", "enx_scope_id",
    "required_al_level", "achieved_al_level", "tisax_label_expiry",
    "prototype_protection_required", "prototype_protection_verified",
    "iso21434_csms_certified", "unece_r155_r156_compliant", "tara_last_updated_date",
    "open_major_nonconformities", "owner_name", "notes", "created_at",
)
SUMMARY_KEYS = (
    "total_suppliers", "pass_count", "warn_count", "fail_count", "al_shortfall_count",
    "expired_label_count", "expiring_90d_count", "major_nc_total", "prototype_gap_count",
    "csms_gap_count", "unece_gap_count", "overdue_tara_count", "avg_readiness_score",
)
CROSSWALK = [
    "TISAX-VDA-ISA-6.0", "ENX-TISAX-AL3-Label", "VDA-Prototype-Protection",
    "ISO-SAE-21434-CSMS", "UNECE-WP29-R155-R156",
]
SEED_CODES = ["TSX-01", "TSX-02", "TSX-03", "TSX-04", "TSX-05", "TSX-06"]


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
    kcontracts.ensure_tisax_vda_csms_table()
    c.execute("DELETE FROM k_tisax_vda_csms_suppliers")


def _sup(c, code, name="Generic Automotive Supplier", **kw):
    row = dict(
        org_id=1, supplier_code=code, supplier_name=name, supply_tier="tier1_ecu", enx_scope_id="S0X0X0",
        required_al_level="AL3", achieved_al_level="AL3", tisax_label_expiry=_shift(400),
        prototype_protection_required=0, prototype_protection_verified=0,
        iso21434_csms_certified=1, unece_r155_r156_compliant=1, tara_last_updated_date=_shift(-30),
        open_major_nonconformities=0, owner_name="Example Supplier Security Owner", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_tisax_vda_csms_suppliers(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["suppliers"] if p["supplier_code"] == code)


def _codes(d, code):
    return {f["code"]: f["severity"] for f in _one(d, code)["findings"]}


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1440", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows():
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    mod.seed_1440_tisax_vda_csms_demo(s, 1, {})
    mod.seed_1440_tisax_vda_csms_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_tisax_vda_csms_suppliers ORDER BY supplier_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_tisax_vda_csms_suppliers(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td


def test_migration_creates_table_and_schema_is_static():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(TISAX_CSMS_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.TISAX_CSMS_SCHEMA)
    scratch.executescript(kcontracts.TISAX_CSMS_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_tisax_vda_csms_suppliers)").fetchall()]
    scratch.execute("INSERT INTO k_tisax_vda_csms_suppliers(org_id, supplier_code, supplier_name) VALUES(1, 'TSX-X', 'A')")
    scratch.execute("INSERT INTO k_tisax_vda_csms_suppliers(org_id, supplier_code, supplier_name) VALUES(2, 'TSX-X', 'B')")
    dup = False
    try:
        scratch.execute("INSERT INTO k_tisax_vda_csms_suppliers(org_id, supplier_code, supplier_name) VALUES(1, 'TSX-X', 'C')")
    except sqlite3.IntegrityError:
        dup = True
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    block = src[src.index("TISAX_CSMS_SCHEMA = "):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block
    assert "{TABLE" not in block


def test_empty_org(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_tisax_vda_csms_suppliers")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_suppliers"] == 0 and s["avg_readiness_score"] == 100.0
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k != "avg_readiness_score")
    assert d["suppliers"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_tisax_vda_csms_suppliers)").fetchall()}
    assert cols == set(COLUMNS)


def test_seeded_demo_six_suppliers(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    assert [r["supplier_code"] for r in rows] == SEED_CODES
    assert len(rows) == 6
    assert all(not str(r["supplier_code"]).startswith("RS-") for r in rows)
    d = _get(TestClient(fastapi_app))
    m = {x["supplier_code"]: x for x in d["suppliers"]}
    assert d["summary"]["total_suppliers"] == 6
    assert m["TSX-01"]["status"] == "fail" and m["TSX-02"]["status"] == "fail"
    assert m["TSX-03"]["status"] == "warn" and m["TSX-04"]["status"] == "warn"
    assert m["TSX-05"]["status"] == "pass" and m["TSX-06"]["status"] == "pass"
    s = d["summary"]
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["TSX-01"]["supplier_name"] == "ApexDrive Autonomous ECU GmbH"
    assert m["TSX-01"]["supply_tier"] == "tier1_ecu" and m["TSX-01"]["enx_scope_id"] == "S8M4K1"
    assert m["TSX-01"]["required_al_level"] == "AL3" and m["TSX-01"]["achieved_al_level"] == "AL2"
    assert m["TSX-01"]["days_until_label_expiry"] == -20
    assert m["TSX-01"]["open_major_nonconformities"] == 2
    assert m["TSX-01"]["score"] == 0
    assert _codes(d, "TSX-01") == {
        "tisax_assessment_level_below_required": "critical",
        "tisax_enx_label_expired_or_missing": "critical",
        "open_tisax_major_nonconformities": "critical",
        "vda_prototype_protection_label_missing": "critical",
        "iso21434_vehicle_csms_uncertified": "high",
        "unece_r155_r156_csms_sums_gap": "high",
        "iso21434_tara_overdue": "high",
    }
    assert m["TSX-02"]["supplier_name"] == "Horizon Concept Prototype Studio"
    assert m["TSX-02"]["supply_tier"] == "prototype_lab" and m["TSX-02"]["enx_scope_id"] == "S9P2L7"
    assert m["TSX-02"]["score"] == 45
    assert _codes(d, "TSX-02") == {
        "open_tisax_major_nonconformities": "critical",
        "vda_prototype_protection_label_missing": "critical",
    }
    assert m["TSX-03"]["supplier_name"] == "VoltCore Traction Battery Systems"
    assert m["TSX-03"]["supply_tier"] == "tier1_powertrain"
    assert m["TSX-03"]["days_until_label_expiry"] == 45
    assert m["TSX-03"]["days_since_tara"] == 400
    assert m["TSX-03"]["score"] == 75
    assert _codes(d, "TSX-03") == {
        "tisax_enx_label_expiring_within_90_days": "medium",
        "iso21434_tara_overdue": "high",
    }
    assert m["TSX-04"]["supplier_name"] == "PrecisionCast Chassis Components"
    assert m["TSX-04"]["required_al_level"] == "AL2" and m["TSX-04"]["achieved_al_level"] == "AL2"
    assert m["TSX-04"]["score"] == 80
    assert _codes(d, "TSX-04") == {"iso21434_vehicle_csms_uncertified": "high"}
    assert m["TSX-05"]["supplier_name"] == "Meridian Electric Mobility OEM"
    assert m["TSX-05"]["supply_tier"] == "oem" and m["TSX-05"]["score"] == 100 and m["TSX-05"]["findings"] == []
    assert m["TSX-06"]["supplier_name"] == "Silicore Automotive Radar Tier-1"
    assert m["TSX-06"]["score"] == 100 and m["TSX-06"]["findings"] == []
    assert s["al_shortfall_count"] == 1
    assert s["expired_label_count"] == 1
    assert s["expiring_90d_count"] == 1
    assert s["major_nc_total"] == 3
    assert s["prototype_gap_count"] == 2
    assert s["csms_gap_count"] == 2
    assert s["unece_gap_count"] == 1
    assert s["overdue_tara_count"] == 2
    assert s["avg_readiness_score"] == round((0 + 45 + 75 + 80 + 100 + 100) / 6, 1)
    td.cleanup()


def test_filters(monkeypatch):
    _auth(monkeypatch)
    _seed_demo_rows()
    client = TestClient(fastapi_app)
    d = _get(client, supply_tier="prototype_lab")
    assert [x["supplier_code"] for x in d["suppliers"]] == ["TSX-02"]
    d = _get(client, supply_tier="tier1_ecu")
    assert [x["supplier_code"] for x in d["suppliers"]] == ["TSX-01", "TSX-06"]
    d = _get(client, status="fail")
    assert [x["supplier_code"] for x in d["suppliers"]] == ["TSX-01", "TSX-02"]
    d = _get(client, status="warn")
    assert [x["supplier_code"] for x in d["suppliers"]] == ["TSX-03", "TSX-04"]
    d = _get(client, status="pass")
    assert [x["supplier_code"] for x in d["suppliers"]] == ["TSX-05", "TSX-06"]
    d = _get(client, required_al_level="AL2")
    assert [x["supplier_code"] for x in d["suppliers"]] == ["TSX-04"]
    d = _get(client, required_al_level="al3")
    assert len(d["suppliers"]) == 5
    d = _get(client, iso21434_csms_certified="false")
    assert [x["supplier_code"] for x in d["suppliers"]] == ["TSX-01", "TSX-04"]
    d = _get(client, iso21434_csms_certified="true")
    assert [x["supplier_code"] for x in d["suppliers"]] == ["TSX-02", "TSX-03", "TSX-05", "TSX-06"]
    d = _get(client, has_major_nonconformity="true")
    assert [x["supplier_code"] for x in d["suppliers"]] == ["TSX-01", "TSX-02"]
    d = _get(client, has_major_nonconformity="false")
    assert [x["supplier_code"] for x in d["suppliers"]] == ["TSX-03", "TSX-04", "TSX-05", "TSX-06"]
    d = _get(client, q="apexdrive")
    assert [x["supplier_code"] for x in d["suppliers"]] == ["TSX-01"]
    d = _get(client, q="s7r3x8")
    assert [x["supplier_code"] for x in d["suppliers"]] == ["TSX-06"]
    d = _get(client, q="MERIDIAN OEM")
    assert [x["supplier_code"] for x in d["suppliers"]] == ["TSX-05"]
    d = _get(client, q="tsx-0")
    assert len(d["suppliers"]) == 6


def test_markdown_rendering(monkeypatch):
    _auth(monkeypatch)
    _seed_demo_rows()
    client = TestClient(fastapi_app)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    assert "tisax-vda-iso21434-csms-audit.md" in r.headers.get("content-disposition", "")
    body = r.text
    assert body.startswith("# TISAX (VDA ISA 6.0)")
    for code in SEED_CODES:
        assert code in body
    assert "## Findings" in body and "## Crosswalk" in body
    for cid in CROSSWALK:
        assert cid in body
    assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "status": "pass"})
    assert "TSX-05" in r.text and "TSX-01" not in r.text


def test_scoring_rules_and_boundaries(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _sup(c, "B-OK")
        _sup(c, "B-AL", achieved_al_level="AL2", required_al_level="AL3")
        _sup(c, "B-AL1", achieved_al_level="AL3", required_al_level="AL2")
        _sup(c, "B-EXP", tisax_label_expiry=_shift(-1))
        _sup(c, "B-MISS", tisax_label_expiry=None)
        _sup(c, "B-TODAY", tisax_label_expiry=_shift(0))
        _sup(c, "B-90", tisax_label_expiry=_shift(90))
        _sup(c, "B-91", tisax_label_expiry=_shift(91))
        _sup(c, "B-NC", open_major_nonconformities=1)
        _sup(c, "B-PROTO", prototype_protection_required=1, prototype_protection_verified=0)
        _sup(c, "B-PROTOOK", prototype_protection_required=1, prototype_protection_verified=1)
        _sup(c, "B-CSMS", iso21434_csms_certified=0)
        _sup(c, "B-UNECE", unece_r155_r156_compliant=0)
        _sup(c, "B-TARA", tara_last_updated_date=_shift(-366))
        _sup(c, "B-TARA365", tara_last_updated_date=_shift(-365))
        _sup(c, "B-TARAMISS", tara_last_updated_date=None)
        _sup(c, "B-WARNLOW", iso21434_csms_certified=0, unece_r155_r156_compliant=0, tara_last_updated_date=_shift(-400))
    d = _get(TestClient(fastapi_app))
    assert _one(d, "B-OK")["status"] == "pass" and _one(d, "B-OK")["score"] == 100
    assert _one(d, "B-AL")["score"] == 65 and _one(d, "B-AL")["status"] == "fail"
    assert _codes(d, "B-AL") == {"tisax_assessment_level_below_required": "critical"}
    assert _one(d, "B-AL1")["status"] == "pass" and _one(d, "B-AL1")["al_shortfall"] is False
    assert _one(d, "B-EXP")["score"] == 70 and _one(d, "B-EXP")["status"] == "fail"
    assert _one(d, "B-EXP")["days_until_label_expiry"] == -1
    assert _codes(d, "B-EXP")["tisax_enx_label_expired_or_missing"] == "critical"
    assert _codes(d, "B-MISS")["tisax_enx_label_expired_or_missing"] == "critical"
    assert _one(d, "B-MISS")["days_until_label_expiry"] is None
    assert _one(d, "B-TODAY")["score"] == 90 and _one(d, "B-TODAY")["status"] == "warn"
    assert _codes(d, "B-TODAY") == {"tisax_enx_label_expiring_within_90_days": "medium"}
    assert _one(d, "B-90")["score"] == 90 and _one(d, "B-90")["expiring_90d"] is True
    assert _one(d, "B-91")["status"] == "pass" and _one(d, "B-91")["score"] == 100
    assert _one(d, "B-NC")["score"] == 70 and _one(d, "B-NC")["status"] == "fail"
    assert _one(d, "B-PROTO")["score"] == 75 and _one(d, "B-PROTO")["status"] == "fail"
    assert _one(d, "B-PROTOOK")["status"] == "pass"
    assert _one(d, "B-CSMS")["score"] == 80 and _one(d, "B-CSMS")["status"] == "warn"
    assert _one(d, "B-UNECE")["score"] == 85 and _one(d, "B-UNECE")["status"] == "warn"
    assert _one(d, "B-TARA")["score"] == 85 and _one(d, "B-TARA")["status"] == "warn"
    assert _one(d, "B-TARA")["days_since_tara"] == 366
    assert _one(d, "B-TARA365")["status"] == "pass" and _one(d, "B-TARA365")["overdue_tara"] is False
    assert _codes(d, "B-TARAMISS")["iso21434_tara_overdue"] == "high"
    # -20 -15 -15 = 50, no critical, score below 60 => fail
    assert _one(d, "B-WARNLOW")["score"] == 50 and _one(d, "B-WARNLOW")["status"] == "fail"
    assert _one(d, "B-WARNLOW")["critical_findings"] == 0


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def test_table_recreation_after_drop(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _sup(c, "E-01")
        c.execute("DROP TABLE k_tisax_vda_csms_suppliers")
    d = _get(TestClient(fastapi_app))
    assert d["summary"]["total_suppliers"] == 0
    kcontracts.ensure_tisax_vda_csms_table()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_tisax_vda_csms_suppliers)").fetchall()}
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
    txt = txt[txt.index("TISAX_CSMS_SCHEMA = "):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1440_tisax_vda_csms_demo"):seed_src.index("def main(argv=None):")]
    spec_src = "\n".join(
        l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines()
        if "contracts/tisax-vda-iso21434-csms-audit" in l and not l.startswith("SINGLE_OBJECTS")
    )
    test_src = (ROOT / "tests/test_v1440_tisax_vda_iso21434_csms_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
    assert "tisax-vda-iso21434-csms-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "tisax-vda-iso21434-csms-audit" in (ROOT / "docs/api/README.md").read_text()
