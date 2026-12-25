"""Tests for v15.10 NDAA Section 889 (FAR 52.204-24 / 52.204-25 Part A & Part B) & FASC / ICTS Prohibited Telecom & Hardware Supply-Chain Attestation Auditor."""
import datetime as dt
import importlib.util
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1510_ndaa_889_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/ndaa-889-fasc-ict-supply-audit"
TABLE = "k_ndaa_889_fasc_vendors"
BANNED = "c" + "ov"
COLUMNS = (
    "id", "org_id", "vendor_code", "vendor_name", "supply_category", "part_a_does_not_provide",
    "part_b_does_not_use", "sam_rep_date", "reasonable_inquiry_completed", "fasc_order_screened",
    "prohibited_oem_findings", "waiver_active", "subtier_flowdown_clause", "owner_name", "notes", "created_at",
)
SUMMARY_KEYS = (
    "total_vendors", "pass_count", "warn_count", "fail_count", "part_a_gap_count", "part_b_gap_count",
    "prohibited_oem_total", "active_waiver_count", "fasc_unscreened_count", "overdue_sam_rep_count",
    "missing_inquiry_count", "missing_flowdown_count", "avg_readiness_score",
)
CROSSWALK = [
    "NDAA-FY2019-Sec889-PartA", "NDAA-FY2019-Sec889-PartB", "FAR-52.204-25",
    "FAR-52.204-30-FASC", "ICTS-15CFR-Part7",
]
SEED_CODES = ["S889-01", "S889-02", "S889-03", "S889-04", "S889-05", "S889-06"]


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
    kcontracts.ensure_ndaa_889_fasc_table()
    c.execute("DELETE FROM k_ndaa_889_fasc_vendors")


def _vendor(c, code, name="Generic Supply Vendor", **kw):
    row = dict(
        org_id=1, vendor_code=code, vendor_name=name, supply_category="network_hardware",
        part_a_does_not_provide=1, part_b_does_not_use=1, sam_rep_date=_shift(-30),
        reasonable_inquiry_completed=1, fasc_order_screened=1, prohibited_oem_findings=0,
        waiver_active=0, subtier_flowdown_clause=1, owner_name="Example Supply Owner", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_ndaa_889_fasc_vendors(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["vendors"] if p["vendor_code"] == code)


def _codes(d, code):
    return {f["code"]: f["severity"] for f in _one(d, code)["findings"]}


def _penalties(d, code):
    return {f["code"]: f["penalty"] for f in _one(d, code)["findings"]}


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1510", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows():
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    mod.seed_1510_ndaa_889_fasc_demo(s, 1, {})
    mod.seed_1510_ndaa_889_fasc_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_ndaa_889_fasc_vendors ORDER BY vendor_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_ndaa_889_fasc_vendors(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td


def test_migration_creates_table_and_schema_is_static():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(NDAA_889_FASC_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.NDAA_889_FASC_SCHEMA)
    scratch.executescript(kcontracts.NDAA_889_FASC_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_ndaa_889_fasc_vendors)").fetchall()]
    scratch.execute("INSERT INTO k_ndaa_889_fasc_vendors(org_id, vendor_code, vendor_name) VALUES(1, 'S889-X', 'A')")
    scratch.execute("INSERT INTO k_ndaa_889_fasc_vendors(org_id, vendor_code, vendor_name) VALUES(2, 'S889-X', 'B')")
    dup = False
    try:
        scratch.execute("INSERT INTO k_ndaa_889_fasc_vendors(org_id, vendor_code, vendor_name) VALUES(1, 'S889-X', 'C')")
    except sqlite3.IntegrityError:
        dup = True
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    block = src[src.index("NDAA_889_FASC_SCHEMA = "):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block
    assert "{TABLE" not in block


def test_empty_org(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_ndaa_889_fasc_vendors")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_vendors"] == 0 and s["avg_readiness_score"] == 100.0
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k != "avg_readiness_score")
    assert d["vendors"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_ndaa_889_fasc_vendors)").fetchall()}
    assert cols == set(COLUMNS)


def test_seeded_demo_six_vendors(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    assert [r["vendor_code"] for r in rows] == SEED_CODES
    assert all(not str(r["vendor_code"]).startswith("RS-") for r in rows)
    d = _get(TestClient(fastapi_app))
    m = {x["vendor_code"]: x for x in d["vendors"]}
    assert d["summary"]["total_vendors"] == 6
    assert m["S889-01"]["status"] == "fail" and m["S889-02"]["status"] == "fail"
    assert m["S889-03"]["status"] == "warn" and m["S889-04"]["status"] == "warn"
    assert m["S889-05"]["status"] == "pass" and m["S889-06"]["status"] == "pass"
    s = d["summary"]
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["S889-01"]["vendor_name"] == "MetroGate Physical Security Integrators"
    assert m["S889-01"]["supply_category"] == "video_surveillance"
    assert m["S889-01"]["days_since_sam_rep"] == 430 and m["S889-01"]["prohibited_oem_findings"] == 4
    assert m["S889-01"]["score"] == 0
    assert _codes(d, "S889-01") == {
        "ndaa_889_part_a_prohibited_supply_without_waiver": "critical",
        "ndaa_889_part_b_prohibited_use_without_waiver": "critical",
        "ndaa_889_prohibited_oem_hits_without_waiver": "critical",
        "far_52_204_30_fasc_screening_missing": "critical",
        "sam_far_52_204_26_representation_overdue": "high",
        "ndaa_889_reasonable_inquiry_incomplete": "high",
        "far_52_204_25_subtier_flowdown_missing": "high",
    }
    assert m["S889-02"]["vendor_name"] == "SummitLink Regional Fiber Carrier"
    assert m["S889-02"]["supply_category"] == "telecom_carrier"
    assert m["S889-02"]["part_a_does_not_provide"] == 1 and m["S889-02"]["part_b_does_not_use"] == 0
    assert m["S889-02"]["days_since_sam_rep"] == 180 and m["S889-02"]["score"] == 35
    assert _codes(d, "S889-02") == {
        "ndaa_889_part_b_prohibited_use_without_waiver": "critical",
        "ndaa_889_prohibited_oem_hits_without_waiver": "critical",
    }
    assert m["S889-03"]["vendor_name"] == "BlueRidge Campus IoT Controls"
    assert m["S889-03"]["supply_category"] == "facility_iot"
    assert m["S889-03"]["days_since_sam_rep"] == 400 and m["S889-03"]["score"] == 65
    assert _penalties(d, "S889-03") == {
        "sam_far_52_204_26_representation_overdue": 20,
        "far_52_204_25_subtier_flowdown_missing": 15,
    }
    assert m["S889-04"]["vendor_name"] == "CobaltEdge Legacy Branch Routing"
    assert m["S889-04"]["supply_category"] == "network_hardware"
    assert m["S889-04"]["waiver_active"] == 1 and m["S889-04"]["score"] == 90
    assert _codes(d, "S889-04") == {"ndaa_889_prohibited_oem_hits_under_active_waiver": "medium"}
    assert _penalties(d, "S889-04") == {"ndaa_889_prohibited_oem_hits_under_active_waiver": 10}
    assert m["S889-05"]["vendor_name"] == "IronClad Federal Cloud Systems"
    assert m["S889-05"]["supply_category"] == "cloud_saas" and m["S889-05"]["score"] == 100
    assert m["S889-05"]["findings"] == []
    assert m["S889-06"]["vendor_name"] == "SentinelCore Endpoint Defense Inc"
    assert m["S889-06"]["supply_category"] == "endpoint_software" and m["S889-06"]["score"] == 100
    assert m["S889-06"]["findings"] == []
    assert s["part_a_gap_count"] == 1 and s["part_b_gap_count"] == 2
    assert s["prohibited_oem_total"] == 7
    assert s["active_waiver_count"] == 1
    assert s["fasc_unscreened_count"] == 1
    assert s["overdue_sam_rep_count"] == 2
    assert s["missing_inquiry_count"] == 1
    assert s["missing_flowdown_count"] == 2
    assert s["avg_readiness_score"] == round((0 + 35 + 65 + 90 + 100 + 100) / 6, 1)
    td.cleanup()


def test_all_six_filters(monkeypatch):
    _auth(monkeypatch)
    _seed_demo_rows()
    client = TestClient(fastapi_app)
    d = _get(client, supply_category="VIDEO_SURVEILLANCE")
    assert [x["vendor_code"] for x in d["vendors"]] == ["S889-01"]
    assert d["filters"]["supply_category"] == "video_surveillance"
    d = _get(client, supply_category="cloud_saas")
    assert [x["vendor_code"] for x in d["vendors"]] == ["S889-05"]
    for st, codes in (("FAIL", ["S889-01", "S889-02"]), ("warn", ["S889-03", "S889-04"]), ("pass", ["S889-05", "S889-06"])):
        d = _get(client, status=st)
        assert sorted(x["vendor_code"] for x in d["vendors"]) == codes
    d = _get(client, part_a_does_not_provide="true")
    assert d["filters"]["part_a_does_not_provide"] is True
    assert sorted(x["vendor_code"] for x in d["vendors"]) == ["S889-02", "S889-03", "S889-04", "S889-05", "S889-06"]
    d = _get(client, part_a_does_not_provide="false")
    assert [x["vendor_code"] for x in d["vendors"]] == ["S889-01"]
    d = _get(client, part_b_does_not_use="true")
    assert d["filters"]["part_b_does_not_use"] is True
    assert sorted(x["vendor_code"] for x in d["vendors"]) == ["S889-03", "S889-04", "S889-05", "S889-06"]
    d = _get(client, part_b_does_not_use="false")
    assert sorted(x["vendor_code"] for x in d["vendors"]) == ["S889-01", "S889-02"]
    d = _get(client, has_prohibited_oem="true")
    assert d["filters"]["has_prohibited_oem"] is True
    assert sorted(x["vendor_code"] for x in d["vendors"]) == ["S889-01", "S889-02", "S889-04"]
    d = _get(client, has_prohibited_oem="false")
    assert sorted(x["vendor_code"] for x in d["vendors"]) == ["S889-03", "S889-05", "S889-06"]
    d = _get(client, q="metrogate")
    assert [x["vendor_code"] for x in d["vendors"]] == ["S889-01"]
    d = _get(client, q="SUMMITLINK CARRIER SUPPLY")
    assert [x["vendor_code"] for x in d["vendors"]] == ["S889-02"]
    d = _get(client, q="s889-0")
    assert d["summary"]["total_vendors"] == 6
    d = _get(client, q="endpoint software assurance")
    assert [x["vendor_code"] for x in d["vendors"]] == ["S889-06"]
    d = _get(client, supply_category="bogus", status="bogus", has_prohibited_oem="maybe")
    assert d["summary"]["total_vendors"] == 6
    d = _get(client, status="fail", has_prohibited_oem="true", part_b_does_not_use="false")
    assert sorted(x["vendor_code"] for x in d["vendors"]) == ["S889-01", "S889-02"]


def test_markdown_rendering(monkeypatch):
    _auth(monkeypatch)
    _seed_demo_rows()
    client = TestClient(fastapi_app)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    assert "ndaa-889-fasc-ict-supply-audit.md" in r.headers.get("content-disposition", "")
    body = r.text
    assert body.startswith("# NDAA Section 889")
    for code in SEED_CODES:
        assert code in body
    assert "## Summary" in body and "## Vendors" in body and "## Findings" in body and "## Crosswalk" in body
    assert "ndaa_889_part_a_prohibited_supply_without_waiver" in body
    assert "[MEDIUM] S889-04 ndaa_889_prohibited_oem_hits_under_active_waiver" in body
    for cid in CROSSWALK:
        assert f"- {cid}" in body
    assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "status": "pass"})
    assert "S889-05" in r.text and "S889-01" not in r.text
    with conn() as c:
        _reset(c)
    r = client.get(URL, params={"format": "markdown"})
    assert r.status_code == 200 and "No findings." in r.text


def test_part_a_part_b_and_waiver_rules(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _vendor(c, "T-A", part_a_does_not_provide=0)
        _vendor(c, "T-B", part_b_does_not_use=0)
        _vendor(c, "T-AW", part_a_does_not_provide=0, part_b_does_not_use=0, waiver_active=1)
        _vendor(c, "T-OK")
    d = _get(TestClient(fastapi_app))
    a = _one(d, "T-A")
    assert _penalties(d, "T-A") == {"ndaa_889_part_a_prohibited_supply_without_waiver": 35}
    assert a["score"] == 65 and a["status"] == "fail" and a["critical_findings"] == 1
    b = _one(d, "T-B")
    assert _penalties(d, "T-B") == {"ndaa_889_part_b_prohibited_use_without_waiver": 35}
    assert b["score"] == 65 and b["status"] == "fail"
    w = _one(d, "T-AW")
    assert w["findings"] == [] and w["score"] == 100 and w["status"] == "pass"
    assert _one(d, "T-OK")["status"] == "pass"
    assert d["summary"]["part_a_gap_count"] == 2 and d["summary"]["part_b_gap_count"] == 2
    assert d["summary"]["active_waiver_count"] == 1


def test_prohibited_oem_fasc_sam_inquiry_flowdown_rules(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _vendor(c, "T-OEM", prohibited_oem_findings=3)
        _vendor(c, "T-OEMW", prohibited_oem_findings=1, waiver_active=1)
        _vendor(c, "T-FASC", fasc_order_screened=0)
        _vendor(c, "T-SAM365", sam_rep_date=_shift(-365))
        _vendor(c, "T-SAM366", sam_rep_date=_shift(-366))
        _vendor(c, "T-SAMNONE", sam_rep_date=None)
        _vendor(c, "T-INQ", reasonable_inquiry_completed=0)
        _vendor(c, "T-FLOW", subtier_flowdown_clause=0)
        _vendor(c, "T-LOW", fasc_order_screened=0, reasonable_inquiry_completed=0, subtier_flowdown_clause=0)
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "T-OEM") == {"ndaa_889_prohibited_oem_hits_without_waiver": "critical"}
    assert _one(d, "T-OEM")["score"] == 70 and _one(d, "T-OEM")["status"] == "fail"
    assert _penalties(d, "T-OEMW") == {"ndaa_889_prohibited_oem_hits_under_active_waiver": 10}
    assert _one(d, "T-OEMW")["score"] == 90 and _one(d, "T-OEMW")["status"] == "warn"
    assert _penalties(d, "T-FASC") == {"far_52_204_30_fasc_screening_missing": 25}
    assert _one(d, "T-FASC")["score"] == 75 and _one(d, "T-FASC")["status"] == "fail"
    assert _one(d, "T-SAM365")["days_since_sam_rep"] == 365
    assert _one(d, "T-SAM365")["findings"] == [] and _one(d, "T-SAM365")["status"] == "pass"
    assert _one(d, "T-SAM366")["days_since_sam_rep"] == 366
    assert _codes(d, "T-SAM366") == {"sam_far_52_204_26_representation_overdue": "high"}
    assert _one(d, "T-SAM366")["score"] == 80 and _one(d, "T-SAM366")["status"] == "warn"
    assert _one(d, "T-SAMNONE")["days_since_sam_rep"] is None
    assert _codes(d, "T-SAMNONE") == {"sam_far_52_204_26_representation_overdue": "high"}
    assert _penalties(d, "T-INQ") == {"ndaa_889_reasonable_inquiry_incomplete": 20}
    assert _one(d, "T-INQ")["score"] == 80 and _one(d, "T-INQ")["status"] == "warn"
    assert _penalties(d, "T-FLOW") == {"far_52_204_25_subtier_flowdown_missing": 15}
    assert _one(d, "T-FLOW")["score"] == 85 and _one(d, "T-FLOW")["status"] == "warn"
    low = _one(d, "T-LOW")
    assert low["score"] == 40 and low["status"] == "fail" and low["critical_findings"] == 1
    s = d["summary"]
    assert s["prohibited_oem_total"] == 4
    assert s["fasc_unscreened_count"] == 2
    assert s["overdue_sam_rep_count"] == 2
    assert s["missing_inquiry_count"] == 2
    assert s["missing_flowdown_count"] == 2


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def test_table_recreation_after_drop(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _vendor(c, "E-01")
        c.execute("DROP TABLE k_ndaa_889_fasc_vendors")
    d = _get(TestClient(fastapi_app))
    assert d["summary"]["total_vendors"] == 0
    kcontracts.ensure_ndaa_889_fasc_table()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_ndaa_889_fasc_vendors)").fetchall()}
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
    txt = txt[txt.index("NDAA_889_FASC_SCHEMA = "):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1510_ndaa_889_fasc_demo"):seed_src.index("def main(argv=None):")]
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines() if "contracts/ndaa-889-fasc-ict-supply-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = (ROOT / "tests/test_v1510_ndaa_889_fasc_ict_supply_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
    assert "ndaa-889-fasc-ict-supply-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "ndaa-889-fasc-ict-supply-audit" in (ROOT / "docs/api/README.md").read_text()
