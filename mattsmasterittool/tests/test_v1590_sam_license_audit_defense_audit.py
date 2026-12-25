"""Tests for v15.90 Software Asset Management (SAM) Mega-Vendor License Audit Defense & True-Up Exposure Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1590_sam_defense_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/sam-license-audit-defense-audit"
OLD_URL = "/api/v1/contracts/sam-license-trueup-audit"
TABLE = "k_sam_license_entitlements"
BANNED = "c" + "ov"
NEW_COLUMNS = (
    "publisher_name", "metric_type", "unit_list_price_usd", "virtualization_pinning_enforced",
    "subcapacity_tool_reporting", "shelfware_unused_pct", "trueup_renewal_date",
    "audit_clause_notice_active", "owner_name", "created_at",
)
LEGACY_COLUMNS = (
    "id", "org_id", "contract_id", "entitlement_code", "vendor_name", "product_suite", "business_unit",
    "contract_ref", "license_metric", "entitled_units", "deployed_units", "active_90d_units",
    "unit_annual_cost_usd", "trueup_penalty_multiplier", "ea_renewal_date", "vendor_audit_notice",
    "copyleft_risk_flag", "federal_esi_compliant", "sbom_license_verified", "sam_owner", "notes", "updated_ts",
)
SUMMARY_KEYS = (
    "total_entitlements", "pass_count", "warn_count", "fail_count", "overdeployed_count",
    "total_trueup_exposure_usd", "unpinned_cluster_count", "active_audit_notice_count",
    "subcapacity_gap_count", "high_shelfware_count", "expiring_60d_count", "avg_sam_score",
)
CROSSWALK = [
    "ISO-IEC-19770-1-SAM", "ITAM-License-Audit-Defense", "Oracle-VMware-Cluster-Pinning",
    "IBM-ILMT-SubCapacity", "FAR-52.227-Software-Rights",
]
SEED_CODES = ["SAM-01", "SAM-02", "SAM-03", "SAM-04", "SAM-05", "SAM-06"]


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
    kcontracts.ensure_sam_license_defense_table()
    c.execute("DELETE FROM k_sam_license_entitlements")


def _ent(c, code, publisher="Generic Publisher", **kw):
    row = dict(
        org_id=1, entitlement_code=code, vendor_name=publisher, publisher_name=publisher,
        product_suite=publisher + " Suite", metric_type="named_user", entitled_units=100, deployed_units=90,
        unit_list_price_usd=100.0, virtualization_pinning_enforced=1, subcapacity_tool_reporting=1,
        shelfware_unused_pct=5.0, trueup_renewal_date=_shift(200), audit_clause_notice_active=0,
        owner_name="Example SAM Owner", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_sam_license_entitlements(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _legacy(c, code):
    c.execute(
        "INSERT INTO k_sam_license_entitlements(org_id, entitlement_code, vendor_name, product_suite, license_metric, "
        "entitled_units, deployed_units, active_90d_units, unit_annual_cost_usd, ea_renewal_date, federal_esi_compliant, "
        "sbom_license_verified, sam_owner) VALUES(1, ?, 'Legacy Vendor', 'Legacy Suite', 'PER_USER', 100, 95, 90, 10.0, ?, 1, 1, 'Legacy Owner')",
        (code, _shift(200)),
    )


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["entitlements"] if p["entitlement_code"] == code)


def _codes(d, code):
    return {f["code"]: f["severity"] for f in _one(d, code)["findings"]}


def _penalties(d, code):
    return {f["code"]: f["penalty"] for f in _one(d, code)["findings"]}


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1590", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows():
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    mod.seed_590_sam_license_trueup_demo.__globals__["dt"]  # module import sanity
    s.db.execute("CREATE TABLE IF NOT EXISTS fin_customer_contracts (id INTEGER PRIMARY KEY, name TEXT)")
    s.db.executemany("INSERT INTO fin_customer_contracts(id, name) VALUES(?, ?)", [(1, "Demo A"), (2, "Demo B")])
    mod.seed_590_sam_license_trueup_demo(s, 1, {})
    mod.seed_1590_sam_license_defense_demo(s, 1, {})
    mod.seed_1590_sam_license_defense_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute(
        "SELECT * FROM k_sam_license_entitlements WHERE metric_type IS NOT NULL ORDER BY entitlement_code").fetchall()]
    legacy = s.db.execute(
        "SELECT COUNT(*) FROM k_sam_license_entitlements WHERE metric_type IS NULL").fetchone()[0]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_sam_license_entitlements(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, legacy, td


def test_shared_table_columns_added_idempotently_and_static_sql():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "_ensure_sam_license_defense_columns(c)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.SAM_LICENSE_ENTITLEMENT_SCHEMA)
    kcontracts._ensure_sam_license_defense_columns(scratch)
    kcontracts._ensure_sam_license_defense_columns(scratch)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_sam_license_entitlements)").fetchall()]
    scratch.close()
    assert cols[:len(LEGACY_COLUMNS)] == list(LEGACY_COLUMNS)
    assert set(NEW_COLUMNS) <= set(cols)
    assert len(cols) == len(LEGACY_COLUMNS) + len(NEW_COLUMNS)
    block = src[src.index("# ---------------- v15.90 SAM mega-vendor"):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block and 'f"ALTER' not in block
    assert "{TABLE" not in block


def test_empty_org(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_sam_license_defense_table()
        c.execute("DROP TABLE IF EXISTS k_sam_license_entitlements")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_entitlements"] == 0 and s["avg_sam_score"] == 100.0
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k != "avg_sam_score")
    assert d["entitlements"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_sam_license_entitlements)").fetchall()}
    assert set(NEW_COLUMNS) <= cols


def test_seeded_demo_six_estates(monkeypatch):
    _auth(monkeypatch)
    mod, rows, legacy, td = _seed_demo_rows()
    with td:
        assert [r["entitlement_code"] for r in rows] == SEED_CODES
        assert legacy == 6
        assert all(not str(r["entitlement_code"]).startswith("RS-") for r in rows)
        main_src = inspect.getsource(mod.main)
        assert "seed_1590_sam_license_defense_demo(s, org, A)" in main_src
        assert main_src.index("seed_1570_esg_csrd_it_carbon_demo(s, org, A)") < main_src.index("seed_1590_sam_license_defense_demo(s, org, A)")
    d = _get(TestClient(fastapi_app))
    m = {x["entitlement_code"]: x for x in d["entitlements"]}
    s = d["summary"]
    assert s["total_entitlements"] == 6
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["SAM-01"]["status"] == "fail" and m["SAM-02"]["status"] == "fail"
    assert m["SAM-03"]["status"] == "warn" and m["SAM-04"]["status"] == "warn"
    assert m["SAM-05"]["status"] == "pass" and m["SAM-06"]["status"] == "pass"

    e1 = m["SAM-01"]
    assert e1["product_suite"] == "DBCorp Enterprise Database" and e1["metric_type"] == "per_core"
    assert e1["entitled_units"] == 64 and e1["deployed_units"] == 96 and e1["unit_list_price_usd"] == 47500.0
    assert e1["overdeployed_units"] == 32 and e1["estimated_trueup_exposure_usd"] == 1520000.0
    assert e1["days_until_renewal"] == 95 and e1["score"] == 0
    assert _codes(d, "SAM-01") == {
        "sam_license_overdeployment_trueup": "critical",
        "sam_unpinned_virtualization_cluster": "critical",
        "sam_active_publisher_audit_notice": "high",
        "sam_subcapacity_reporting_missing": "high",
    }
    assert _penalties(d, "SAM-01") == {
        "sam_license_overdeployment_trueup": 35,
        "sam_unpinned_virtualization_cluster": 30,
        "sam_active_publisher_audit_notice": 20,
        "sam_subcapacity_reporting_missing": 20,
    }

    e2 = m["SAM-02"]
    assert e2["product_suite"] == "HyperVirt Cloud Foundation"
    assert e2["overdeployed_units"] == 128 and e2["estimated_trueup_exposure_usd"] == 44800.0
    assert e2["days_until_renewal"] == -10 and e2["score"] == 40
    assert _codes(d, "SAM-02") == {
        "sam_license_overdeployment_trueup": "critical",
        "sam_trueup_renewal_expired_or_missing": "critical",
    }

    e3 = m["SAM-03"]
    assert e3["metric_type"] == "named_user" and e3["overdeployed_units"] == 0
    assert e3["estimated_trueup_exposure_usd"] == 0.0 and e3["days_until_renewal"] == 42 and e3["score"] == 75
    assert _codes(d, "SAM-03") == {"sam_shelfware_unused_high": "high", "sam_trueup_renewal_within_60d": "medium"}

    e4 = m["SAM-04"]
    assert e4["metric_type"] == "pvu_subcapacity" and e4["days_until_renewal"] == 190 and e4["score"] == 80
    assert _codes(d, "SAM-04") == {"sam_subcapacity_reporting_missing": "high"}

    for code, days in (("SAM-05", 240), ("SAM-06", 310)):
        assert m[code]["score"] == 100 and m[code]["findings"] == [] and m[code]["days_until_renewal"] == days
    assert m["SAM-05"]["product_suite"] == "OpenShift Federal Container Platform"
    assert m["SAM-06"]["product_suite"] == "Enterprise DevSecOps Toolchain"

    assert s["overdeployed_count"] == 2
    assert s["total_trueup_exposure_usd"] == 1564800.0
    assert s["unpinned_cluster_count"] == 1
    assert s["active_audit_notice_count"] == 1
    assert s["subcapacity_gap_count"] == 2
    assert s["high_shelfware_count"] == 1
    assert s["expiring_60d_count"] == 1
    assert s["avg_sam_score"] == round((0 + 40 + 75 + 80 + 100 + 100) / 6, 1)


def test_legacy_trueup_rows_stay_separate(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _legacy(c, "LEGACY-TRUEUP-1")
        _ent(c, "DEF-1")
    client = TestClient(fastapi_app)
    d = _get(client)
    assert [x["entitlement_code"] for x in d["entitlements"]] == ["DEF-1"]
    old = client.get(OLD_URL)
    assert old.status_code == 200, old.text
    assert old.json()["summary"]["total_entitlements"] == 1
    assert [x["entitlement_code"] for x in old.json()["entitlements"]] == ["LEGACY-TRUEUP-1"]


def test_filters(monkeypatch):
    _auth(monkeypatch)
    mod, rows, legacy, td = _seed_demo_rows()
    td.cleanup()
    client = TestClient(fastapi_app)

    def codes(**params):
        return sorted(x["entitlement_code"] for x in _get(client, **params)["entitlements"])

    assert codes(metric_type="per_core") == ["SAM-01", "SAM-02", "SAM-05"]
    assert codes(metric_type="named_user") == ["SAM-03", "SAM-06"]
    assert codes(metric_type="pvu_subcapacity") == ["SAM-04"]
    assert codes(metric_type="employee_wide") == []
    assert codes(status="fail") == ["SAM-01", "SAM-02"]
    assert codes(status="warn") == ["SAM-03", "SAM-04"]
    assert codes(status="pass") == ["SAM-05", "SAM-06"]
    assert codes(audit_clause_notice_active="true") == ["SAM-01"]
    assert codes(audit_clause_notice_active="false") == ["SAM-02", "SAM-03", "SAM-04", "SAM-05", "SAM-06"]
    assert codes(virtualization_pinning_enforced="false") == ["SAM-01"]
    assert codes(virtualization_pinning_enforced="true") == ["SAM-02", "SAM-03", "SAM-04", "SAM-05", "SAM-06"]
    assert codes(overdeployed_only="true") == ["SAM-01", "SAM-02"]
    assert codes(overdeployed_only="false") == ["SAM-03", "SAM-04", "SAM-05", "SAM-06"]
    assert codes(q="dbcorp") == ["SAM-01"]
    assert codes(q="HYPERVIRT") == ["SAM-02"]
    assert codes(q="toolchain") == ["SAM-06"]
    assert codes(q="middleware sam analyst") == ["SAM-04"]
    assert codes(q="sam-0") == SEED_CODES
    d = _get(client, status="fail", overdeployed_only="true")
    assert d["filters"]["status"] == "fail" and d["filters"]["overdeployed_only"] is True
    assert d["summary"]["total_entitlements"] == 2


def test_markdown_rendering(monkeypatch):
    _auth(monkeypatch)
    mod, rows, legacy, td = _seed_demo_rows()
    td.cleanup()
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# Software Asset Management (SAM) Mega-Vendor License Audit Defense")
    for code in SEED_CODES:
        assert "| " + code + " |" in body
    assert "1,520,000.00" in body
    assert "sam_unpinned_virtualization_cluster" in body
    for cid in CROSSWALK:
        assert "- " + cid in body


def test_scoring_rules_and_boundaries(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _ent(c, "R-OVER", entitled_units=10, deployed_units=13, unit_list_price_usd=12.345)
        _ent(c, "R-UNPIN-CORE", metric_type="per_core", virtualization_pinning_enforced=0)
        _ent(c, "R-UNPIN-PVU", metric_type="pvu_subcapacity", virtualization_pinning_enforced=0)
        _ent(c, "R-UNPIN-USER", metric_type="named_user", virtualization_pinning_enforced=0)
        _ent(c, "R-NOTICE", audit_clause_notice_active=1)
        _ent(c, "R-SUBCAP", subcapacity_tool_reporting=0)
        _ent(c, "R-SHELF25", shelfware_unused_pct=25.0)
        _ent(c, "R-SHELF249", shelfware_unused_pct=24.9)
        _ent(c, "R-EXP", trueup_renewal_date=_shift(-1))
        _ent(c, "R-MISS", trueup_renewal_date=None)
        _ent(c, "R-D0", trueup_renewal_date=_shift(0))
        _ent(c, "R-D60", trueup_renewal_date=_shift(60))
        _ent(c, "R-D61", trueup_renewal_date=_shift(61))
        _ent(c, "R-SCORE", subcapacity_tool_reporting=0, shelfware_unused_pct=30.0, trueup_renewal_date=_shift(30))
    d = _get(TestClient(fastapi_app))

    over = _one(d, "R-OVER")
    assert over["overdeployed_units"] == 3 and over["estimated_trueup_exposure_usd"] == 37.04
    assert _penalties(d, "R-OVER") == {"sam_license_overdeployment_trueup": 35}
    assert over["score"] == 65 and over["status"] == "fail"

    assert _codes(d, "R-UNPIN-CORE") == {"sam_unpinned_virtualization_cluster": "critical"}
    assert _one(d, "R-UNPIN-CORE")["score"] == 70 and _one(d, "R-UNPIN-CORE")["status"] == "fail"
    assert _codes(d, "R-UNPIN-PVU") == {"sam_unpinned_virtualization_cluster": "critical"}
    assert _one(d, "R-UNPIN-USER")["findings"] == [] and _one(d, "R-UNPIN-USER")["status"] == "pass"

    assert _penalties(d, "R-NOTICE") == {"sam_active_publisher_audit_notice": 20}
    assert _one(d, "R-NOTICE")["score"] == 80 and _one(d, "R-NOTICE")["status"] == "warn"
    assert _penalties(d, "R-SUBCAP") == {"sam_subcapacity_reporting_missing": 20}
    assert _one(d, "R-SUBCAP")["status"] == "warn"

    assert _penalties(d, "R-SHELF25") == {"sam_shelfware_unused_high": 15}
    assert _one(d, "R-SHELF25")["score"] == 85 and _one(d, "R-SHELF25")["status"] == "warn"
    assert _one(d, "R-SHELF249")["findings"] == [] and _one(d, "R-SHELF249")["status"] == "pass"

    assert _penalties(d, "R-EXP") == {"sam_trueup_renewal_expired_or_missing": 25}
    assert _one(d, "R-EXP")["days_until_renewal"] == -1 and _one(d, "R-EXP")["status"] == "fail"
    miss = _one(d, "R-MISS")
    assert miss["days_until_renewal"] is None and miss["trueup_renewal_date"] is None
    assert _penalties(d, "R-MISS") == {"sam_trueup_renewal_expired_or_missing": 25} and miss["status"] == "fail"

    for code, days in (("R-D0", 0), ("R-D60", 60)):
        assert _penalties(d, code) == {"sam_trueup_renewal_within_60d": 10}
        assert _one(d, code)["days_until_renewal"] == days and _one(d, code)["score"] == 90
        assert _one(d, code)["status"] == "warn"
    assert _one(d, "R-D61")["findings"] == [] and _one(d, "R-D61")["status"] == "pass"

    low = _one(d, "R-SCORE")
    assert low["score"] == 55 and low["critical_findings"] == 0 and low["status"] == "fail"

    s = d["summary"]
    assert s["total_entitlements"] == 14
    assert s["expiring_60d_count"] == 3
    assert s["overdeployed_count"] == 1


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
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index("# ---------------- v15.90 SAM mega-vendor"):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1590_sam_license_defense_demo"):seed_src.index("def main(argv=None):")]
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines()
                         if "contracts/sam-license-audit-defense-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = (ROOT / "tests/test_v1590_sam_license_audit_defense_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
    assert "sam-license-audit-defense-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "sam-license-audit-defense-audit" in (ROOT / "docs/api/README.md").read_text()
