"""Tests for v1.70 FAR 4.804 Contract Closeout, Fee-Holdback Receivables, Release of Claims & DCMA Quick-Closeout Auditor."""
import datetime as dt
import importlib.util
import os
import sqlite3
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v170_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, kcontracts

URL = "/api/v1/contracts/closeout-claims-audit"


def _day(n):
    return (dt.date.today() + dt.timedelta(days=n)).isoformat()


def _auth(monkeypatch):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": 1, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _pkg(c, cid=1, **kw):
    row = dict(
        org_id=1, contract_id=cid, contract_type="FFP", physical_complete_ts=_day(-30), closeout_status="in_closeout",
        release_of_claims_signed=1, final_patent_dd882_filed=1, final_property_cleared=1, final_voucher_submitted=1,
        final_rates_settled=1, quick_closeout_eligible=0, fee_holdback_dollars=0.0, open_rea_cda_claim_dollars=0.0, notes="",
    )
    row.update(kw)
    cols = ", ".join(row)
    c.execute(f"INSERT INTO k_contract_closeout_pkg({cols}) VALUES({', '.join('?' * len(row))})", tuple(row.values()))


def _reset():
    kcontracts.ensure_closeout_claims_table()
    with conn() as c:
        c.execute("DELETE FROM k_contract_closeout_pkg")


def _codes(d):
    out = {}
    for f in d["findings"]:
        out.setdefault(f["code"], []).append(f)
    return out


def _get(params=""):
    r = TestClient(fastapi_app).get(URL + params)
    assert r.status_code == 200, r.text
    return r


def _load_seed():
    path = Path(__file__).resolve().parents[1] / "scripts" / "seed_full_demo.py"
    spec = importlib.util.spec_from_file_location("seed_full_demo_v170", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _S:
    def __init__(self, d):
        self.db = d

    def has_table(self, t):
        return self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (t,)).fetchone() is not None


def test_migrate_creates_table_with_columns():
    src = Path(kcontracts.__file__).read_text()
    mig = src.split("def migrate():", 1)[1]
    assert "c.executescript(CLOSEOUT_CLAIMS_SCHEMA)" in mig.split("\ndef ", 1)[0]
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_contract_closeout_pkg")
    d = kcontracts.build_closeout_claims_audit()
    assert d["summary"]["packages_audited"] == 0
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_contract_closeout_pkg)").fetchall()}
    expected = {
        "id", "org_id", "contract_id", "contract_type", "physical_complete_ts", "closeout_status",
        "release_of_claims_signed", "final_patent_dd882_filed", "final_property_cleared", "final_voucher_submitted",
        "final_rates_settled", "quick_closeout_eligible", "fee_holdback_dollars", "open_rea_cda_claim_dollars",
        "notes", "created_ts",
    }
    assert expected <= cols


def test_clean_closed_and_compliant_case_and_scope(monkeypatch):
    seen = _auth(monkeypatch)
    _reset()
    with conn() as c:
        _pkg(c, cid=1, closeout_status="closed", physical_complete_ts=_day(-900), release_of_claims_signed=0,
             final_patent_dd882_filed=0, final_property_cleared=0, final_voucher_submitted=0, fee_holdback_dollars=0.0)
        _pkg(c, cid=2, contract_type="COST_PLUS", physical_complete_ts=_day(-100), fee_holdback_dollars=50000.0)
    d = _get().json()
    assert seen == ["compliance:read"]
    assert d["findings"] == []
    assert d["closeout_readiness_score"] == 100.0 and d["grade"] == "A"
    assert d["closeout_risk_level"] == "Low"
    assert d["total_trapped_holdback_dollars"] == 50000.0
    assert d["overdue_closeout_count"] == 0
    assert d["summary"]["closed_packages"] == 1
    for k in ("summary", "by_contract", "packages", "findings", "remediation_plan", "references"):
        assert k in d
    cites = " ".join(x["citation"] for x in d["references"])
    for want in ("FAR 4.804-1", "FAR 52.216-7(h)", "FAR 42.708", "FAR 45.6", "FAR 33.2", "DD Form 882", "DD Form 1594"):
        assert want in cites


def test_statutory_windows_ffp_tm_cost_plus(monkeypatch):
    _auth(monkeypatch)
    _reset()
    with conn() as c:
        _pkg(c, cid=1, contract_type="FFP", physical_complete_ts=_day(-180))
        _pkg(c, cid=2, contract_type="FFP", physical_complete_ts=_day(-181))
        _pkg(c, cid=3, contract_type="TM", physical_complete_ts=_day(-600))
        _pkg(c, cid=4, contract_type="tm", physical_complete_ts=_day(-601))
        _pkg(c, cid=5, contract_type="COST_PLUS", physical_complete_ts=_day(-1095))
        _pkg(c, cid=6, contract_type="cost_plus", physical_complete_ts=_day(-1096))
        _pkg(c, cid=7, contract_type="FFP", physical_complete_ts=_day(-400), closeout_status="closed")
        _pkg(c, cid=8, contract_type="FFP", physical_complete_ts="not-a-date")
    d = _get().json()
    hits = _codes(d).get("far_4_804_closeout_overdue", [])
    assert sorted(f["contract_id"] for f in hits) == [2, 4, 6]
    assert all(f["severity"] == "CRITICAL" for f in hits)
    windows = {p["contract_id"]: p["closeout_window_days"] for p in d["packages"]}
    assert windows[1] == 180 and windows[4] == 600 and windows[6] == 1095
    assert d["overdue_closeout_count"] == 3
    assert d["closeout_windows_days"] == {"FFP": 180, "TM": 600, "COST_PLUS": 1095}
    assert d["closeout_risk_level"].startswith("Critical")
    assert d["closeout_readiness_score"] == 40.0 and d["grade"] == "F"


def test_missing_release_patent_property(monkeypatch):
    _auth(monkeypatch)
    _reset()
    with conn() as c:
        _pkg(c, cid=1, release_of_claims_signed=0)
        _pkg(c, cid=2, final_patent_dd882_filed=0)
        _pkg(c, cid=3, final_property_cleared=0)
        _pkg(c, cid=4, closeout_status="closed", release_of_claims_signed=0, final_patent_dd882_filed=0, final_property_cleared=0)
    d = _get().json()
    codes = _codes(d)
    assert [f["contract_id"] for f in codes["missing_release_of_claims"]] == [1]
    assert codes["missing_release_of_claims"][0]["severity"] == "HIGH"
    assert [f["contract_id"] for f in codes["missing_dd882_patent_report"]] == [2]
    assert codes["missing_dd882_patent_report"][0]["severity"] == "MEDIUM"
    assert [f["contract_id"] for f in codes["missing_final_property_clearance"]] == [3]
    assert codes["missing_final_property_clearance"][0]["severity"] == "HIGH"
    assert d["closeout_readiness_score"] == 76.0 and d["grade"] == "C"
    assert d["closeout_risk_level"] == "Elevated"


def test_final_rates_and_quick_closeout(monkeypatch):
    _auth(monkeypatch)
    _reset()
    with conn() as c:
        _pkg(c, cid=1, contract_type="TM", final_rates_settled=0, quick_closeout_eligible=1, fee_holdback_dollars=265000.0)
        _pkg(c, cid=2, contract_type="COST_PLUS", final_rates_settled=0, quick_closeout_eligible=0, fee_holdback_dollars=10000.0)
        _pkg(c, cid=3, contract_type="FFP", final_rates_settled=0, quick_closeout_eligible=1, fee_holdback_dollars=7000.0)
        _pkg(c, cid=4, contract_type="TM", final_rates_settled=1, quick_closeout_eligible=1, fee_holdback_dollars=3000.0)
        _pkg(c, cid=5, contract_type="TM", closeout_status="closed", final_rates_settled=0, quick_closeout_eligible=1, fee_holdback_dollars=9000.0)
    d = _get().json()
    codes = _codes(d)
    assert [f["contract_id"] for f in codes["quick_closeout_opportunity_unclaimed"]] == [1]
    assert codes["quick_closeout_opportunity_unclaimed"][0]["severity"] == "MEDIUM"
    assert [f["contract_id"] for f in codes["final_indirect_rates_unsettled"]] == [2]
    assert codes["final_indirect_rates_unsettled"][0]["severity"] == "HIGH"
    assert d["quick_closeout_unlockable_dollars"] == 272000.0
    assert d["total_trapped_holdback_dollars"] == 285000.0


def test_final_voucher_holdback_and_dispute(monkeypatch):
    _auth(monkeypatch)
    _reset()
    with conn() as c:
        _pkg(c, cid=1, final_voucher_submitted=0, fee_holdback_dollars=142000.0)
        _pkg(c, cid=2, final_voucher_submitted=0, fee_holdback_dollars=0.0)
        _pkg(c, cid=3, closeout_status="closed", final_voucher_submitted=0, fee_holdback_dollars=80000.0)
        _pkg(c, cid=4, open_rea_cda_claim_dollars=620000.0, fee_holdback_dollars=190000.0)
        _pkg(c, cid=5, closeout_status="disputed")
    d = _get().json()
    codes = _codes(d)
    assert [f["contract_id"] for f in codes["final_voucher_missing_holdback_trapped"]] == [1]
    assert codes["final_voucher_missing_holdback_trapped"][0]["severity"] == "HIGH"
    disp = codes["open_rea_cda_dispute_blocking_closeout"]
    assert sorted(f["contract_id"] for f in disp) == [4, 5]
    assert all(f["severity"] == "CRITICAL" for f in disp)
    assert d["total_open_rea_cda_dollars"] == 620000.0
    assert d["total_trapped_holdback_dollars"] == 332000.0


def test_contract_filters(monkeypatch):
    _auth(monkeypatch)
    _reset()
    with conn() as c:
        _pkg(c, cid=1, contract_type="FFP", release_of_claims_signed=0)
        _pkg(c, cid=2, contract_type="TM", final_property_cleared=0)
        _pkg(c, cid=3, contract_type="COST_PLUS", final_patent_dd882_filed=0)
    d = _get("?contract_id=2").json()
    assert d["contract_id_filter"] == 2
    assert [p["contract_id"] for p in d["packages"]] == [2]
    assert [f["code"] for f in d["findings"]] == ["missing_final_property_clearance"]
    t = _get("?contract_type=cost_plus").json()
    assert t["contract_type_filter"] == "COST_PLUS"
    assert [p["contract_id"] for p in t["packages"]] == [3]
    tm = _get("?contract_type=tm").json()
    assert [p["contract_id"] for p in tm["packages"]] == [2]
    assert _get().json()["summary"]["packages_audited"] == 3


def test_markdown_formats(monkeypatch):
    _auth(monkeypatch)
    _reset()
    with conn() as c:
        _pkg(c, cid=1, release_of_claims_signed=0, fee_holdback_dollars=1000.0)
    for fmt in ("md", "markdown"):
        r = _get(f"?format={fmt}")
        assert r.headers["content-type"].startswith("text/markdown")
        assert "Executive Contract Closeout, Holdback Reclaim & Claims Report" in r.text
        assert "missing_release_of_claims" in r.text
        assert "FAR 42.708" in r.text
    assert _get("?format=json").headers["content-type"].startswith("application/json")


def test_seed_170_closeout_claims_demo_idempotent(monkeypatch):
    _auth(monkeypatch)
    mod = _load_seed()
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    db.execute("CREATE TABLE fin_customer_contracts (id INTEGER PRIMARY KEY, org_id INTEGER, name TEXT, contract_no TEXT)")
    for i in range(1, 6):
        db.execute("INSERT INTO fin_customer_contracts(id, org_id, name, contract_no) VALUES(?, 1, ?, ?)", (i, f"Demo Contract {i}", f"DEMO-{i}"))
    s = _S(db)
    mod.seed_170_closeout_claims_demo(s, 1, {})
    n1 = db.execute("SELECT COUNT(*) FROM k_contract_closeout_pkg").fetchone()[0]
    mod.seed_170_closeout_claims_demo(s, 1, {})
    n2 = db.execute("SELECT COUNT(*) FROM k_contract_closeout_pkg").fetchone()[0]
    assert n1 == n2 == 5
    assert db.execute("SELECT COUNT(DISTINCT contract_id) FROM k_contract_closeout_pkg").fetchone()[0] == 5

    src = (Path(__file__).resolve().parents[1] / "scripts" / "seed_full_demo.py").read_text()
    assert "seed_170_closeout_claims_demo(s, org, A)" in src
    assert src.index("seed_130_data_rights_ip_demo(s, org, A)") < src.index("        seed_170_closeout_claims_demo(s, org, A)")

    _reset()
    cols = [r[1] for r in db.execute("PRAGMA table_info(k_contract_closeout_pkg)").fetchall()]
    rows = db.execute("SELECT * FROM k_contract_closeout_pkg").fetchall()
    with conn() as c:
        for row in rows:
            vals = dict(zip(cols, tuple(row)))
            vals.pop("id", None)
            vals.pop("created_ts", None)
            names = ", ".join(vals)
            c.execute(f"INSERT INTO k_contract_closeout_pkg({names}) VALUES({', '.join('?' * len(vals))})", tuple(vals.values()))
    db.close()
    d = _get().json()
    per = {p["contract_id"]: sorted(p["finding_codes"]) for p in d["packages"]}
    assert per[1] == []
    assert per[2] == ["far_4_804_closeout_overdue", "final_voucher_missing_holdback_trapped", "missing_dd882_patent_report", "missing_release_of_claims"]
    assert per[3] == ["final_voucher_missing_holdback_trapped", "quick_closeout_opportunity_unclaimed"]
    assert per[4] == ["far_4_804_closeout_overdue", "final_indirect_rates_unsettled", "missing_final_property_clearance"]
    assert per[5] == ["open_rea_cda_dispute_blocking_closeout"]
    assert d["total_trapped_holdback_dollars"] == 1077000.0
    assert d["quick_closeout_unlockable_dollars"] == 265000.0
    assert d["total_open_rea_cda_dollars"] == 620000.0
    assert d["overdue_closeout_count"] == 2
    assert d["summary"]["critical_findings"] == 3 and d["summary"]["high_findings"] == 5 and d["summary"]["medium_findings"] == 2
    assert d["closeout_readiness_score"] == 0.0 and d["grade"] == "F"
