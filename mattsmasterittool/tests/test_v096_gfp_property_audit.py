"""Tests for v0.96 DFARS 252.245-7003 / FAR Part 45 GFP & CAP Accountability, IUID & DCMA PMSA Readiness Auditor."""
import datetime as dt
import os
import sqlite3
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v96_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq


def _day(delta):
    return (dt.datetime.now(dt.timezone.utc).date() + dt.timedelta(days=delta)).isoformat()


def _auth(monkeypatch):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": 1, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _insert_contract(c, name, status, pop_end):
    return c.execute(
        "INSERT INTO fin_customer_contracts(org_id, name, kind, value, status, pop_end, end_date) VALUES(1, ?, 'FFP', 100000, ?, ?, ?)",
        (name, status, pop_end, pop_end),
    ).lastrowid


def _insert_item(c, cid, tag, **kw):
    row = dict(
        org_id=1, contract_id=cid, asset_id=None, property_tag=tag, iuid="D0TEST" + tag, serial_number="SN-" + tag,
        property_type="GFP", description="Demo property " + tag, unit_value=1000.0, custodian="Custodian A",
        location="Demo Room 1", condition_code="A", last_inventory_ts=_day(-30), ltdd_status="none",
        disposition_status="active",
    )
    row.update(kw)
    cols = ", ".join(row)
    c.execute(f"INSERT INTO k_gfp_property({cols}) VALUES({', '.join('?' * len(row))})", tuple(row.values()))


def test_gfp_property_audit_findings_score_filter_and_markdown(monkeypatch):
    seen = _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            c.execute("DELETE FROM k_gfp_property")
            active = _insert_contract(c, "GFP Active Program", "Active", _day(400))
            closed = _insert_contract(c, "GFP Closed Program", "Closed", _day(-20))
            ending = _insert_contract(c, "GFP Ending Program", "Active", _day(45))
            asset = c.execute("INSERT INTO assets(name, type) VALUES('DEMO-GFP-ASSET', 'server')").lastrowid
            _insert_item(c, active, "OK-1", asset_id=asset, unit_value=12000.0)
            _insert_item(c, active, "NOIUID", unit_value=7500.0, iuid="")
            _insert_item(c, active, "STALE", last_inventory_ts=_day(-400))
            _insert_item(c, active, "NOINV", last_inventory_ts="")
            _insert_item(c, active, "LOST", condition_code="L", ltdd_status="open")
            _insert_item(c, active, "REPORTED", condition_code="L", ltdd_status="reported_dcma")
            _insert_item(c, active, "NOCUST", custodian="", location="")
            _insert_item(c, closed, "CLOSEOUT", disposition_status="excess_pcarss_pending")
            _insert_item(c, ending, "ENDING")
            _insert_item(c, closed, "DISPOSED", disposition_status="disposed", iuid="")

        r = cl.get("/api/v1/contracts/gfp-property-audit")
        assert r.status_code == 200
        assert seen and seen[-1] == "compliance:read"
        d = r.json()
        codes = {}
        for f in d["findings"]:
            codes.setdefault(f["code"], []).append(f)
        assert {f["property_tag"] for f in codes["missing_iuid"]} == {"NOIUID"}
        assert all(f["severity"] == "HIGH" for f in codes["missing_iuid"])
        assert {f["property_tag"] for f in codes["overdue_physical_inventory"]} == {"STALE", "NOINV"}
        assert {f["property_tag"] for f in codes["unreported_ltdd"]} == {"LOST"}
        assert codes["unreported_ltdd"][0]["severity"] == "CRITICAL"
        assert {f["property_tag"] for f in codes["missing_custody_record"]} == {"NOCUST"}
        assert codes["missing_custody_record"][0]["severity"] == "MEDIUM"
        assert {f["property_tag"] for f in codes["closeout_disposition_overdue"]} == {"CLOSEOUT", "ENDING"}

        s = d["summary"]
        assert s["total_items"] == 10
        assert s["itam_linked_count"] == 1
        assert s["critical_findings"] == 1 and s["high_findings"] == 5 and s["medium_findings"] == 1
        # 100 - 20*1 - 10*5 - 4*1 = 26
        assert d["pmsa_score"] == 26.0
        assert d["grade"] == "F"
        assert d["pmsa_status"] == "withholding_risk"
        assert d["dfars_withholding_exposure_pct"] == 10
        assert {b["contract_name"] for b in d["by_contract"]} >= {"GFP Active Program", "GFP Closed Program", "GFP Ending Program"}
        assert d["remediation_plan"][0]["code"] == "unreported_ltdd"
        cites = {x["citation"] for x in d["references"]}
        assert cites == {"FAR 52.245-1", "DFARS 252.245-7003", "DFARS 252.211-7003", "DFARS 252.242-7005", "FAR 45.6"}

        # contract_id filter: closed contract has CLOSEOUT (high) only; DISPOSED is excluded from active checks
        r2 = cl.get(f"/api/v1/contracts/gfp-property-audit?contract_id={closed}")
        d2 = r2.json()
        assert d2["contract_id_filter"] == closed
        assert d2["summary"]["total_items"] == 2
        assert [f["code"] for f in d2["findings"]] == ["closeout_disposition_overdue"]
        assert d2["pmsa_score"] == 90.0 and d2["grade"] == "A"
        assert d2["pmsa_status"] == "deficiency_risk" and d2["dfars_withholding_exposure_pct"] == 5

        # inventory_max_age_days widens the window so the 400-day-old inventory is no longer overdue
        d3 = cl.get(f"/api/v1/contracts/gfp-property-audit?contract_id={active}&inventory_max_age_days=500").json()
        assert {f["property_tag"] for f in d3["findings"] if f["code"] == "overdue_physical_inventory"} == {"NOINV"}

        rm = cl.get("/api/v1/contracts/gfp-property-audit?format=md")
        assert rm.status_code == 200
        assert rm.headers["content-type"].startswith("text/markdown")
        for needle in ("DCMA PMSA Audit Readiness Report", "DFARS 252.242-7005", "Withholding Exposure: **10%**",
                       "## Contract Breakdown", "## Findings", "unreported_ltdd", "## Prioritized Remediation Steps",
                       "GFP Closed Program", "FAR 45.6"):
            assert needle in rm.text, needle


def test_gfp_property_audit_clean_is_compliant(monkeypatch):
    _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            c.execute("DELETE FROM k_gfp_property")
            cid = _insert_contract(c, "GFP Clean Program", "Active", _day(500))
            _insert_item(c, cid, "CLEAN-1", unit_value=9000.0)
        d = cl.get(f"/api/v1/contracts/gfp-property-audit?contract_id={cid}").json()
        assert d["findings"] == []
        assert d["pmsa_score"] == 100.0 and d["grade"] == "A"
        assert d["pmsa_status"] == "compliant" and d["dfars_withholding_exposure_pct"] == 0


def test_seed_096_gfp_property_demo_idempotent():
    import importlib.util
    from app.p4 import kcontracts

    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts", "seed_full_demo.py")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v096", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    db_path = os.path.join(tempfile.mkdtemp(prefix="mmit_v96_seed_"), "seed.db")
    db = sqlite3.connect(db_path)
    db.execute("CREATE TABLE fin_customer_contracts(id INTEGER PRIMARY KEY, org_id INTEGER, contract_no TEXT, name TEXT, kind TEXT, contract_type TEXT, start TEXT, end_date TEXT, pop_start TEXT, pop_end TEXT, value REAL, ceiling REAL, status TEXT, pm_owner TEXT, agency_path TEXT, prime_or_sub TEXT, notes TEXT)")
    db.execute("CREATE TABLE assets(id INTEGER PRIMARY KEY, name TEXT)")
    db.execute("INSERT INTO fin_customer_contracts(org_id, contract_no, name, status, pop_end) VALUES(1, 'DEMO-C-0001', 'DEMO: Managed network services', 'Active', ?)", (_day(400),))
    db.execute("INSERT INTO fin_customer_contracts(org_id, contract_no, name, status, pop_end) VALUES(1, 'DEMO-C-0002', 'DEMO: Security operations support', 'Active', ?)", (_day(500),))
    db.execute("INSERT INTO assets(name) VALUES('DEMO-FW-01')")
    db.commit()
    kcontracts.ensure_gfp_table()

    class S:
        def __init__(self, d):
            self.db = d

        def has_table(self, t):
            return self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (t,)).fetchone() is not None

    s = S(db)
    mod.seed_096_gfp_property_demo(s, 1, {"DEMO-FW-01": 1})
    n1 = db.execute("SELECT COUNT(*) FROM k_gfp_property").fetchone()[0]
    c1 = db.execute("SELECT COUNT(*) FROM fin_customer_contracts").fetchone()[0]
    mod.seed_096_gfp_property_demo(s, 1, {"DEMO-FW-01": 1})
    n2 = db.execute("SELECT COUNT(*) FROM k_gfp_property").fetchone()[0]
    c2 = db.execute("SELECT COUNT(*) FROM fin_customer_contracts").fetchone()[0]
    assert n1 == 9 and n2 == 9
    assert c1 == 3 and c2 == 3
    assert db.execute("SELECT COUNT(*) FROM k_gfp_property WHERE asset_id IS NOT NULL").fetchone()[0] >= 1
    assert db.execute("SELECT COUNT(*) FROM k_gfp_property WHERE unit_value >= 5000 AND COALESCE(iuid,'')=''").fetchone()[0] == 1
    assert db.execute("SELECT COUNT(*) FROM k_gfp_property WHERE condition_code='L' AND ltdd_status='open'").fetchone()[0] == 1
    assert db.execute("SELECT COUNT(*) FROM k_gfp_property WHERE disposition_status='excess_pcarss_pending'").fetchone()[0] == 1
    db.close()
