"""Tests for v1.50 Buy American Act (FAR 52.225-1), Trade Agreements Act (FAR 52.225-5), NDAA Section 889 (FAR 52.204-25) & Specialty Metals Supply-Chain Origin Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v150_supply_origin_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, kcontracts

URL = "/api/v1/contracts/supply-origin-889-audit"


def _auth(monkeypatch):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": 1, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _ago(days):
    return (dt.date.today() - dt.timedelta(days=days)).isoformat()


def _reset(c):
    kcontracts.ensure_supply_origin_889_table()
    c.execute("DELETE FROM k_supply_origin_889")
    c.execute("CREATE TABLE IF NOT EXISTS fin_customer_contracts(id INTEGER PRIMARY KEY, org_id INTEGER, name TEXT, kind TEXT, start TEXT, end_date TEXT, value REAL, status TEXT DEFAULT 'Active', notes TEXT, created TEXT)")
    cols = {r[1] for r in c.execute("PRAGMA table_info(fin_customer_contracts)").fetchall()}
    if "contract_no" not in cols:
        c.execute("ALTER TABLE fin_customer_contracts ADD COLUMN contract_no TEXT")
    for cid, no, name in ((901, "DEMO-C-901", "Demo Data Center Refresh"), (902, "DEMO-C-902", "Demo Edge Network Upgrade"), (903, "DEMO-C-903", "Demo Facility Security")):
        c.execute("INSERT OR REPLACE INTO fin_customer_contracts(id, org_id, name, contract_no, status) VALUES(?, 1, ?, ?, 'Active')", (cid, name, no))


def _item(c, sku, name, cid=901, **kw):
    row = dict(
        org_id=1, contract_id=cid, item_sku=sku, item_name=name, manufacturer="Demo Manufacturer",
        country_of_origin="US", taa_applicable=1, taa_waiver_approved=0, baa_applicable=0,
        domestic_content_pct=100.0, baa_waiver_approved=0, ndaa_889_part_a_hit=0, ndaa_889_part_b_hit=0,
        ndaa_889_attestation_ts=_ago(30), specialty_metals_applicable=0, specialty_metals_compliant=1,
        order_value_dollars=1000.0, notes="",
    )
    row.update(kw)
    cols = ", ".join(row)
    c.execute(f"INSERT INTO k_supply_origin_889({cols}) VALUES({', '.join('?' * len(row))})", tuple(row.values()))


def _codes(d):
    out = {}
    for f in d["findings"]:
        out.setdefault(f["code"], []).append(f)
    return out


def _seed_portfolio(c):
    _reset(c)
    _item(c, "SRV-01", "Rackmount Server", 901, baa_applicable=1, domestic_content_pct=88.0, order_value_dollars=420000.0)
    _item(c, "SW-01", "Edge Switch", 902, country_of_origin="CN", order_value_dollars=185000.0)
    _item(c, "CAM-01", "Facility Security Camera", 903, ndaa_889_part_b_hit=1, order_value_dollars=45000.0)
    _item(c, "PWR-01", "Industrial Power Enclosure", 901, taa_applicable=0, baa_applicable=1, domestic_content_pct=52.0,
          specialty_metals_applicable=1, specialty_metals_compliant=0, order_value_dollars=310000.0)
    _item(c, "OPT-01", "Optical Transceiver Batch", 902, country_of_origin="tw", ndaa_889_attestation_ts=_ago(410), order_value_dollars=95000.0)
    _item(c, "RTR-01", "Core Router", 903, ndaa_889_part_a_hit=1, ndaa_889_attestation_ts="", order_value_dollars=60000.0)
    _item(c, "LAP-01", "Rugged Laptop", 903, country_of_origin="VN", taa_waiver_approved=1, ndaa_889_attestation_ts="not-a-date", order_value_dollars=20000.0)
    _item(c, "CAB-01", "Steel Equipment Cabinet", 901, baa_applicable=1, domestic_content_pct=40.0, baa_waiver_approved=1, order_value_dollars=15000.0)


def test_all_finding_types_scoring_dedup_filters_and_markdown(monkeypatch):
    seen = _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            _seed_portfolio(c)
        r = cl.get(URL)
        assert r.status_code == 200
        assert seen and seen[-1] == "compliance:read"
        d = r.json()
        for k in ("summary", "by_contract", "items", "findings", "remediation_plan", "references",
                  "supply_origin_score", "grade", "procurement_risk_level", "total_order_value_dollars",
                  "noncompliant_order_value_dollars", "fca_treble_exposure_dollars", "taa_compliant_pct", "ndaa_889_clean_pct"):
            assert k in d
        codes = _codes(d)

        def skus(code):
            return sorted(f["item_sku"] for f in codes.get(code, []))

        expected = {
            "ndaa_889_part_a_prohibited_delivery": ("CRITICAL", ["RTR-01"]),
            "ndaa_889_part_b_enterprise_use": ("CRITICAL", ["CAM-01"]),
            "ndaa_889_attestation_stale": ("HIGH", ["LAP-01", "OPT-01", "RTR-01"]),
            "taa_non_designated_origin": ("CRITICAL", ["SW-01"]),
            "baa_domestic_content_shortfall": ("HIGH", ["PWR-01"]),
            "specialty_metals_noncompliant": ("HIGH", ["PWR-01"]),
        }
        for code, (sev, want) in expected.items():
            assert skus(code) == want, code
            assert all(f["severity"] == sev for f in codes[code]), code
        assert len(d["findings"]) == 8
        assert "410 days old" in codes["ndaa_889_attestation_stale"][[f["item_sku"] for f in codes["ndaa_889_attestation_stale"]].index("OPT-01")]["detail"]
        assert all(f["contract_no"].startswith("DEMO-C-") for f in d["findings"])
        sw = codes["taa_non_designated_origin"][0]
        assert sw["contract_id"] == 902 and sw["contract_no"] == "DEMO-C-902" and sw["contract_name"] == "Demo Edge Network Upgrade"

        items = {x["item_sku"]: x for x in d["items"]}
        assert items["SRV-01"]["finding_codes"] == [] and items["CAB-01"]["finding_codes"] == []
        assert items["OPT-01"]["country_of_origin"] == "TW" and items["OPT-01"]["taa_designated_country"] is True
        assert items["SW-01"]["taa_designated_country"] is False
        assert items["LAP-01"]["taa_compliant"] is True  # waiver approved
        assert items["PWR-01"]["finding_codes"].count("baa_domestic_content_shortfall") == 1
        assert items["PWR-01"]["noncompliant"] is True

        s = d["summary"]
        assert s["items_audited"] == 8 and s["contracts"] == 3
        crit, high, med = s["critical_findings"], s["high_findings"], s["medium_findings"]
        assert (crit, high, med) == (3, 5, 0)
        assert d["supply_origin_score"] == max(0.0, 100 - 20 * crit - 10 * high - 4 * med) == 0.0
        assert d["grade"] == "F"
        assert d["procurement_risk_level"] == "Critical \u2014 FCA / Award-Block Risk"
        assert d["total_order_value_dollars"] == 1150000.0
        # distinct noncompliant items: SW 185k + CAM 45k + PWR 310k (two HIGH findings, counted once) + OPT 95k + RTR 60k + LAP 20k
        assert d["noncompliant_order_value_dollars"] == 715000.0
        assert d["fca_treble_exposure_dollars"] == 2145000.0
        # TAA applicable: all except PWR -> 7; SW is the only TAA violation
        assert s["taa_applicable_items"] == 7 and s["taa_compliant_items"] == 6
        assert d["taa_compliant_pct"] == round(6 / 7 * 100.0, 2)
        # 889 clean: CAM (Part B) and RTR (Part A) are hits -> 6 of 8
        assert d["ndaa_889_clean_pct"] == 75.0

        bc = {b["contract_id"]: b for b in d["by_contract"]}
        assert bc[901]["noncompliant_order_value_dollars"] == 310000.0
        assert bc[901]["order_value_dollars"] == 745000.0
        assert bc[901]["procurement_risk_level"] == "Elevated"
        assert bc[902]["noncompliant_order_value_dollars"] == 280000.0
        assert bc[902]["fca_treble_exposure_dollars"] == 840000.0
        assert bc[903]["contract_no"] == "DEMO-C-903"

        cites = {x["citation"] for x in d["references"]}
        assert {"FAR 52.204-25 NDAA Section 889", "FAR 52.225-5 TAA", "FAR 52.225-1 Buy American Act",
                "DFARS 252.225-7009 Specialty Metals", "31 USC 3729 False Claims Act"} <= cites
        assert d["remediation_plan"][0]["severity"] == "CRITICAL"
        assert [x["priority"] for x in d["remediation_plan"]] == list(range(1, len(d["remediation_plan"]) + 1))
        assert d["findings"][0]["severity"] == "CRITICAL"

        # contract_id filter
        f = cl.get(URL, params={"contract_id": 901}).json()
        assert f["contract_id_filter"] == 901
        assert {x["item_sku"] for x in f["items"]} == {"SRV-01", "PWR-01", "CAB-01"}
        assert f["summary"]["contracts"] == 1
        assert (f["summary"]["critical_findings"], f["summary"]["high_findings"]) == (0, 2)
        assert f["supply_origin_score"] == 80.0 and f["grade"] == "B"
        assert f["procurement_risk_level"] == "Elevated"
        assert f["noncompliant_order_value_dollars"] == 310000.0

        bad = cl.get(URL, params={"contract_id": "abc"}).json()
        assert bad["contract_id_filter"] is None and bad["summary"]["items_audited"] == 8

        # baa_min_domestic_pct: raising to 90 flags the 88% server
        hi = cl.get(URL, params={"contract_id": 901, "baa_min_domestic_pct": 90}).json()
        assert hi["baa_min_domestic_pct"] == 90.0
        assert sorted(x["item_sku"] for x in hi["findings"] if x["code"] == "baa_domestic_content_shortfall") == ["PWR-01", "SRV-01"]
        # lowering to 50 clears the 52% enclosure shortfall
        lo = cl.get(URL, params={"contract_id": 901, "baa_min_domestic_pct": "50"}).json()
        assert lo["baa_min_domestic_pct"] == 50.0
        assert "baa_domestic_content_shortfall" not in {x["code"] for x in lo["findings"]}
        assert lo["supply_origin_score"] == 90.0 and lo["grade"] == "A"
        inv = cl.get(URL, params={"baa_min_domestic_pct": "xyz"}).json()
        assert inv["baa_min_domestic_pct"] == 65.0

        for fmt in ("md", "markdown"):
            m = cl.get(URL, params={"format": fmt})
            assert m.status_code == 200
            assert m.headers["content-type"].startswith("text/markdown")
            body = m.text
            assert "Executive BAA, TAA & NDAA Section 889 Supply-Chain Origin Audit Report" in body
            assert "## Contract Breakdown" in body and "## Supply Items" in body and "## Findings" in body and "## Remediation Checklist" in body
            assert "taa_non_designated_origin" in body and "ndaa_889_part_b_enterprise_use" in body
            assert "FAR 52.204-25 NDAA Section 889" in body and "31 USC 3729 False Claims Act" in body
            assert "$2,145,000.00" in body


def test_attestation_boundary_and_designated_country_set(monkeypatch):
    _auth(monkeypatch)
    designated = {"US", "CA", "MX", "GB", "DE", "FR", "JP", "KR", "TW", "AU", "NZ", "IL", "SG", "CH"}
    excluded = {"CN", "IN", "RU", "VN", "TH", "ID", "MY", "BR", "PK", "BY", "IR", "KP"}
    assert designated <= kcontracts.TAA_DESIGNATED_COUNTRIES
    assert not (excluded & kcontracts.TAA_DESIGNATED_COUNTRIES)
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            _reset(c)
            _item(c, "B-365", "Boundary Item 365", ndaa_889_attestation_ts=_ago(365))
            _item(c, "B-366", "Boundary Item 366", ndaa_889_attestation_ts=_ago(366))
        d = cl.get(URL).json()
        assert [f["item_sku"] for f in d["findings"]] == ["B-366"]
        assert d["findings"][0]["code"] == "ndaa_889_attestation_stale"
        assert d["supply_origin_score"] == 90.0 and d["grade"] == "A"
        assert d["procurement_risk_level"] == "Elevated"


def test_clean_compliant_case_and_empty_table(monkeypatch):
    _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            _reset(c)
            _item(c, "SRV-OK", "Rackmount Server", baa_applicable=1, domestic_content_pct=88.0, order_value_dollars=420000.0)
            _item(c, "OPT-OK", "Optical Transceiver Batch", country_of_origin="TW", order_value_dollars=95000.0)
        d = cl.get(URL).json()
        assert d["findings"] == [] and d["remediation_plan"] == []
        assert d["supply_origin_score"] == 100.0 and d["grade"] == "A"
        assert d["procurement_risk_level"] == "Low"
        assert d["total_order_value_dollars"] == 515000.0
        assert d["noncompliant_order_value_dollars"] == 0.0 and d["fca_treble_exposure_dollars"] == 0.0
        assert d["taa_compliant_pct"] == 100.0 and d["ndaa_889_clean_pct"] == 100.0
        m = cl.get(URL, params={"format": "md"})
        assert "No findings." in m.text and "No remediation required." in m.text

        with conn() as c:
            c.execute("DROP TABLE IF EXISTS k_supply_origin_889")
        e = cl.get(URL)
        assert e.status_code == 200
        assert e.json()["summary"]["items_audited"] == 0 and e.json()["supply_origin_score"] == 100.0
        with conn() as c:
            assert c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='k_supply_origin_889'").fetchone()


def test_requires_compliance_read_scope():
    src = inspect.getsource(kcontracts.api_contracts_supply_origin_889_audit)
    assert 'apiq.authenticate(request, "compliance:read")' in src
    with TestClient(fastapi_app) as cl:
        r = cl.get(URL)
        assert r.status_code in (401, 403)


def _load_seed():
    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location("seed_full_demo_v150", root / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_seed_150_supply_origin_889_demo_idempotent():
    mod = _load_seed()
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE fin_customer_contracts(id INTEGER PRIMARY KEY, org_id INTEGER, contract_no TEXT, name TEXT, status TEXT)")
    for i in range(1, 6):
        db.execute("INSERT INTO fin_customer_contracts(id, org_id, contract_no, name, status) VALUES(?, 1, ?, ?, 'Active')", (i, f"DEMO-C-{i}", f"Demo Contract {i}"))
    db.commit()

    class S:
        def __init__(self, d):
            self.db = d

        def has_table(self, t):
            return self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (t,)).fetchone() is not None

    s = S(db)
    mod.seed_150_supply_origin_889_demo(s, 1, {})
    n1 = db.execute("SELECT COUNT(*) FROM k_supply_origin_889").fetchone()[0]
    mod.seed_150_supply_origin_889_demo(s, 1, {})
    n2 = db.execute("SELECT COUNT(*) FROM k_supply_origin_889").fetchone()[0]
    assert n1 == 5 and n2 == 5
    rows = {r[0]: r for r in db.execute("SELECT item_sku, country_of_origin, order_value_dollars, taa_applicable, baa_applicable, domestic_content_pct, ndaa_889_part_b_hit, specialty_metals_applicable, specialty_metals_compliant, ndaa_889_attestation_ts, contract_id FROM k_supply_origin_889")}
    assert rows["DEMO-SRV-2U-150"][1:6] == ("US", 420000.0, 1, 1, 88.0)
    assert rows["DEMO-SW-EDGE-150"][1:3] == ("CN", 185000.0)
    assert rows["DEMO-CAM-SEC-150"][2] == 45000.0 and rows["DEMO-CAM-SEC-150"][6] == 1
    assert rows["DEMO-PWR-ENC-150"][2] == 310000.0 and rows["DEMO-PWR-ENC-150"][5] == 52.0
    assert rows["DEMO-PWR-ENC-150"][7:9] == (1, 0)
    assert rows["DEMO-OPT-XCVR-150"][1:3] == ("TW", 95000.0)
    assert rows["DEMO-OPT-XCVR-150"][9] == (dt.date.today() - dt.timedelta(days=410)).isoformat()
    assert len({r[10] for r in rows.values()}) == 5
    blob = " ".join(str(v) for row in db.execute("SELECT * FROM k_supply_origin_889").fetchall() for v in tuple(row)).lower()
    assert "192.168." not in blob
    db.close()

    src = inspect.getsource(mod.main)
    assert "seed_150_supply_origin_889_demo(s, org, A)" in src
    assert src.index("seed_120_ethics_compliance_demo(s, org, A)") < src.index("seed_150_supply_origin_889_demo(s, org, A)")
