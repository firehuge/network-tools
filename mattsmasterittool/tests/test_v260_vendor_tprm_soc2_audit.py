"""Tests for v2.60 Enterprise & GovCon Vendor Third-Party Risk Management (TPRM), SOC 2 Type II Bridge-Letter, FedRAMP/ISO Authorization & Sub-Processor Concentration Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v260_vendor_tprm_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, kcontracts

URL = "/api/v1/contracts/vendor-tprm-soc2-audit"
ROOT = Path(__file__).resolve().parent.parent
BANNED = "c" + "ov"


def _auth(monkeypatch):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": 1, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _days_ago(n):
    return (dt.date.today() - dt.timedelta(days=n)).isoformat()


def _reset(c):
    kcontracts.ensure_vendor_tprm_table()
    c.execute("DELETE FROM k_vendor_tprm_assessments")
    c.execute("CREATE TABLE IF NOT EXISTS fin_customer_contracts(id INTEGER PRIMARY KEY, org_id INTEGER, name TEXT, kind TEXT, start TEXT, end_date TEXT, value REAL, status TEXT DEFAULT 'Active', notes TEXT, created TEXT)")
    cols = {r[1] for r in c.execute("PRAGMA table_info(fin_customer_contracts)").fetchall()}
    if "contract_no" not in cols:
        c.execute("ALTER TABLE fin_customer_contracts ADD COLUMN contract_no TEXT")
    for cid, no, name in ((901, "DEMO-C-901", "Demo Data Center Refresh"), (902, "DEMO-C-902", "Demo Edge Network Upgrade"), (903, "DEMO-C-903", "Demo Facility Security")):
        c.execute("INSERT OR REPLACE INTO fin_customer_contracts(id, org_id, name, contract_no, status) VALUES(?, 1, ?, ?, 'Active')", (cid, name, no))


def _vendor(c, code, name, cid=901, **kw):
    row = dict(
        org_id=1, contract_id=cid, vendor_code=code, vendor_name=name, tier="TIER_1_CRITICAL", service_category="CLOUD_IAAS",
        annual_spend_usd=1000000.0, federal_workload=0, soc2_type2_end_date=_days_ago(40), soc2_opinion="UNQUALIFIED",
        bridge_letter_signed=1, cuec_mapped=1, fedramp_or_iso_status="ISO_27001", cyber_insurance_limit_usd=10000000.0,
        subprocessor_count=3, single_source_spof=0, open_critical_findings=0, oldest_finding_age_days=0, dpa_baa_signed=1,
        notes="", created_at=dt.datetime.now().replace(microsecond=0).isoformat(),
    )
    row.update(kw)
    cols = list(row)
    c.execute(f"INSERT INTO k_vendor_tprm_assessments({', '.join(cols)}) VALUES({', '.join('?' for _ in cols)})", tuple(row[k] for k in cols))


def _seed_portfolio(c):
    _reset(c)
    _vendor(c, "VT-01", "Clean Federal Cloud", 901, federal_workload=1, fedramp_or_iso_status="FEDRAMP_HIGH", annual_spend_usd=4000000.0)
    _vendor(c, "VT-02", "Expired SOC Report SOC", 902, tier="TIER_2_HIGH", service_category="MANAGED_SOC", soc2_type2_end_date=_days_ago(400), annual_spend_usd=2000000.0)
    _vendor(c, "VT-03", "Missing SOC Report Payroll", 903, service_category="PAYROLL_HRIS", soc2_opinion="MISSING", soc2_type2_end_date=None, annual_spend_usd=500000.0)
    _vendor(c, "VT-04", "Adverse Opinion Analytics", 901, service_category="DATA_ANALYTICS", soc2_opinion="ADVERSE", annual_spend_usd=300000.0)
    _vendor(c, "VT-05", "Bridge Gap Vendor", 902, tier="TIER_2_HIGH", soc2_type2_end_date=_days_ago(120), bridge_letter_signed=0, annual_spend_usd=250000.0)
    _vendor(c, "VT-06", "Federal ISO Only Vendor", 903, federal_workload=1, fedramp_or_iso_status="ISO_27001", annual_spend_usd=700000.0)
    _vendor(c, "VT-07", "Overdue Findings Vendor", None, open_critical_findings=3, oldest_finding_age_days=45, annual_spend_usd=100000.0)
    _vendor(c, "VT-08", "Underinsured Vendor", None, cyber_insurance_limit_usd=4000000.0, annual_spend_usd=1000000.0)
    _vendor(c, "VT-09", "No DPA Vendor", 901, dpa_baa_signed=0, annual_spend_usd=150000.0)
    _vendor(c, "VT-10", "Unmapped CUEC Vendor", 902, tier="TIER_2_HIGH", cuec_mapped=0, annual_spend_usd=200000.0)
    _vendor(c, "VT-11", "Concentration Vendor", 903, single_source_spof=1, subprocessor_count=18, annual_spend_usd=800000.0)
    _vendor(c, "VT-12", "Clean Tier Three Utility", None, tier="TIER_3_STANDARD", soc2_opinion="MISSING", soc2_type2_end_date=None,
            cuec_mapped=0, cyber_insurance_limit_usd=0.0, annual_spend_usd=50000.0)
    _vendor(c, "VT-13", "Recent Report No Bridge Needed", 901, tier="TIER_2_HIGH", soc2_type2_end_date=_days_ago(90), bridge_letter_signed=0, annual_spend_usd=60000.0)
    _vendor(c, "VT-14", "Federal Moderate Vendor", 902, federal_workload=1, fedramp_or_iso_status="FEDRAMP_MODERATE", annual_spend_usd=90000.0)


def _by_vendor(d):
    out = {}
    for f in d["findings"]:
        out.setdefault(f["vendor_code"], set()).add(f["code"])
    return out


def test_all_nine_finding_types_summary_and_markdown(monkeypatch):
    seen = _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            _seed_portfolio(c)
        r = cl.get(URL)
        assert r.status_code == 200
        assert seen[-1] == "compliance:read"
        d = r.json()
        for k in ("summary", "by_tier", "by_contract", "vendors", "findings", "remediation_plan", "references"):
            assert k in d
        s = d["summary"]
        for k in ("total_vendors", "tier1_critical_count", "federal_workload_count", "total_annual_spend_usd", "at_risk_spend_usd",
                  "soc2_compliant_pct", "open_critical_vendor_findings", "critical_findings", "high_findings", "medium_findings",
                  "low_findings", "score", "grade", "risk_level"):
            assert k in s
        assert s["total_vendors"] == 14
        bv = _by_vendor(d)
        assert bv["VT-02"] == {"soc2_type2_missing_or_expired"}
        assert bv["VT-03"] == {"soc2_type2_missing_or_expired"}
        assert bv["VT-04"] == {"soc2_qualified_or_adverse_opinion"}
        assert bv["VT-05"] == {"soc2_bridge_letter_missing"}
        assert bv["VT-06"] == {"federal_workload_lacks_fedramp"}
        assert bv["VT-07"] == {"vendor_open_critical_findings_overdue"}
        assert bv["VT-08"] == {"cyber_insurance_underinsured"}
        assert bv["VT-09"] == {"dpa_baa_agreement_missing"}
        assert bv["VT-10"] == {"cuec_controls_unmapped"}
        assert bv["VT-11"] == {"fourth_party_spof_concentration"}
        for clean in ("VT-01", "VT-12", "VT-13", "VT-14"):
            assert clean not in bv, clean
        sev = {f["code"]: f["severity"] for f in d["findings"]}
        assert sev == {
            "soc2_type2_missing_or_expired": "CRITICAL",
            "soc2_qualified_or_adverse_opinion": "CRITICAL",
            "soc2_bridge_letter_missing": "HIGH",
            "federal_workload_lacks_fedramp": "CRITICAL",
            "vendor_open_critical_findings_overdue": "CRITICAL",
            "cyber_insurance_underinsured": "HIGH",
            "dpa_baa_agreement_missing": "HIGH",
            "cuec_controls_unmapped": "MEDIUM",
            "fourth_party_spof_concentration": "MEDIUM",
        }
        assert s["critical_findings"] == 5 and s["high_findings"] == 3 and s["medium_findings"] == 2 and s["low_findings"] == 0
        assert s["score"] == 0.0 and s["grade"] == "F"
        assert s["risk_level"].startswith("Critical")
        assert s["tier1_critical_count"] == 9
        assert s["federal_workload_count"] == 3
        assert s["open_critical_vendor_findings"] == 3
        assert [g["tier"] for g in d["by_tier"]] == ["TIER_1_CRITICAL", "TIER_2_HIGH", "TIER_3_STANDARD"]
        cites = " ".join(x["citation"] for x in d["references"])
        for ref in ("NIST SP 800-161r1", "AICPA Trust Services Criteria", "FedRAMP Rev 5", "ISO/IEC 27036"):
            assert ref in cites
        assert [x["priority"] for x in d["remediation_plan"]] == list(range(1, len(d["remediation_plan"]) + 1))
        assert len(d["remediation_plan"]) == 9
        ent = [v for v in d["vendors"] if v["vendor_code"] == "VT-07"][0]
        assert ent["contract_id"] is None

        for fmt in ("md", "markdown"):
            m = cl.get(URL, params={"format": fmt})
            assert m.status_code == 200
            assert m.headers["content-type"].startswith("text/markdown")
            assert m.text.startswith("# Executive Vendor TPRM, SOC 2 Type II & Fourth-Party Risk Audit")
            assert "soc2_bridge_letter_missing" in m.text
            assert BANNED not in m.text.lower()
        assert BANNED not in r.text.lower()


def test_spend_and_compliance_rate_math(monkeypatch):
    _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            _seed_portfolio(c)
        d = cl.get(URL).json()
        s = d["summary"]
        spends = {v["vendor_code"]: v["annual_spend_usd"] for v in d["vendors"]}
        assert round(s["total_annual_spend_usd"], 2) == round(sum(spends.values()), 2)
        at_risk = {"VT-02", "VT-03", "VT-04", "VT-05", "VT-06", "VT-07", "VT-08", "VT-09", "VT-10", "VT-11"}
        assert round(s["at_risk_spend_usd"], 2) == round(sum(spends[k] for k in at_risk), 2)
        # SOC 2 compliant: unqualified opinion, report end within 365 days, no missing bridge letter.
        # Not compliant: VT-02 (expired), VT-03 (missing), VT-04 (adverse), VT-05 (bridge gap), VT-12 (missing, tier 3).
        assert s["soc2_compliant_pct"] == round(100.0 * 9 / 14, 1)
        comp = {v["vendor_code"] for v in d["vendors"] if v["soc2_compliant"]}
        assert comp == {"VT-01", "VT-06", "VT-07", "VT-08", "VT-09", "VT-10", "VT-11", "VT-13", "VT-14"}
        t3 = [g for g in d["by_tier"] if g["tier"] == "TIER_3_STANDARD"][0]
        assert t3["vendors"] == 1 and t3["at_risk_vendors"] == 0 and t3["score"] == 100.0
        assert round(sum(g["annual_spend_usd"] for g in d["by_contract"]), 2) == round(s["total_annual_spend_usd"], 2)
        assert round(sum(g["at_risk_spend_usd"] for g in d["by_tier"]), 2) == round(s["at_risk_spend_usd"], 2)


def test_filters(monkeypatch):
    _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            _seed_portfolio(c)
        d = cl.get(URL, params={"contract_id": 902}).json()
        assert d["contract_id_filter"] == 902
        assert {v["vendor_code"] for v in d["vendors"]} == {"VT-02", "VT-05", "VT-10", "VT-14"}
        d = cl.get(URL, params={"tier": "tier_2_high"}).json()
        assert d["tier_filter"] == "TIER_2_HIGH"
        assert {v["vendor_code"] for v in d["vendors"]} == {"VT-02", "VT-05", "VT-10", "VT-13"}
        d = cl.get(URL, params={"tier": "TIER_3_STANDARD"}).json()
        assert d["summary"]["total_vendors"] == 1 and d["findings"] == []
        assert d["summary"]["score"] == 100.0 and d["summary"]["grade"] == "A" and d["summary"]["risk_level"] == "Low"
        for val in ("1", "true"):
            d = cl.get(URL, params={"federal_workload": val}).json()
            assert d["federal_workload_filter"] == 1
            assert {v["vendor_code"] for v in d["vendors"]} == {"VT-01", "VT-06", "VT-14"}
        for val in ("0", "false"):
            d = cl.get(URL, params={"federal_workload": val}).json()
            assert d["federal_workload_filter"] == 0
            assert d["summary"]["total_vendors"] == 11 and d["summary"]["federal_workload_count"] == 0
        d = cl.get(URL, params={"contract_id": "abc", "tier": "nope", "federal_workload": "maybe"}).json()
        assert d["summary"]["total_vendors"] == 14
        assert d["contract_id_filter"] is None and d["tier_filter"] is None and d["federal_workload_filter"] is None


def test_boundary_rules(monkeypatch):
    _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            _reset(c)
            _vendor(c, "B-01", "Exactly 365 days", soc2_type2_end_date=_days_ago(365), bridge_letter_signed=0)
            _vendor(c, "B-02", "Exactly 366 days", soc2_type2_end_date=_days_ago(366), bridge_letter_signed=0)
            _vendor(c, "B-03", "Spend drives insurance floor", annual_spend_usd=3000000.0, cyber_insurance_limit_usd=5500000.0)
            _vendor(c, "B-04", "Critical finding exactly 30 days", open_critical_findings=1, oldest_finding_age_days=30)
            _vendor(c, "B-05", "Tier two many subprocessors", tier="TIER_2_HIGH", subprocessor_count=40, single_source_spof=1)
            _vendor(c, "B-06", "Tier one fifteen subprocessors", subprocessor_count=15)
        bv = _by_vendor(cl.get(URL).json())
        assert bv["B-01"] == {"soc2_bridge_letter_missing"}
        assert bv["B-02"] == {"soc2_type2_missing_or_expired"}
        assert bv["B-03"] == {"cyber_insurance_underinsured"}
        assert "B-04" not in bv
        assert "B-05" not in bv
        assert bv["B-06"] == {"fourth_party_spof_concentration"}


def test_zero_vendor_clean_state_and_lazy_table(monkeypatch):
    _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            _reset(c)
            c.execute("DROP TABLE IF EXISTS k_vendor_tprm_assessments")
        r = cl.get(URL)
        assert r.status_code == 200
        d = r.json()
        s = d["summary"]
        assert s["total_vendors"] == 0 and s["soc2_compliant_pct"] == 100.0
        assert s["total_annual_spend_usd"] == 0.0 and s["at_risk_spend_usd"] == 0.0
        assert s["score"] == 100.0 and s["grade"] == "A" and s["risk_level"] == "Low"
        assert d["findings"] == [] and d["vendors"] == [] and d["remediation_plan"] == []
        with conn() as c:
            assert c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='k_vendor_tprm_assessments'").fetchone()
        m = cl.get(URL, params={"format": "md"})
        assert m.status_code == 200 and "No findings." in m.text
        assert m.text.startswith("# Executive Vendor TPRM, SOC 2 Type II & Fourth-Party Risk Audit")
    src = inspect.getsource(kcontracts.migrate)
    assert "VENDOR_TPRM_SCHEMA" in src
    assert "CREATE TABLE IF NOT EXISTS k_vendor_tprm_assessments" in kcontracts.VENDOR_TPRM_SCHEMA
    for col in ("org_id INTEGER NOT NULL", "contract_id INTEGER", "vendor_code TEXT NOT NULL", "vendor_name TEXT NOT NULL",
                "tier TEXT NOT NULL", "service_category TEXT NOT NULL", "annual_spend_usd REAL NOT NULL DEFAULT 0.0",
                "federal_workload INTEGER NOT NULL DEFAULT 0", "soc2_type2_end_date TEXT", "soc2_opinion TEXT NOT NULL DEFAULT 'UNQUALIFIED'",
                "bridge_letter_signed INTEGER NOT NULL DEFAULT 1", "cuec_mapped INTEGER NOT NULL DEFAULT 1",
                "fedramp_or_iso_status TEXT NOT NULL DEFAULT 'ISO_27001'", "cyber_insurance_limit_usd REAL NOT NULL DEFAULT 0.0",
                "subprocessor_count INTEGER NOT NULL DEFAULT 0", "single_source_spof INTEGER NOT NULL DEFAULT 0",
                "open_critical_findings INTEGER NOT NULL DEFAULT 0", "oldest_finding_age_days INTEGER NOT NULL DEFAULT 0",
                "dpa_baa_signed INTEGER NOT NULL DEFAULT 1", "notes TEXT", "created_at TEXT"):
        assert col in kcontracts.VENDOR_TPRM_SCHEMA


def _load_seed(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_seed_260_vendor_tprm_soc2_demo_idempotent():
    mod = _load_seed("seed_full_demo_v260")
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
    mod.seed_260_vendor_tprm_soc2_demo(s, 1, {})
    n1 = db.execute("SELECT COUNT(*) FROM k_vendor_tprm_assessments").fetchone()[0]
    mod.seed_260_vendor_tprm_soc2_demo(s, 1, {})
    n2 = db.execute("SELECT COUNT(*) FROM k_vendor_tprm_assessments").fetchone()[0]
    assert n1 == 6 and n2 == 6
    rows = {r[0]: r for r in db.execute("SELECT vendor_code, contract_id, tier, federal_workload, soc2_opinion, bridge_letter_signed, cuec_mapped, fedramp_or_iso_status, dpa_baa_signed FROM k_vendor_tprm_assessments")}
    assert len({r[1] for r in rows.values() if r[1] is not None}) == 4
    assert sum(1 for r in rows.values() if r[1] is None) == 2
    assert rows["VND-TPRM-001"][7] == "FEDRAMP_HIGH" and rows["VND-TPRM-001"][3] == 1
    assert rows["VND-TPRM-003"][4] == "QUALIFIED" and rows["VND-TPRM-003"][8] == 0
    assert rows["VND-TPRM-004"][5] == 0 and rows["VND-TPRM-004"][6] == 0
    blob = " ".join(str(v) for row in db.execute("SELECT * FROM k_vendor_tprm_assessments").fetchall() for v in tuple(row)).lower()
    assert "192.168." not in blob and BANNED not in blob
    db.close()

    src = inspect.getsource(mod.main)
    assert "seed_260_vendor_tprm_soc2_demo(s, org, A)" in src
    prior = "seed_240_dcaa_timekeeping_demo(s, org, A)" if "seed_240_dcaa_timekeeping_demo(s, org, A)" in src else "seed_180_cyber_incident_sla_demo(s, org, A)"
    assert src.index(prior) < src.index("seed_260_vendor_tprm_soc2_demo(s, org, A)")


def test_seeded_demo_findings(monkeypatch):
    _auth(monkeypatch)
    mod = _load_seed("seed_full_demo_v260b")
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            _reset(c)

            class S:
                db = c

                def has_table(self, t):
                    return c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (t,)).fetchone() is not None

            mod.seed_260_vendor_tprm_soc2_demo(S(), 1, {})
        d = cl.get(URL).json()
        bv = _by_vendor(d)
        assert d["summary"]["total_vendors"] == 6
        assert "VND-TPRM-001" not in bv
        assert bv["VND-TPRM-002"] == {"soc2_type2_missing_or_expired", "federal_workload_lacks_fedramp", "vendor_open_critical_findings_overdue"}
        assert bv["VND-TPRM-003"] == {"soc2_qualified_or_adverse_opinion", "dpa_baa_agreement_missing", "cyber_insurance_underinsured"}
        assert bv["VND-TPRM-004"] == {"soc2_bridge_letter_missing", "cuec_controls_unmapped"}
        assert bv["VND-TPRM-005"] == {"fourth_party_spof_concentration"}
        assert "VND-TPRM-006" not in bv
