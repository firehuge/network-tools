"""Tests for v2.40 DCAA Timekeeping, Labor Distribution, Floor-Check & Uncompensated Overtime (FAR 52.237-10) Compliance Auditor."""
import importlib.util
import inspect
import os
import sqlite3
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v240_dcaa_timekeeping_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, kcontracts

URL = "/api/v1/contracts/dcaa-timekeeping-audit"
ROOT = Path(__file__).resolve().parent.parent
BANNED = "c" + "ov"


def _auth(monkeypatch):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": 1, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _reset(c):
    kcontracts.ensure_dcaa_timekeeping_table()
    c.execute("DELETE FROM k_dcaa_timekeeping_audits")
    c.execute("CREATE TABLE IF NOT EXISTS fin_customer_contracts(id INTEGER PRIMARY KEY, org_id INTEGER, name TEXT, kind TEXT, start TEXT, end_date TEXT, value REAL, status TEXT DEFAULT 'Active', notes TEXT, created TEXT)")
    cols = {r[1] for r in c.execute("PRAGMA table_info(fin_customer_contracts)").fetchall()}
    if "contract_no" not in cols:
        c.execute("ALTER TABLE fin_customer_contracts ADD COLUMN contract_no TEXT")
    for cid, no, name in ((901, "DEMO-C-901", "Demo Data Center Refresh"), (902, "DEMO-C-902", "Demo Edge Network Upgrade"), (903, "DEMO-C-903", "Demo Facility Security")):
        c.execute("INSERT OR REPLACE INTO fin_customer_contracts(id, org_id, name, contract_no, status) VALUES(?, 1, ?, ?, 'Active')", (cid, name, no))


def _rec(c, code, cid=901, **kw):
    row = dict(
        org_id=1, contract_id=cid, record_code=code, employee_code="EMP-" + code[-4:], labor_category="SR_SYS_ENG",
        charge_type="DIRECT", pay_period="2026-PP24", hours_recorded=40.0, uncompensated_ot_hours=0.0,
        daily_entry_compliant=1, prefilled_or_future_entry=0, supervisor_approved=1, adjustment_count=0,
        adjustment_reason_logged=1, lcat_qualified=1, floor_check_passed=1, billed_rate_usd=150.0,
        questioned_cost_usd=0.0, audit_status="PASS", notes="",
    )
    row.update(kw)
    cols = ", ".join(row)
    c.execute(f"INSERT INTO k_dcaa_timekeeping_audits({cols}) VALUES({', '.join('?' * len(row))})", tuple(row.values()))


def _codes(d):
    out = {}
    for f in d["findings"]:
        out.setdefault(f["code"], []).append(f)
    return out


def _by_record(d):
    out = {}
    for f in d["findings"]:
        out.setdefault(f["record_code"], set()).add(f["code"])
    return out


def _seed_portfolio(c):
    _reset(c)
    _rec(c, "TK-0001", 901)
    _rec(c, "TK-0002", 902, charge_type="B_AND_P", labor_category="PROG_MGR", hours_recorded=42.0, uncompensated_ot_hours=2.0)
    _rec(c, "TK-0003", 903, labor_category="CYBER_ARCH", prefilled_or_future_entry=1, floor_check_passed=0,
         questioned_cost_usd=14800.0, audit_status="EXCEPTION")
    _rec(c, "TK-0004", 901, labor_category="JR_ANALYST", lcat_qualified=0, questioned_cost_usd=38500.0, audit_status="exception")
    _rec(c, "TK-0005", 902, daily_entry_compliant=0, supervisor_approved=0, adjustment_count=3, adjustment_reason_logged=0,
         questioned_cost_usd=9200.0, audit_status="EXCEPTION")
    _rec(c, "TK-0006", 903, labor_category="CYBER_ARCH", hours_recorded=56.0, uncompensated_ot_hours=16.0, audit_status="PENDING")
    _rec(c, "TK-0007", None, charge_type="indirect", labor_category="PROG_MGR")
    _rec(c, "TK-0008", 901, charge_type="IRAD", lcat_qualified=0, hours_recorded=45.0, uncompensated_ot_hours=4.5)
    _rec(c, "TK-0009", 902, hours_recorded=40.0, uncompensated_ot_hours=8.0)
    _rec(c, "TK-0010", 903, adjustment_count=2, adjustment_reason_logged=1)


def test_all_eight_finding_types_summary_and_markdown(monkeypatch):
    seen = _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            _seed_portfolio(c)
        r = cl.get(URL)
        assert r.status_code == 200
        assert seen[-1] == "compliance:read"
        d = r.json()
        for k in ("summary", "by_contract", "by_charge_type", "records", "findings", "remediation_plan", "references"):
            assert k in d
        s = d["summary"]
        for k in ("total_records", "direct_records", "exception_records", "floor_check_pass_rate_pct", "total_hours_recorded",
                  "total_uncompensated_ot_hours", "total_questioned_cost_usd", "critical_findings", "high_findings",
                  "medium_findings", "low_findings", "score", "grade", "risk_level"):
            assert k in s
        assert s["total_records"] == 10
        codes = _codes(d)
        expect = {
            "dcaa_prefilled_future_timecard": "CRITICAL",
            "dcaa_floor_check_failure": "CRITICAL",
            "lcat_qualification_mismatch": "CRITICAL",
            "unlogged_timecard_adjustment": "HIGH",
            "daily_time_entry_noncompliant": "HIGH",
            "supervisor_approval_missing": "HIGH",
            "questioned_labor_cost_exposure": "HIGH",
            "far_52_237_10_uncompensated_ot_dilution": "MEDIUM",
        }
        assert set(codes) == set(expect)
        for code, sev in expect.items():
            assert all(f["severity"] == sev for f in codes[code]), code
        by_rec = _by_record(d)
        assert by_rec["TK-0003"] == {"dcaa_prefilled_future_timecard", "dcaa_floor_check_failure", "questioned_labor_cost_exposure"}
        assert by_rec["TK-0004"] == {"lcat_qualification_mismatch", "questioned_labor_cost_exposure"}
        assert by_rec["TK-0005"] == {"unlogged_timecard_adjustment", "daily_time_entry_noncompliant", "supervisor_approval_missing",
                                     "questioned_labor_cost_exposure"}
        assert by_rec["TK-0006"] == {"far_52_237_10_uncompensated_ot_dilution"}
        # IRAD labor category mismatch is not a direct-billing mismatch; 4.5/45 = 10% hits the dilution threshold exactly.
        assert by_rec["TK-0008"] == {"far_52_237_10_uncompensated_ot_dilution"}
        # 8 uncompensated hours but only 40 recorded hours: the dilution check needs hours_recorded > 40.
        for clean in ("TK-0001", "TK-0002", "TK-0007", "TK-0009", "TK-0010"):
            assert clean not in by_rec, clean
        assert s["critical_findings"] == 3 and s["high_findings"] == 6 and s["medium_findings"] == 2 and s["low_findings"] == 0
        assert s["score"] == 0.0 and s["grade"] == "F"
        assert s["risk_level"].startswith("Critical")
        assert s["direct_records"] == 7
        assert s["exception_records"] == 3
        assert s["floor_check_pass_rate_pct"] == 90.0
        assert s["total_hours_recorded"] == round(40 * 7 + 42 + 56 + 45, 2)
        assert s["total_uncompensated_ot_hours"] == round(2 + 16 + 4.5 + 8, 2)
        assert s["total_questioned_cost_usd"] == 62500.0
        assert {g["charge_type"] for g in d["by_charge_type"]} == {"DIRECT", "INDIRECT", "B_AND_P", "IRAD"}
        ind = [i for i in d["records"] if i["record_code"] == "TK-0007"][0]
        assert ind["contract_id"] is None and ind["contract_name"] == "Indirect pool (no contract)"
        six = [i for i in d["records"] if i["record_code"] == "TK-0006"][0]
        assert six["uncompensated_ot_dilution_pct"] == 28.6
        cites = " ".join(x["citation"] for x in d["references"])
        for ref in ("DCAA Contract Audit Manual Ch. 5-909", "FAR 52.237-10", "FAR 31.201-2", "CAS 418"):
            assert ref in cites
        titles = " ".join(x["title"] for x in d["references"])
        assert "Identification of Uncompensated Overtime" in titles and "Determining Allowability" in titles
        assert "Allocation of Direct and Indirect Costs" in titles
        assert [x["priority"] for x in d["remediation_plan"]] == list(range(1, len(d["remediation_plan"]) + 1))
        assert len(d["remediation_plan"]) == 8
        assert BANNED not in r.text.lower()

        for fmt in ("md", "markdown"):
            m = cl.get(URL, params={"format": fmt})
            assert m.status_code == 200
            assert m.headers["content-type"].startswith("text/markdown")
            assert m.text.startswith("# Executive DCAA Timekeeping, Labor Distribution & Floor-Check Audit")
            assert "dcaa_floor_check_failure" in m.text and "far_52_237_10_uncompensated_ot_dilution" in m.text
            assert "FAR 52.237-10" in m.text
            assert BANNED not in m.text.lower()


def test_filters(monkeypatch):
    _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            _seed_portfolio(c)
        d = cl.get(URL, params={"contract_id": 902}).json()
        assert d["contract_id_filter"] == 902
        assert {i["record_code"] for i in d["records"]} == {"TK-0002", "TK-0005", "TK-0009"}
        d = cl.get(URL, params={"charge_type": "direct"}).json()
        assert d["charge_type_filter"] == "DIRECT"
        assert all(i["charge_type"] == "DIRECT" for i in d["records"]) and len(d["records"]) == 7
        d = cl.get(URL, params={"charge_type": "b_and_p"}).json()
        assert {i["record_code"] for i in d["records"]} == {"TK-0002"}
        assert d["findings"] == [] and d["summary"]["score"] == 100.0 and d["summary"]["grade"] == "A"
        assert d["summary"]["risk_level"] == "Low"
        d = cl.get(URL, params={"charge_type": "Indirect"}).json()
        assert {i["record_code"] for i in d["records"]} == {"TK-0007"}
        d = cl.get(URL, params={"charge_type": "irad"}).json()
        assert {i["record_code"] for i in d["records"]} == {"TK-0008"}
        d = cl.get(URL, params={"audit_status": "exception"}).json()
        assert d["audit_status_filter"] == "EXCEPTION"
        assert {i["record_code"] for i in d["records"]} == {"TK-0003", "TK-0004", "TK-0005"}
        assert d["summary"]["total_questioned_cost_usd"] == 62500.0
        assert d["summary"]["floor_check_pass_rate_pct"] == round(200.0 / 3, 1)
        d = cl.get(URL, params={"audit_status": "pending"}).json()
        assert {i["record_code"] for i in d["records"]} == {"TK-0006"}
        assert d["summary"]["medium_findings"] == 1 and d["summary"]["risk_level"] == "Elevated"
        d = cl.get(URL, params={"audit_status": "pass", "charge_type": "DIRECT", "contract_id": 903}).json()
        assert {i["record_code"] for i in d["records"]} == {"TK-0010"}
        d = cl.get(URL, params={"contract_id": "abc", "charge_type": "nope", "audit_status": "nope"}).json()
        assert d["summary"]["total_records"] == 10
        assert d["contract_id_filter"] is None and d["charge_type_filter"] is None and d["audit_status_filter"] is None


def test_zero_record_clean_state_and_lazy_table(monkeypatch):
    _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            _reset(c)
            c.execute("DROP TABLE IF EXISTS k_dcaa_timekeeping_audits")
        r = cl.get(URL)
        assert r.status_code == 200
        d = r.json()
        s = d["summary"]
        assert s["total_records"] == 0 and s["direct_records"] == 0 and s["exception_records"] == 0
        assert s["floor_check_pass_rate_pct"] == 100.0
        assert s["total_questioned_cost_usd"] == 0.0
        assert s["score"] == 100.0 and s["grade"] == "A" and s["risk_level"] == "Low"
        assert d["findings"] == [] and d["records"] == [] and d["remediation_plan"] == []
        assert d["by_contract"] == [] and d["by_charge_type"] == []
        with conn() as c:
            assert c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='k_dcaa_timekeeping_audits'").fetchone()
        m = cl.get(URL, params={"format": "md"})
        assert m.status_code == 200 and "No findings." in m.text
        assert m.text.startswith("# Executive DCAA Timekeeping, Labor Distribution & Floor-Check Audit")
    src = inspect.getsource(kcontracts.migrate)
    assert "DCAA_TIMEKEEPING_SCHEMA" in src
    schema = kcontracts.DCAA_TIMEKEEPING_SCHEMA
    assert "CREATE TABLE IF NOT EXISTS k_dcaa_timekeeping_audits" in schema
    for col in ("id INTEGER PRIMARY KEY AUTOINCREMENT", "org_id INTEGER NOT NULL", "contract_id INTEGER", "record_code TEXT NOT NULL",
                "employee_code TEXT NOT NULL", "labor_category TEXT NOT NULL", "charge_type TEXT NOT NULL", "pay_period TEXT NOT NULL",
                "hours_recorded REAL NOT NULL DEFAULT 40.0", "uncompensated_ot_hours REAL NOT NULL DEFAULT 0.0",
                "daily_entry_compliant INTEGER NOT NULL DEFAULT 1", "prefilled_or_future_entry INTEGER NOT NULL DEFAULT 0",
                "supervisor_approved INTEGER NOT NULL DEFAULT 1", "adjustment_count INTEGER NOT NULL DEFAULT 0",
                "adjustment_reason_logged INTEGER NOT NULL DEFAULT 1", "lcat_qualified INTEGER NOT NULL DEFAULT 1",
                "floor_check_passed INTEGER NOT NULL DEFAULT 1", "billed_rate_usd REAL NOT NULL DEFAULT 0.0",
                "questioned_cost_usd REAL NOT NULL DEFAULT 0.0", "audit_status TEXT NOT NULL DEFAULT 'PASS'", "notes TEXT", "created_at TEXT"):
        assert col in schema, col


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v240", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _S:
    def __init__(self, c):
        self.db = c

    def has_table(self, t):
        return self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (t,)).fetchone() is not None


def test_seed_240_dcaa_timekeeping_demo_idempotent():
    mod = _load_seed()
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE fin_customer_contracts(id INTEGER PRIMARY KEY, org_id INTEGER, name TEXT)")
    for cid in (11, 12, 13):
        db.execute("INSERT INTO fin_customer_contracts(id, org_id, name) VALUES(?, 1, ?)", (cid, f"Demo Contract {cid}"))
    mod.seed_240_dcaa_timekeeping_demo(_S(db), 1, {})
    n1 = db.execute("SELECT COUNT(*) FROM k_dcaa_timekeeping_audits").fetchone()[0]
    mod.seed_240_dcaa_timekeeping_demo(_S(db), 1, {})
    n2 = db.execute("SELECT COUNT(*) FROM k_dcaa_timekeeping_audits").fetchone()[0]
    assert n1 == n2 == 7
    rows = db.execute("SELECT record_code, contract_id, charge_type, audit_status, questioned_cost_usd FROM k_dcaa_timekeeping_audits ORDER BY record_code").fetchall()
    assert [r[0] for r in rows] == [f"DEMO-TK-240-0{i}" for i in range(1, 8)]
    assert rows[6][1] is None and rows[6][2] == "INDIRECT"
    assert all(r[1] in (11, 12, 13) for r in rows[:6])
    blob = " ".join(str(v) for row in db.execute("SELECT * FROM k_dcaa_timekeeping_audits").fetchall() for v in tuple(row)).lower()
    assert "192.168." not in blob and BANNED not in blob
    db.close()

    src = inspect.getsource(mod.main)
    assert "seed_240_dcaa_timekeeping_demo(s, org, A)" in src
    assert src.index("seed_180_cyber_incident_sla_demo(s, org, A)") < src.index("seed_240_dcaa_timekeeping_demo(s, org, A)")


def test_seeded_demo_findings(monkeypatch):
    _auth(monkeypatch)
    mod = _load_seed()
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            _reset(c)
            mod.seed_240_dcaa_timekeeping_demo(_S(c), 1, {})
        d = cl.get(URL).json()
        assert d["summary"]["total_records"] == 7
        by_rec = _by_record(d)
        assert "DEMO-TK-240-01" not in by_rec and "DEMO-TK-240-02" not in by_rec and "DEMO-TK-240-07" not in by_rec
        assert by_rec["DEMO-TK-240-03"] == {"dcaa_prefilled_future_timecard", "dcaa_floor_check_failure", "questioned_labor_cost_exposure"}
        assert by_rec["DEMO-TK-240-04"] == {"lcat_qualification_mismatch", "questioned_labor_cost_exposure"}
        assert by_rec["DEMO-TK-240-05"] == {"unlogged_timecard_adjustment", "daily_time_entry_noncompliant", "supervisor_approval_missing",
                                            "questioned_labor_cost_exposure"}
        assert by_rec["DEMO-TK-240-06"] == {"far_52_237_10_uncompensated_ot_dilution"}
        status = {i["record_code"]: i["audit_status"] for i in d["records"]}
        assert status["DEMO-TK-240-03"] == status["DEMO-TK-240-04"] == status["DEMO-TK-240-05"] == "EXCEPTION"
        assert status["DEMO-TK-240-06"] == "PENDING"
        q = {i["record_code"]: i["questioned_cost_usd"] for i in d["records"]}
        assert q["DEMO-TK-240-03"] == 14800.0 and q["DEMO-TK-240-04"] == 38500.0 and q["DEMO-TK-240-05"] == 9200.0
        assert d["summary"]["total_questioned_cost_usd"] == 62500.0
        assert d["summary"]["exception_records"] == 3


def test_new_sources_have_no_banned_substring():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py", "tests/test_v240_dcaa_timekeeping_audit.py"):
        pass
    added = []
    import subprocess
    diff = subprocess.run(["git", "-C", str(ROOT), "diff", "origin/main", "--", "app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py"],
                          capture_output=True, text=True).stdout
    added = [ln for ln in diff.splitlines() if ln.startswith("+") and not ln.startswith("+++")]
    assert added
    assert not [ln for ln in added if BANNED in ln.lower()]
    assert BANNED not in Path(__file__).read_text().lower()
