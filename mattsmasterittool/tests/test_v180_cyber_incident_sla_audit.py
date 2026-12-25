"""Tests for v1.80 DFARS 252.204-7012 (72-Hour DIBNet), CIRCIA/CISA (72-Hr Incident / 24-Hr Ransomware), SEC Form 8-K Item 1.05 (4-Business-Day Materiality) & Breach Notification SLA Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v180_cyber_incident_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, kcontracts

URL = "/api/v1/contracts/cyber-incident-sla-audit"
ROOT = Path(__file__).resolve().parent.parent


def _auth(monkeypatch):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": 1, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _hrs_ago(hours):
    return (dt.datetime.now() - dt.timedelta(hours=hours)).replace(microsecond=0).isoformat()


def _bd_ago(n):
    d0 = dt.date.today()
    while n > 0:
        d0 -= dt.timedelta(days=1)
        if d0.weekday() < 5:
            n -= 1
    return d0


def _reset(c):
    kcontracts.ensure_cyber_incident_sla_table()
    c.execute("DELETE FROM k_cyber_incident_reports")
    c.execute("CREATE TABLE IF NOT EXISTS fin_customer_contracts(id INTEGER PRIMARY KEY, org_id INTEGER, name TEXT, kind TEXT, start TEXT, end_date TEXT, value REAL, status TEXT DEFAULT 'Active', notes TEXT, created TEXT)")
    cols = {r[1] for r in c.execute("PRAGMA table_info(fin_customer_contracts)").fetchall()}
    if "contract_no" not in cols:
        c.execute("ALTER TABLE fin_customer_contracts ADD COLUMN contract_no TEXT")
    for cid, no, name in ((901, "DEMO-C-901", "Demo Data Center Refresh"), (902, "DEMO-C-902", "Demo Edge Network Upgrade"), (903, "DEMO-C-903", "Demo Facility Security")):
        c.execute("INSERT OR REPLACE INTO fin_customer_contracts(id, org_id, name, contract_no, status) VALUES(?, 1, ?, ?, 'Active')", (cid, name, no))


def _inc(c, code, title, cid=901, **kw):
    row = dict(
        org_id=1, contract_id=cid, incident_code=code, title=title, regime="PII_PHI", severity="MEDIUM", status="OPEN",
        cui_involved=0, ransomware_payment_made=0, material_determination="PENDING", detected_at=_hrs_ago(2),
        dibnet_reported_at=None, dibnet_medium_assurance_cert_valid=1, forensic_media_preserved_days=90,
        dc3_malware_submitted=0, malware_isolated=0, cisa_reported_at=None, sec_8k_filed_at=None,
        materiality_decided_at=None, subcontractor_flowdown_notified=1, affected_records_count=0,
        estimated_exposure_usd=1000.0, notes="",
    )
    row.update(kw)
    cols = ", ".join(row)
    c.execute(f"INSERT INTO k_cyber_incident_reports({cols}) VALUES({', '.join('?' * len(row))})", tuple(row.values()))


def _codes(d):
    out = {}
    for f in d["findings"]:
        out.setdefault(f["code"], []).append(f)
    return out


def _seed_portfolio(c):
    _reset(c)
    det1 = dt.datetime.now() - dt.timedelta(days=20)
    _inc(c, "CI-01", "Compliant closed DFARS incident", 901, regime="DFARS_7012", status="CLOSED", cui_involved=1,
         detected_at=det1.replace(microsecond=0).isoformat(), dibnet_reported_at=(det1 + dt.timedelta(hours=18)).replace(microsecond=0).isoformat(),
         forensic_media_preserved_days=120, malware_isolated=1, dc3_malware_submitted=1, material_determination="NOT_MATERIAL")
    _inc(c, "CI-02", "Overdue CUI enclave intrusion", 902, regime="DFARS_7012", severity="CRITICAL", cui_involved=1,
         detected_at=_hrs_ago(96), dibnet_medium_assurance_cert_valid=0, forensic_media_preserved_days=30, malware_isolated=1, dc3_malware_submitted=0,
         estimated_exposure_usd=480000.0)
    _inc(c, "CI-03", "Ransomware payment", 903, regime="CIRCIA", severity="CRITICAL", status="CONTAINED", ransomware_payment_made=1,
         detected_at=_hrs_ago(36), estimated_exposure_usd=750000.0)
    mat4 = _bd_ago(7)
    _inc(c, "CI-04", "Material enterprise breach", None, regime="SEC_8K", severity="CRITICAL", material_determination="MATERIAL",
         detected_at=dt.datetime.combine(mat4, dt.time(9)).isoformat(), materiality_decided_at=dt.datetime.combine(mat4, dt.time(15)).isoformat(),
         estimated_exposure_usd=3200000.0)
    _inc(c, "CI-05", "Stalled materiality review", 901, regime="SEC_8K", severity="HIGH", material_determination="PENDING",
         detected_at=_hrs_ago(120), subcontractor_flowdown_notified=0, estimated_exposure_usd=260000.0)
    _inc(c, "CI-06", "Late DIBNet report on CUI incident", 902, regime="PII_PHI", cui_involved=1,
         detected_at="2026-01-05", dibnet_reported_at="2026-01-09T12:00:00")
    _inc(c, "CI-07", "Late CIRCIA CISA report", 903, regime="CIRCIA", detected_at=_hrs_ago(100), cisa_reported_at=_hrs_ago(10))
    _inc(c, "CI-08", "Late Form 8-K filing", 901, regime="SEC_8K", material_determination="MATERIAL",
         detected_at="2026-03-02T10:00:00", materiality_decided_at="2026-03-02T10:00:00", sec_8k_filed_at="2026-03-10T10:00:00")
    _inc(c, "CI-09", "On-time CIRCIA report", 903, regime="circia", status="closed", detected_at=_hrs_ago(100), cisa_reported_at=_hrs_ago(60))
    _inc(c, "CI-10", "On-time Form 8-K filing", 902, regime="SEC_8K", material_determination="MATERIAL", status="CLOSED",
         detected_at="2026-03-06T10:00:00", materiality_decided_at="2026-03-06T10:00:00", sec_8k_filed_at="2026-03-12T10:00:00")


def test_business_days_between():
    b = kcontracts._business_days_between
    mon = dt.datetime(2026, 3, 2, 10)
    assert b(mon, dt.datetime(2026, 3, 6, 9)) == 4
    assert b(mon, dt.datetime(2026, 3, 9, 9)) == 5
    fri = dt.datetime(2026, 3, 6, 10)
    assert b(fri, dt.datetime(2026, 3, 12, 10)) == 4
    assert b(fri, dt.datetime(2026, 3, 13, 10)) == 5
    assert b(dt.date(2026, 3, 7), dt.date(2026, 3, 8)) == 0
    assert b(mon, mon) == 0
    assert b(dt.datetime(2026, 3, 9), mon) == 0
    assert b(None, mon) == 0
    p = kcontracts._ci_parse_ts
    assert p("2026-03-02") == dt.datetime(2026, 3, 2)
    assert p("2026-03-02T10:30:00") == dt.datetime(2026, 3, 2, 10, 30)
    assert p("2026-03-02 10:30:00") == dt.datetime(2026, 3, 2, 10, 30)
    assert p("") is None and p("garbage") is None


def test_all_nine_finding_types_summary_and_markdown(monkeypatch):
    seen = _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            _seed_portfolio(c)
        r = cl.get(URL)
        assert r.status_code == 200
        assert seen[-1] == "compliance:read"
        d = r.json()
        for k in ("summary", "by_regime", "by_contract", "incidents", "findings", "remediation_plan", "references"):
            assert k in d
        s = d["summary"]
        for k in ("total_incidents", "open_incidents", "cui_incidents", "sla_breaches_count", "total_estimated_exposure_usd",
                  "critical_findings", "high_findings", "medium_findings", "low_findings", "score", "grade", "risk_level"):
            assert k in s
        assert s["total_incidents"] == 10
        codes = _codes(d)
        expect = {
            "dfars_7012_72h_dibnet_sla_breached": "CRITICAL",
            "dibnet_medium_assurance_cert_invalid": "HIGH",
            "dfars_90d_forensic_media_preservation_gap": "HIGH",
            "dc3_malware_submission_missing": "HIGH",
            "circia_24h_ransomware_payment_sla_breached": "CRITICAL",
            "circia_72h_cisa_incident_sla_breached": "HIGH",
            "sec_8k_item_105_4bd_sla_breached": "CRITICAL",
            "sec_8k_materiality_determination_stalled": "HIGH",
            "subcontractor_flowdown_notification_missing": "MEDIUM",
        }
        for code, sev in expect.items():
            assert code in codes, code
            assert all(f["severity"] == sev for f in codes[code]), code
        by_inc = {}
        for f in d["findings"]:
            by_inc.setdefault(f["incident_code"], set()).add(f["code"])
        assert by_inc["CI-02"] == {"dfars_7012_72h_dibnet_sla_breached", "dibnet_medium_assurance_cert_invalid",
                                   "dfars_90d_forensic_media_preservation_gap", "dc3_malware_submission_missing"}
        assert "dfars_7012_72h_dibnet_sla_breached" in by_inc["CI-06"]
        assert by_inc["CI-03"] == {"circia_24h_ransomware_payment_sla_breached"}
        assert by_inc["CI-07"] == {"circia_72h_cisa_incident_sla_breached"}
        assert by_inc["CI-04"] == {"sec_8k_item_105_4bd_sla_breached"}
        assert by_inc["CI-08"] == {"sec_8k_item_105_4bd_sla_breached"}
        assert by_inc["CI-05"] == {"sec_8k_materiality_determination_stalled", "subcontractor_flowdown_notification_missing"}
        assert "CI-01" not in by_inc and "CI-09" not in by_inc and "CI-10" not in by_inc
        assert s["sla_breaches_count"] == 6
        assert s["critical_findings"] == 5 and s["high_findings"] == 5 and s["medium_findings"] == 1 and s["low_findings"] == 0
        assert s["score"] == 0.0 and s["grade"] == "F"
        assert s["risk_level"].startswith("Critical")
        assert s["cui_incidents"] == 3
        assert s["open_incidents"] == 7
        assert round(s["total_estimated_exposure_usd"], 2) == round(1000.0 * 6 + 480000 + 750000 + 3200000 + 260000, 2)
        assert {g["regime"] for g in d["by_regime"]} == {"DFARS_7012", "CIRCIA", "SEC_8K", "PII_PHI"}
        ent = [i for i in d["incidents"] if i["incident_code"] == "CI-04"][0]
        assert ent["contract_id"] is None
        cites = " ".join(x["citation"] for x in d["references"])
        for ref in ("DFARS 252.204-7012", "CIRCIA 6 U.S.C. 681b", "SEC Release 33-11216 Form 8-K Item 1.05", "NIST SP 800-61r3"):
            assert ref in cites
        assert [x["priority"] for x in d["remediation_plan"]] == list(range(1, len(d["remediation_plan"]) + 1))

        for fmt in ("md", "markdown"):
            m = cl.get(URL, params={"format": fmt})
            assert m.status_code == 200
            assert m.headers["content-type"].startswith("text/markdown")
            assert m.text.startswith("# Executive Cyber Incident Reporting & Regulatory SLA Audit")
            assert "dfars_7012_72h_dibnet_sla_breached" in m.text
            assert "c" + "ov" not in m.text.lower()


def test_filters(monkeypatch):
    _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            _seed_portfolio(c)
        d = cl.get(URL, params={"contract_id": 902}).json()
        assert d["contract_id_filter"] == 902
        assert {i["incident_code"] for i in d["incidents"]} == {"CI-02", "CI-06", "CI-10"}
        d = cl.get(URL, params={"regime": "sec_8k"}).json()
        assert d["regime_filter"] == "SEC_8K"
        assert {i["incident_code"] for i in d["incidents"]} == {"CI-04", "CI-05", "CI-08", "CI-10"}
        d = cl.get(URL, params={"status": "closed"}).json()
        assert {i["incident_code"] for i in d["incidents"]} == {"CI-01", "CI-09", "CI-10"}
        assert d["findings"] == [] and d["summary"]["score"] == 100.0 and d["summary"]["grade"] == "A"
        assert d["summary"]["risk_level"] == "Low"
        d = cl.get(URL, params={"status": "contained", "regime": "CIRCIA"}).json()
        assert {i["incident_code"] for i in d["incidents"]} == {"CI-03"}
        d = cl.get(URL, params={"contract_id": "abc", "regime": "nope", "status": "nope"}).json()
        assert d["summary"]["total_incidents"] == 10


def test_zero_incident_clean_state_and_lazy_table(monkeypatch):
    _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            _reset(c)
            c.execute("DROP TABLE IF EXISTS k_cyber_incident_reports")
        r = cl.get(URL)
        assert r.status_code == 200
        d = r.json()
        assert d["summary"]["total_incidents"] == 0
        assert d["summary"]["score"] == 100.0 and d["summary"]["grade"] == "A" and d["summary"]["risk_level"] == "Low"
        assert d["findings"] == [] and d["incidents"] == [] and d["remediation_plan"] == []
        with conn() as c:
            assert c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='k_cyber_incident_reports'").fetchone()
        m = cl.get(URL, params={"format": "md"})
        assert m.status_code == 200 and "No findings." in m.text
    src = inspect.getsource(kcontracts.migrate)
    assert "CYBER_INCIDENT_SLA_SCHEMA" in src
    assert "CREATE TABLE IF NOT EXISTS k_cyber_incident_reports" in kcontracts.CYBER_INCIDENT_SLA_SCHEMA
    for col in ("org_id INTEGER NOT NULL", "contract_id INTEGER", "incident_code TEXT NOT NULL", "regime TEXT NOT NULL",
                "dibnet_medium_assurance_cert_valid INTEGER NOT NULL DEFAULT 1", "forensic_media_preserved_days INTEGER NOT NULL DEFAULT 0",
                "subcontractor_flowdown_notified INTEGER NOT NULL DEFAULT 1", "estimated_exposure_usd REAL NOT NULL DEFAULT 0"):
        assert col in kcontracts.CYBER_INCIDENT_SLA_SCHEMA


def test_seed_180_cyber_incident_sla_demo_idempotent():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v180", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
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
    mod.seed_180_cyber_incident_sla_demo(s, 1, {})
    n1 = db.execute("SELECT COUNT(*) FROM k_cyber_incident_reports").fetchone()[0]
    mod.seed_180_cyber_incident_sla_demo(s, 1, {})
    n2 = db.execute("SELECT COUNT(*) FROM k_cyber_incident_reports").fetchone()[0]
    assert n1 == 5 and n2 == 5
    rows = {r[0]: r for r in db.execute("SELECT incident_code, contract_id, regime, status, dibnet_reported_at, dibnet_medium_assurance_cert_valid, forensic_media_preserved_days, ransomware_payment_made, material_determination, subcontractor_flowdown_notified FROM k_cyber_incident_reports")}
    assert rows["DEMO-CIR-180-01"][3] == "CLOSED" and rows["DEMO-CIR-180-01"][4]
    assert rows["DEMO-CIR-180-02"][5] == 0 and rows["DEMO-CIR-180-02"][6] == 30
    assert rows["DEMO-CIR-180-03"][7] == 1
    assert rows["DEMO-CIR-180-04"][1] is None and rows["DEMO-CIR-180-04"][8] == "MATERIAL"
    assert rows["DEMO-CIR-180-05"][8] == "PENDING" and rows["DEMO-CIR-180-05"][9] == 0
    assert len({r[1] for r in rows.values() if r[1] is not None}) == 4
    blob = " ".join(str(v) for row in db.execute("SELECT * FROM k_cyber_incident_reports").fetchall() for v in tuple(row)).lower()
    assert "192.168." not in blob and "c" + "ov" not in blob
    db.close()

    src = inspect.getsource(mod.main)
    assert "seed_180_cyber_incident_sla_demo(s, org, A)" in src
    assert src.index("seed_150_supply_origin_889_demo(s, org, A)") < src.index("seed_180_cyber_incident_sla_demo(s, org, A)")


def test_seeded_demo_findings(monkeypatch):
    _auth(monkeypatch)
    spec = importlib.util.spec_from_file_location("seed_full_demo_v180b", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            _reset(c)
            contracts = [r[0] for r in c.execute("SELECT id FROM fin_customer_contracts ORDER BY id").fetchall()]

            class S:
                db = c

                def has_table(self, t):
                    return c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (t,)).fetchone() is not None

            mod.seed_180_cyber_incident_sla_demo(S(), 1, {})
        d = cl.get(URL).json()
        by_inc = {}
        for f in d["findings"]:
            by_inc.setdefault(f["incident_code"], set()).add(f["code"])
        assert "DEMO-CIR-180-01" not in by_inc
        assert by_inc["DEMO-CIR-180-02"] == {"dfars_7012_72h_dibnet_sla_breached", "dibnet_medium_assurance_cert_invalid",
                                             "dfars_90d_forensic_media_preservation_gap", "dc3_malware_submission_missing"}
        assert by_inc["DEMO-CIR-180-03"] == {"circia_24h_ransomware_payment_sla_breached"}
        assert by_inc["DEMO-CIR-180-04"] == {"sec_8k_item_105_4bd_sla_breached"}
        assert by_inc["DEMO-CIR-180-05"] == {"sec_8k_materiality_determination_stalled", "subcontractor_flowdown_notification_missing"}
        assert contracts
