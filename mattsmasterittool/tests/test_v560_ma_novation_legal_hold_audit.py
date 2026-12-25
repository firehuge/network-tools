"""Tests for v5.60 Enterprise & GovCon M&A / Novation (FAR 42.1204), Divestiture, Legal Hold (FRCP 37(e)) & Litigation ePreservation Readiness Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v560_ma_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

URL = "/api/v1/contracts/ma-novation-legal-hold-audit"
ROOT = Path(__file__).resolve().parent.parent
BANNED = "c" + "ov"
ALL_CODES = {
    "spoliation_risk", "legal_hold_auto_delete_active", "novation_co_consent_missing", "oci_firewall_not_verified",
    "novation_package_incomplete", "custodian_ack_incomplete", "collection_sla_breach", "preservation_overdue_incomplete",
    "co_consent_pending", "counsel_owner_missing",
}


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
    kcontracts.ensure_ma_novation_legal_hold_table()
    c.execute("DELETE FROM k_ma_novation_legal_holds")


def _matter(c, code, name, **kw):
    row = dict(
        org_id=1, contract_id=None, matter_code=code, matter_name=name, matter_type="FAR_42_1204_NOVATION",
        business_unit="Demo Unit", contract_ref="", counterparty_role="TRANSFEREE",
        novation_pkg_complete=1, co_consent_status="approved", oci_firewall_verified=1, legal_hold_issued=0,
        custodians_total=5, custodians_acked=5, auto_delete_suspended=1, preservation_due_date=_shift(45),
        collection_sla_days=15, actual_collection_days=8, spoliation_risk_flag=0, counsel_owner="Matter Counsel", notes="",
        updated_ts=dt.datetime.now().replace(microsecond=0).isoformat(),
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_ma_novation_legal_holds(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _seed_portfolio(c):
    _reset(c)
    _matter(c, "MA-01", "Clean Novation")
    _matter(c, "MA-02", "Spoliation Flag", matter_type="FRCP_37E_LEGAL_HOLD", counterparty_role="LITIGANT",
            co_consent_status="not_applicable", legal_hold_issued=1, spoliation_risk_flag=1)
    _matter(c, "MA-03", "Hold Without Delete Suspension", matter_type="FRCP_37E_LEGAL_HOLD", counterparty_role="LITIGANT",
            co_consent_status="not_applicable", legal_hold_issued=1, auto_delete_suspended=0)
    _matter(c, "MA-04", "Novation Missing CO Consent", co_consent_status="missing")
    _matter(c, "MA-05", "Divestiture OCI Gap", matter_type="DIVESTITURE_CARVEOUT", counterparty_role="TRANSFEROR",
            co_consent_status="not_applicable", oci_firewall_verified=0)
    _matter(c, "MA-06", "Change Of Name Package Incomplete", matter_type="CHANGE_OF_NAME", counterparty_role="INTERNAL",
            novation_pkg_complete=0)
    _matter(c, "MA-07", "Custodians Not Acknowledged", matter_type="REGULATORY_SUBPOENA", counterparty_role="REGULATOR",
            co_consent_status="not_applicable", legal_hold_issued=1, custodians_total=10, custodians_acked=6)
    _matter(c, "MA-08", "Collection SLA Breach", matter_type="REGULATORY_SUBPOENA", counterparty_role="REGULATOR",
            co_consent_status="not_applicable", legal_hold_issued=1, actual_collection_days=21)
    _matter(c, "MA-09", "Collection Exactly At SLA", matter_type="REGULATORY_SUBPOENA", counterparty_role="REGULATOR",
            co_consent_status="not_applicable", legal_hold_issued=1, actual_collection_days=15)
    _matter(c, "MA-10", "Preservation Overdue Incomplete", matter_type="FRCP_37E_LEGAL_HOLD", counterparty_role="LITIGANT",
            co_consent_status="not_applicable", legal_hold_issued=1, preservation_due_date=_shift(-3),
            custodians_total=4, custodians_acked=2)
    _matter(c, "MA-11", "Preservation Overdue But Complete", matter_type="FRCP_37E_LEGAL_HOLD", counterparty_role="LITIGANT",
            co_consent_status="not_applicable", legal_hold_issued=1, preservation_due_date=_shift(-3))
    _matter(c, "MA-12", "Preservation Due Today", matter_type="FRCP_37E_LEGAL_HOLD", counterparty_role="LITIGANT",
            co_consent_status="not_applicable", legal_hold_issued=1, preservation_due_date=_shift(0),
            custodians_total=4, custodians_acked=1)
    _matter(c, "MA-13", "CO Consent Submitted", co_consent_status="submitted")
    _matter(c, "MA-14", "No Counsel Owner", counsel_owner="")
    _matter(c, "MA-15", "Legal Hold Not Issued Delete Running", matter_type="DIVESTITURE_CARVEOUT",
            co_consent_status="not_applicable", legal_hold_issued=0, auto_delete_suspended=0)
    _matter(c, "MA-16", "Contract Scoped Clean", contract_id=5151, matter_type="CHANGE_OF_NAME", counterparty_role="INTERNAL")
    _matter(c, "MA-17", "Change Of Name Missing CO Consent", matter_type="CHANGE_OF_NAME", co_consent_status="missing")


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _codes(d, code):
    return {f["code"]: f["severity"] for f in d["findings"] if f["matter_code"] == code}


def test_json_structure_scoring_and_scope(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    for k in ("generated_at", "as_of_date", "contract_id_filter", "matter_type_filter", "status_filter",
              "spoliation_only_filter", "summary", "by_matter_type", "matters", "findings", "remediation_plan", "references"):
        assert k in d, k
    assert d["as_of_date"] == dt.date.today().isoformat()
    s = d["summary"]
    assert s["total_matters"] == 17
    m = {x["matter_code"]: x for x in d["matters"]}
    assert m["MA-01"]["compliance_score"] == 100.0 and m["MA-01"]["risk_grade"] == "PASS"
    assert m["MA-16"]["risk_grade"] == "PASS"
    assert m["MA-02"]["compliance_score"] == 75.0 and m["MA-02"]["risk_grade"] == "FAIL"
    assert m["MA-07"]["compliance_score"] == 88.0 and m["MA-07"]["risk_grade"] == "WARN"
    assert m["MA-13"]["compliance_score"] == 95.0 and m["MA-13"]["risk_grade"] == "WARN"
    assert all(0.0 <= x["compliance_score"] <= 100.0 for x in d["matters"])
    assert s["overall_portfolio_readiness_score"] == round(sum(x["compliance_score"] for x in d["matters"]) / 17, 1)
    assert s["matters_passing"] + s["matters_warning"] + s["matters_failing"] == 17
    assert s["risk_grade"] == "FAIL"
    assert s["spoliation_alerts"] == 2
    assert s["oci_firewall_gaps"] == 1
    assert s["collection_sla_breaches"] == 1
    assert s["unacknowledged_custodians"] == 4 + 2 + 3
    assert s["novation_gaps"] >= 2
    assert {f["code"] for f in d["findings"]} <= ALL_CODES
    assert d["remediation_plan"] and d["remediation_plan"][0]["severity"] == "CRITICAL"
    assert [x["priority"] for x in d["remediation_plan"]] == list(range(1, len(d["remediation_plan"]) + 1))
    cites = " ".join(x["citation"] for x in d["references"])
    for want in ("FAR 42.1204", "FAR Subpart 9.5", "FRCP Rule 37(e)", "Sedona"):
        assert want in cites
    assert {g["matter_type"] for g in d["by_matter_type"]} == set(kcontracts.MA_MATTER_TYPES)


def test_critical_high_medium_findings(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "MA-01") == {}
    assert _codes(d, "MA-02") == {"spoliation_risk": "CRITICAL"}
    assert _codes(d, "MA-03") == {"legal_hold_auto_delete_active": "CRITICAL"}
    assert _codes(d, "MA-04") == {"novation_co_consent_missing": "CRITICAL"}
    assert _codes(d, "MA-05") == {"oci_firewall_not_verified": "CRITICAL"}
    assert _codes(d, "MA-06") == {"novation_package_incomplete": "HIGH"}
    assert _codes(d, "MA-07") == {"custodian_ack_incomplete": "HIGH"}
    assert _codes(d, "MA-08") == {"collection_sla_breach": "HIGH"}
    assert _codes(d, "MA-09") == {}
    assert _codes(d, "MA-10") == {"custodian_ack_incomplete": "HIGH", "preservation_overdue_incomplete": "HIGH"}
    assert _codes(d, "MA-11") == {}
    assert _codes(d, "MA-12") == {"custodian_ack_incomplete": "HIGH"}
    assert _codes(d, "MA-13") == {"co_consent_pending": "MEDIUM"}
    assert _codes(d, "MA-14") == {"counsel_owner_missing": "MEDIUM"}
    assert _codes(d, "MA-15") == {}
    assert _codes(d, "MA-17") == {}
    sev = [f["severity"] for f in d["findings"]]
    assert sev == sorted(sev, key={"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}.get)


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    client = TestClient(fastapi_app)
    d = _get(client, matter_type="change-of-name")
    assert d["matter_type_filter"] == "CHANGE_OF_NAME"
    assert sorted(x["matter_code"] for x in d["matters"]) == ["MA-06", "MA-16", "MA-17"]
    d = _get(client, status="fail")
    assert d["status_filter"] == "FAIL" and d["matters"]
    assert all(x["risk_grade"] == "FAIL" for x in d["matters"])
    assert {f["matter_code"] for f in d["findings"]} <= {x["matter_code"] for x in d["matters"]}
    d = _get(client, status="PASS")
    assert d["matters"] and all(x["risk_grade"] == "PASS" for x in d["matters"]) and d["findings"] == []
    d = _get(client, status="warn")
    assert d["matters"] and all(x["risk_grade"] == "WARN" for x in d["matters"])
    d = _get(client, spoliation_only="1")
    assert d["spoliation_only_filter"] is True
    assert sorted(x["matter_code"] for x in d["matters"]) == ["MA-02", "MA-03"]
    d = _get(client, spoliation_only="0")
    assert d["summary"]["total_matters"] == 17
    d = _get(client, contract_id=5151)
    assert [x["matter_code"] for x in d["matters"]] == ["MA-16"]
    d = _get(client, matter_type="bogus", status="bogus")
    assert d["summary"]["total_matters"] == 17


def test_markdown_output(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    client = TestClient(fastapi_app)
    for fmt in ("md", "markdown"):
        r = client.get(URL, params={"format": fmt})
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("text/markdown")
        body = r.text
        assert body.startswith("# Executive M&A / Novation")
        for h in ("## Summary", "## By Matter Type", "## Matters", "## Findings", "## Remediation Checklist", "## References"):
            assert h in body
        assert "MA-04" in body and "novation_co_consent_missing" in body
        assert "FAR 42.1204" in body and "FRCP Rule 37(e)" in body
        assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "status": "PASS"})
    assert "novation_co_consent_missing" not in r.text


def test_table_created_on_first_request(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_ma_novation_legal_holds")
    d = _get(TestClient(fastapi_app))
    assert d["summary"]["total_matters"] == 0
    assert d["summary"]["overall_portfolio_readiness_score"] == 100.0
    with conn() as c:
        assert c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='k_ma_novation_legal_holds'").fetchone()


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v560", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_demo_seed_idempotent_and_scrubbed(monkeypatch):
    _auth(monkeypatch)
    mod = _load_seed()
    main_src = inspect.getsource(mod.main)
    assert "seed_560_ma_novation_legal_hold_demo(s, org, A)" in main_src
    assert main_src.index("seed_390_bcp_coop_resilience_demo(s, org, A)") < main_src.index("seed_560_ma_novation_legal_hold_demo(s, org, A)")
    src = inspect.getsource(mod.seed_560_ma_novation_legal_hold_demo)
    assert BANNED not in src.lower()
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "demo.db")
        c = sqlite3.connect(db)
        c.execute("CREATE TABLE fin_customer_contracts (id INTEGER PRIMARY KEY, name TEXT)")
        c.executemany("INSERT INTO fin_customer_contracts(id, name) VALUES(?, ?)", [(1, "Demo A"), (2, "Demo B")])
        c.commit()
        c.close()
        s = mod.Seeder(db)
        mod.seed_560_ma_novation_legal_hold_demo(s, 1, {})
        mod.seed_560_ma_novation_legal_hold_demo(s, 1, {})
        s.db.commit()
        rows = s.db.execute("SELECT matter_code, matter_name, matter_type, notes FROM k_ma_novation_legal_holds ORDER BY matter_code").fetchall()
        assert len(rows) == 6
        assert {r[2] for r in rows} == set(kcontracts.MA_MATTER_TYPES)
        for r in rows:
            assert BANNED not in " ".join(str(x) for x in r).lower()
        s.db.close()

    with conn() as c:
        _reset(c)
    # Evaluate the seeded demo matters through the audit by copying them into the app database.
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "demo.db")
        c = sqlite3.connect(db)
        c.execute("CREATE TABLE fin_customer_contracts (id INTEGER PRIMARY KEY, name TEXT)")
        c.execute("INSERT INTO fin_customer_contracts(id, name) VALUES(1, 'Demo A')")
        c.commit()
        c.close()
        s = mod.Seeder(db)
        mod.seed_560_ma_novation_legal_hold_demo(s, 1, {})
        s.db.commit()
        s.db.row_factory = sqlite3.Row
        seeded = [dict(r) for r in s.db.execute("SELECT * FROM k_ma_novation_legal_holds").fetchall()]
        s.db.close()
    with conn() as c:
        for row in seeded:
            row.pop("id")
            cols = list(row)
            c.execute("INSERT INTO k_ma_novation_legal_holds(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(row[k] for k in cols))
    d = _get(TestClient(fastapi_app))
    grades = {x["matter_code"]: x["risk_grade"] for x in d["matters"]}
    assert grades["MA-NOV-FED-01"] == "PASS"
    assert grades["MA-NAME-CORP-06"] == "PASS"
    assert grades["MA-ACQ-STALLED-02"] == "FAIL"
    assert grades["LH-FRCP37E-LIT-04"] == "FAIL"
    assert grades["MA-DIV-CARVEOUT-03"] == "WARN"
    assert grades["LH-SUBPOENA-REG-05"] == "WARN"
    assert _codes(d, "MA-ACQ-STALLED-02")["novation_co_consent_missing"] == "CRITICAL"
    assert _codes(d, "MA-ACQ-STALLED-02")["oci_firewall_not_verified"] == "CRITICAL"
    assert _codes(d, "MA-DIV-CARVEOUT-03") == {"custodian_ack_incomplete": "HIGH"}
    assert _codes(d, "LH-FRCP37E-LIT-04")["legal_hold_auto_delete_active"] == "CRITICAL"
    assert _codes(d, "LH-FRCP37E-LIT-04")["spoliation_risk"] == "CRITICAL"
    assert _codes(d, "LH-SUBPOENA-REG-05") == {"collection_sla_breach": "HIGH"}


def test_registered_in_apispec_and_sources_scrubbed():
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert key in apispec.SINGLE_OBJECTS
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index("MA_NOVATION_LEGAL_HOLD_SCHEMA = "):]
    assert BANNED not in txt.lower()
    assert BANNED not in (ROOT / "tests/test_v560_ma_novation_legal_hold_audit.py").read_text().lower()
