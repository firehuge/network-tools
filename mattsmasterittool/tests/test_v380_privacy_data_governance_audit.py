"""Tests for v3.80 Enterprise & GovCon Privacy, Data Governance, PIA/SORN, GDPR/CCPA/HIPAA & Cross-Border Data Residency Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v380_privacy_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

URL = "/api/v1/contracts/privacy-data-governance-audit"
ROOT = Path(__file__).resolve().parent.parent
BANNED = "c" + "ov"
ALL_CODES = {
    "pia_missing", "pia_expired", "sorn_missing", "sorn_pending", "hipaa_baa_missing", "cross_border_transfer_unapproved",
    "data_residency_noncompliant", "phi_encryption_at_rest_missing", "gdpr_ropa_not_current", "dsar_sla_breach",
    "encryption_at_rest_missing", "retention_schedule_not_enforced", "auto_purge_disabled",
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
    kcontracts.ensure_privacy_data_governance_table()
    c.execute("DELETE FROM k_privacy_data_systems")


def _system(c, code, name, **kw):
    row = dict(
        org_id=1, contract_id=None, system_code=code, system_name=name, business_unit="Demo Unit", contract_ref="",
        data_classification="COMMERCIAL_PII", data_subject_count=1000, primary_region="US-EAST", residency_compliant=1,
        cross_border_transfer=0, transfer_mechanism="US_SOVEREIGN_ONLY", pia_required=1, pia_status="approved",
        pia_review_due=_shift(180), sorn_required=0, sorn_id=None, sorn_status="not_required", hipaa_baa_required=0,
        hipaa_baa_signed=0, gdpr_ropa_current=1, dsar_avg_days=10.0, dsar_sla_days=45, retention_schedule_enforced=1,
        auto_purge_enabled=1, encryption_at_rest=1, dpo_owner="Privacy Officer", notes="",
        updated_ts=dt.datetime.now().replace(microsecond=0).isoformat(),
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_privacy_data_systems(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _seed_portfolio(c):
    _reset(c)
    _system(c, "PD-01", "Clean Benefits Portal", data_classification="FEDERAL_SORN", sorn_required=1, sorn_status="published", data_subject_count=5000)
    _system(c, "PD-02", "PIA Missing", pia_status="missing", data_subject_count=2000)
    _system(c, "PD-03", "PIA Expired Status", pia_status="expired", data_subject_count=3000)
    _system(c, "PD-04", "PIA Review Overdue", pia_review_due=_shift(-1), data_subject_count=4000)
    _system(c, "PD-05", "PIA Due Today", pia_review_due=_shift(0), data_subject_count=100)
    _system(c, "PD-06", "SORN Missing", data_classification="FEDERAL_SORN", sorn_required=1, sorn_status="missing", data_subject_count=6000)
    _system(c, "PD-07", "SORN Pending", data_classification="CUI_PII", sorn_required=1, sorn_status="pending", sorn_id="DEMO-SORN-007", data_subject_count=700)
    _system(c, "PD-08", "PHI No BAA", data_classification="HIPAA_PHI", hipaa_baa_required=1, hipaa_baa_signed=0, data_subject_count=8000)
    _system(c, "PD-09", "PHI Signed BAA No Encryption", data_classification="HIPAA_PHI", hipaa_baa_required=1, hipaa_baa_signed=1, encryption_at_rest=0)
    _system(c, "PD-10", "Unapproved Transfer", data_classification="GDPR_SPECIAL", primary_region="EU", cross_border_transfer=1,
            transfer_mechanism="NONE_UNAPPROVED", residency_compliant=0, gdpr_ropa_current=0, data_subject_count=9000)
    _system(c, "PD-11", "Approved SCC Transfer", data_classification="GDPR_SPECIAL", primary_region="EU", cross_border_transfer=1, transfer_mechanism="EU_SCC_2021")
    _system(c, "PD-12", "DSAR Breach", dsar_avg_days=46.0, data_subject_count=1200)
    _system(c, "PD-13", "DSAR Exactly SLA", dsar_avg_days=45.0)
    _system(c, "PD-14", "No Retention No Purge", retention_schedule_enforced=0, auto_purge_enabled=0, data_subject_count=1500)
    _system(c, "PD-15", "Unencrypted Commercial", encryption_at_rest=0)
    _system(c, "PD-16", "Residency Gap", residency_compliant=0, primary_region="APAC")
    _system(c, "PD-17", "PIA Not Required Missing", pia_required=0, pia_status="missing", pia_review_due=_shift(-90))


def _by_system(d):
    out = {}
    for f in d["findings"]:
        out.setdefault(f["system_code"], set()).add(f["code"])
    return out


def test_json_structure_scoring_and_findings(monkeypatch):
    seen = _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            _seed_portfolio(c)
        r = cl.get(URL)
        assert r.status_code == 200
        assert seen and seen[-1] == "compliance:read"
        d = r.json()
        for key in ("generated_at", "as_of_date", "summary", "by_classification", "systems", "findings", "remediation_plan", "references"):
            assert key in d
        assert d["as_of_date"] == dt.date.today().isoformat()
        bs = _by_system(d)
        assert {f["code"] for f in d["findings"]} == ALL_CODES
        assert "PD-01" not in bs
        assert bs["PD-02"] == {"pia_missing"}
        assert bs["PD-03"] == {"pia_expired"}
        assert bs["PD-04"] == {"pia_expired"}
        assert "PD-05" not in bs  # due today is not yet overdue (local date)
        assert bs["PD-06"] == {"sorn_missing"}
        assert bs["PD-07"] == {"sorn_pending"}
        assert bs["PD-08"] == {"hipaa_baa_missing"}
        assert bs["PD-09"] == {"phi_encryption_at_rest_missing"}
        assert bs["PD-10"] == {"cross_border_transfer_unapproved", "data_residency_noncompliant", "gdpr_ropa_not_current"}
        assert "PD-11" not in bs
        assert bs["PD-12"] == {"dsar_sla_breach"}
        assert "PD-13" not in bs
        assert bs["PD-14"] == {"retention_schedule_not_enforced", "auto_purge_disabled"}
        assert bs["PD-15"] == {"encryption_at_rest_missing"}
        assert bs["PD-16"] == {"data_residency_noncompliant"}
        assert "PD-17" not in bs
        sev = {}
        for f in d["findings"]:
            sev.setdefault(f["code"], set()).add(f["severity"])
        for code in ("pia_missing", "sorn_missing", "hipaa_baa_missing", "cross_border_transfer_unapproved"):
            assert sev[code] == {"CRITICAL"}
        for code in ("pia_expired", "sorn_pending", "data_residency_noncompliant", "phi_encryption_at_rest_missing", "gdpr_ropa_not_current", "dsar_sla_breach"):
            assert sev[code] == {"HIGH"}
        for code in ("encryption_at_rest_missing", "retention_schedule_not_enforced", "auto_purge_disabled"):
            assert sev[code] == {"MEDIUM"}
        systems = {x["system_code"]: x for x in d["systems"]}
        assert systems["PD-01"]["compliance_score"] == 100.0 and systems["PD-01"]["risk_grade"] == "PASS"
        assert systems["PD-02"]["compliance_score"] == 75.0 and systems["PD-02"]["risk_grade"] == "FAIL"
        assert systems["PD-04"]["compliance_score"] == 88.0 and systems["PD-04"]["risk_grade"] == "WARN"
        assert systems["PD-04"]["pia_review_overdue"] is True and systems["PD-05"]["pia_review_overdue"] is False
        assert systems["PD-10"]["compliance_score"] == 51.0 and systems["PD-10"]["risk_grade"] == "FAIL"
        assert systems["PD-14"]["compliance_score"] == 90.0 and systems["PD-14"]["risk_grade"] == "WARN"
        for x in d["systems"]:
            assert 0.0 <= x["compliance_score"] <= 100.0 and x["risk_grade"] in ("PASS", "WARN", "FAIL")
        s = d["summary"]
        assert s["total_systems"] == 17
        assert s["total_data_subjects"] == sum(x["data_subject_count"] for x in d["systems"])
        assert s["pia_gaps"] == 3 and s["sorn_gaps"] == 2
        assert s["missing_hipaa_baas"] == 1 and s["unapproved_cross_border_transfers"] == 1
        assert s["dsar_sla_breaches"] == 1 and s["retention_purge_gaps"] == 1
        assert s["critical_findings"] == 4 and s["high_findings"] == 8 and s["medium_findings"] == 3
        expected = round(sum(x["compliance_score"] for x in d["systems"]) / 17, 1)
        assert s["overall_portfolio_score"] == expected == s["score"]
        assert s["risk_grade"] == "FAIL"
        assert s["systems_passing"] + s["systems_warning"] + s["systems_failing"] == 17
        rank = ["CRITICAL", "HIGH", "MEDIUM"]
        assert [f["severity"] for f in d["findings"]] == sorted((f["severity"] for f in d["findings"]), key=rank.index)
        assert [x["priority"] for x in d["remediation_plan"]] == list(range(1, len(d["remediation_plan"]) + 1))
        assert {x["code"] for x in d["remediation_plan"]} == ALL_CODES
        cites = " ".join(x["citation"] for x in d["references"])
        for want in ("M-03-22", "Privacy Act of 1974", "NIST Privacy Framework", "HIPAA", "GDPR Article 30", "CCPA"):
            assert want in cites
        assert BANNED not in r.text.lower()


def test_filters(monkeypatch):
    _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            _seed_portfolio(c)
        d = cl.get(URL, params={"classification": "hipaa_phi"}).json()
        assert d["classification_filter"] == "HIPAA_PHI"
        assert {x["system_code"] for x in d["systems"]} == {"PD-08", "PD-09"}
        d = cl.get(URL, params={"classification": "GDPR_SPECIAL"}).json()
        assert {x["system_code"] for x in d["systems"]} == {"PD-10", "PD-11"}
        d = cl.get(URL, params={"status": "pass"}).json()
        assert d["status_filter"] == "PASS"
        assert {x["system_code"] for x in d["systems"]} == {"PD-01", "PD-05", "PD-11", "PD-13", "PD-17"}
        assert d["findings"] == [] and d["summary"]["risk_grade"] == "PASS" and d["summary"]["overall_portfolio_score"] == 100.0
        d = cl.get(URL, params={"status": "FAIL"}).json()
        assert {x["system_code"] for x in d["systems"]} == {"PD-02", "PD-06", "PD-08", "PD-10"}
        assert d["summary"]["total_systems"] == 4 and d["summary"]["systems_failing"] == 4
        d = cl.get(URL, params={"status": "expired"}).json()
        assert d["status_filter"] == "expired"
        assert {x["system_code"] for x in d["systems"]} == {"PD-03"}
        d = cl.get(URL, params={"status": "pending"}).json()
        assert {x["system_code"] for x in d["systems"]} == {"PD-07"}
        d = cl.get(URL, params={"residency_only": "true"}).json()
        assert d["residency_only_filter"] is True
        assert {x["system_code"] for x in d["systems"]} == {"PD-10", "PD-16"}
        d = cl.get(URL, params={"residency_only": "0", "classification": "bogus", "status": "nope"}).json()
        assert d["summary"]["total_systems"] == 17
        assert d["classification_filter"] is None and d["status_filter"] is None and d["residency_only_filter"] is False
        d = cl.get(URL, params={"classification": "commercial_pii", "status": "warn"}).json()
        assert "PD-01" not in {x["system_code"] for x in d["systems"]}
        assert all(x["risk_grade"] == "WARN" and x["data_classification"] == "COMMERCIAL_PII" for x in d["systems"])


def test_markdown_output(monkeypatch):
    _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            _seed_portfolio(c)
        for fmt in ("md", "markdown"):
            m = cl.get(URL, params={"format": fmt})
            assert m.status_code == 200
            assert m.headers["content-type"].startswith("text/markdown")
            assert "privacy-data-governance-audit.md" in m.headers.get("content-disposition", "")
            assert m.text.startswith("# Executive Privacy, Data Governance & Cross-Border Residency Audit")
            for code in ALL_CODES:
                assert code in m.text
            for head in ("## Summary", "## By Data Classification", "## Data Systems", "## Findings", "## Remediation Checklist", "## References"):
                assert head in m.text
            assert "PD-10" in m.text and "Overall portfolio score" in m.text
            assert BANNED not in m.text.lower()


def test_empty_state_schema_and_registration(monkeypatch):
    _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            _reset(c)
            c.execute("DROP TABLE IF EXISTS k_privacy_data_systems")
        r = cl.get(URL)
        assert r.status_code == 200
        d = r.json()
        s = d["summary"]
        assert s["total_systems"] == 0 and s["total_data_subjects"] == 0
        assert s["overall_portfolio_score"] == 100.0 and s["risk_grade"] == "PASS" and s["risk_level"] == "Low"
        assert d["findings"] == [] and d["systems"] == [] and d["remediation_plan"] == [] and d["by_classification"] == []
        with conn() as c:
            info = c.execute("PRAGMA table_info(k_privacy_data_systems)").fetchall()
        cols = {r[1] for r in info}
        assert {"id", "system_code", "system_name", "business_unit", "contract_ref", "data_classification", "data_subject_count",
                "primary_region", "residency_compliant", "cross_border_transfer", "transfer_mechanism", "pia_required", "pia_status",
                "pia_review_due", "sorn_required", "sorn_id", "sorn_status", "hipaa_baa_required", "hipaa_baa_signed", "gdpr_ropa_current",
                "dsar_avg_days", "dsar_sla_days", "retention_schedule_enforced", "auto_purge_enabled", "encryption_at_rest",
                "dpo_owner", "notes", "updated_ts"} <= cols
        sla = [r for r in info if r[1] == "dsar_sla_days"][0]
        assert str(sla[4]) == "45"
        m = cl.get(URL, params={"format": "md"})
        assert m.status_code == 200 and "No findings." in m.text
    assert "PRIVACY_DATA_GOVERNANCE_SCHEMA" in inspect.getsource(kcontracts.migrate)
    assert "CREATE TABLE IF NOT EXISTS k_privacy_data_systems" in kcontracts.PRIVACY_DATA_GOVERNANCE_SCHEMA
    assert "system_code TEXT NOT NULL UNIQUE" in kcontracts.PRIVACY_DATA_GOVERNANCE_SCHEMA
    spec = apispec.PUBLIC[("GET", URL)]
    assert spec["scope"] == "compliance:read" and spec["kind"] == "object"
    assert ("GET", URL) in apispec.SINGLE_OBJECTS
    src = inspect.getsource(kcontracts.api_contracts_privacy_data_governance_audit)
    assert 'authenticate(request, "compliance:read")' in src and "contracts:read" not in src


def _load_seed(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_seed_380_privacy_data_governance_demo_idempotent():
    mod = _load_seed("seed_full_demo_v380")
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
    mod.seed_380_privacy_data_governance_demo(s, 1, {})
    n1 = db.execute("SELECT COUNT(*) FROM k_privacy_data_systems").fetchone()[0]
    mod.seed_380_privacy_data_governance_demo(s, 1, {})
    n2 = db.execute("SELECT COUNT(*) FROM k_privacy_data_systems").fetchone()[0]
    assert n1 == 6 and n2 == 6
    rows = {r[0]: r for r in db.execute("SELECT system_code, system_name, contract_id, contract_ref, data_classification, transfer_mechanism, hipaa_baa_signed FROM k_privacy_data_systems")}
    assert set(rows) == {f"PRV-SYS-00{i}" for i in range(1, 7)}
    assert rows["PRV-SYS-001"][1] == "Federal Citizen Benefits Portal"
    assert rows["PRV-SYS-002"][4] == "HIPAA_PHI" and rows["PRV-SYS-002"][6] == 0
    assert rows["PRV-SYS-003"][5] == "NONE_UNAPPROVED"
    assert rows["PRV-SYS-006"][2] is None and rows["PRV-SYS-006"][3] == ""
    assert rows["PRV-SYS-001"][3] == "DEMO-C-1"
    blob = " ".join(str(v) for row in db.execute("SELECT * FROM k_privacy_data_systems").fetchall() for v in tuple(row)).lower()
    assert "192.168." not in blob and BANNED not in blob
    db.close()

    src = inspect.getsource(mod.main)
    assert "seed_380_privacy_data_governance_demo(s, org, A)" in src
    assert src.index("seed_350_ai_governance_rmf_demo(s, org, A)") < src.index("seed_380_privacy_data_governance_demo(s, org, A)")


def test_seeded_demo_findings(monkeypatch):
    _auth(monkeypatch)
    mod = _load_seed("seed_full_demo_v380b")
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            _reset(c)
            c.execute("CREATE TABLE IF NOT EXISTS fin_customer_contracts(id INTEGER PRIMARY KEY, org_id INTEGER, name TEXT, contract_no TEXT, status TEXT DEFAULT 'Active')")
            cols = {r[1] for r in c.execute("PRAGMA table_info(fin_customer_contracts)").fetchall()}
            if "contract_no" not in cols:
                c.execute("ALTER TABLE fin_customer_contracts ADD COLUMN contract_no TEXT")
            for cid, no, name in ((901, "DEMO-C-901", "Demo Benefits Portal"), (902, "DEMO-C-902", "Demo Clinical Analytics"),
                                  (903, "DEMO-C-903", "Demo Customer Telemetry"), (904, "DEMO-C-904", "Demo Workforce Systems")):
                c.execute("INSERT OR REPLACE INTO fin_customer_contracts(id, org_id, name, contract_no, status) VALUES(?, 1, ?, ?, 'Active')", (cid, name, no))

            class S:
                db = c

                def has_table(self, t):
                    return c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (t,)).fetchone() is not None

            mod.seed_380_privacy_data_governance_demo(S(), 1, {})
        d = cl.get(URL).json()
        bs = _by_system(d)
        assert d["summary"]["total_systems"] == 6
        assert "PRV-SYS-001" not in bs and "PRV-SYS-005" not in bs
        assert bs["PRV-SYS-002"] == {"hipaa_baa_missing"}
        assert bs["PRV-SYS-003"] == {"cross_border_transfer_unapproved", "data_residency_noncompliant", "gdpr_ropa_not_current"}
        assert bs["PRV-SYS-004"] == {"pia_expired", "dsar_sla_breach"}
        assert bs["PRV-SYS-006"] == {"retention_schedule_not_enforced", "auto_purge_disabled"}
        s = d["summary"]
        assert s["missing_hipaa_baas"] == 1 and s["unapproved_cross_border_transfers"] == 1
        assert s["pia_gaps"] == 1 and s["dsar_sla_breaches"] == 1 and s["retention_purge_gaps"] == 1 and s["sorn_gaps"] == 0
        assert s["total_data_subjects"] == 1850000 + 420000 + 960000 + 38000 + 12500 + 275000
        grades = {x["system_code"]: x["risk_grade"] for x in d["systems"]}
        assert grades["PRV-SYS-001"] == "PASS" and grades["PRV-SYS-005"] == "PASS"
        assert grades["PRV-SYS-002"] == "FAIL" and grades["PRV-SYS-003"] == "FAIL"
        assert grades["PRV-SYS-004"] == "WARN" and grades["PRV-SYS-006"] == "WARN"
        names = {x["system_name"] for x in d["systems"]}
        assert {"Federal Citizen Benefits Portal", "Enterprise Clinical Analytics Lake", "EU Customer Telemetry Warehouse",
                "Commercial HR & Payroll Vault", "Defense Program CUI Personnel Registry", "Legacy Marketing CRM"} == names
