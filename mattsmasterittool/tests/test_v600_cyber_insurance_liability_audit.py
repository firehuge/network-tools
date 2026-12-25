"""Tests for v6.00 Enterprise & GovCon Cyber Insurance, Contractual Liability Cap & Underwriting Warranty Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v600_cyber_ins_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

URL = "/api/v1/contracts/cyber-insurance-liability-audit"
ROOT = Path(__file__).resolve().parent.parent
BANNED = "c" + "ov"
ALL_CODES = {
    "policy_lapsed_or_expired", "underwriting_warranty_drift", "uninsured_gap_critical", "uninsured_gap",
    "war_exclusion_carveout_unverified", "far_coi_missing", "renewal_within_45d", "ransomware_sublimit_low",
    "breach_notice_sla_over_72h", "renewal_within_90d",
}
COLUMNS = (
    "id", "policy_code", "carrier_name", "policy_tier", "contract_id", "annual_premium_usd", "aggregate_limit_usd",
    "ransomware_sublimit_usd", "retention_deductible_usd", "contractual_liability_cap_usd", "mfa_warranty_met",
    "edr_warranty_met", "immutable_backup_warranty_met", "war_exclusion_carveout_verified", "far_52_228_5_coi_on_file",
    "breach_notice_sla_hours", "renewal_date", "status", "notes", "created_at", "updated_at",
)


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
    kcontracts.ensure_cyber_insurance_policy_table()
    c.execute("DELETE FROM k_cyber_insurance_policies")


def _pol(c, code, carrier="Generic Specialty Underwriter", **kw):
    row = dict(
        policy_code=code, carrier_name=carrier, policy_tier="primary_cyber", contract_id=None,
        annual_premium_usd=50000.0, aggregate_limit_usd=10000000.0, ransomware_sublimit_usd=5000000.0,
        retention_deductible_usd=100000.0, contractual_liability_cap_usd=10000000.0,
        mfa_warranty_met=1, edr_warranty_met=1, immutable_backup_warranty_met=1,
        war_exclusion_carveout_verified=1, far_52_228_5_coi_on_file=1, breach_notice_sla_hours=72,
        renewal_date=_shift(200), status="active", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_cyber_insurance_policies(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _seed_portfolio(c):
    _reset(c)
    _pol(c, "CYB-01")
    _pol(c, "CYB-02", status="lapsed")
    _pol(c, "CYB-03", renewal_date=_shift(-3))
    _pol(c, "CYB-04", mfa_warranty_met=0, edr_warranty_met=0)
    _pol(c, "CYB-05", contractual_liability_cap_usd=12000000.0)
    _pol(c, "CYB-06", contractual_liability_cap_usd=10500000.0)
    _pol(c, "CYB-07", war_exclusion_carveout_verified=0)
    _pol(c, "CYB-08", far_52_228_5_coi_on_file=0)
    _pol(c, "CYB-09", renewal_date=_shift(45), status="expiring")
    _pol(c, "CYB-10", renewal_date=_shift(0))
    _pol(c, "CYB-11", ransomware_sublimit_usd=2000000.0)
    _pol(c, "CYB-12", breach_notice_sla_hours=96)
    _pol(c, "CYB-13", renewal_date=_shift(46))
    _pol(c, "CYB-14", renewal_date=_shift(90))
    _pol(c, "CYB-15", renewal_date=_shift(91))
    _pol(c, "CYB-16", policy_tier="excess_cyber", contract_id=6262)
    _pol(c, "CYB-17", policy_tier="tech_eo", aggregate_limit_usd=0.0, contractual_liability_cap_usd=0.0, ransomware_sublimit_usd=0.0)
    _pol(c, "CYB-18", policy_tier="saas_indemnity_pool", renewal_date=None)
    _pol(c, "CYB-19", policy_tier="incident_retainer", immutable_backup_warranty_met=0, contractual_liability_cap_usd=13000000.0)
    _pol(c, "CYB-20", policy_tier="defense_special_risk", status="under_review")


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _codes(d, code):
    return {f["code"]: f["severity"] for f in d["findings"] if f["policy_code"] == code}


def test_empty_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_cyber_insurance_policies")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    assert s["total_policies"] == 0
    assert s["average_score"] == 100.0
    assert s["overall_grade"] == "PASS"
    assert s["pass_count"] == s["warn_count"] == s["fail_count"] == 0
    assert d["policies"] == [] and d["findings"] == [] and d["prioritized_remediation"] == []
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_cyber_insurance_policies)").fetchall()}
    assert cols == set(COLUMNS)


def test_json_structure_calculations_and_scoring(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    d = _get(TestClient(fastapi_app))
    for k in ("generated_at", "as_of_date", "contract_id_filter", "policy_tier_filter", "status_filter",
              "warranty_drift_only_filter", "uninsured_gap_only_filter", "summary", "policies",
              "findings", "prioritized_remediation", "standards_references"):
        assert k in d, k
    assert d["as_of_date"] == dt.date.today().isoformat()
    s = d["summary"]
    for k in ("total_policies", "pass_count", "warn_count", "fail_count", "overall_grade", "average_score",
              "total_annual_premium_usd", "total_aggregate_limit_usd", "total_contractual_cap_usd",
              "total_uninsured_gap_usd", "warranty_drift_policies", "expiring_within_45d", "missing_far_coi_count"):
        assert k in s, k
    m = {x["policy_code"]: x for x in d["policies"]}
    assert s["total_policies"] == 20
    assert s["pass_count"] + s["warn_count"] + s["fail_count"] == 20
    assert s["average_score"] == round(sum(x["compliance_score"] for x in d["policies"]) / 20, 1)
    assert s["overall_grade"] == "FAIL"
    assert m["CYB-01"]["compliance_score"] == 100.0 and m["CYB-01"]["risk_grade"] == "PASS"
    assert m["CYB-05"]["uninsured_gap_usd"] == 2000000.0
    assert m["CYB-06"]["uninsured_gap_usd"] == 500000.0
    assert m["CYB-01"]["uninsured_gap_usd"] == 0.0
    assert m["CYB-01"]["ransomware_ratio_pct"] == 50.0
    assert m["CYB-11"]["ransomware_ratio_pct"] == 20.0
    assert m["CYB-17"]["ransomware_ratio_pct"] == 0.0
    assert m["CYB-04"]["warranty_drift_count"] == 2
    assert m["CYB-19"]["warranty_drift_count"] == 1
    assert m["CYB-01"]["warranty_drift_count"] == 0
    assert m["CYB-09"]["days_to_renewal"] == 45
    assert m["CYB-03"]["days_to_renewal"] == -3
    assert m["CYB-18"]["days_to_renewal"] is None
    assert s["total_uninsured_gap_usd"] == 2000000.0 + 500000.0 + 3000000.0
    assert s["total_annual_premium_usd"] == 20 * 50000.0
    assert s["warranty_drift_policies"] == 2
    assert s["expiring_within_45d"] == 2
    assert s["missing_far_coi_count"] == 1
    assert {f["code"] for f in d["findings"]} <= ALL_CODES
    assert d["prioritized_remediation"] and d["prioritized_remediation"][0]["severity"] == "CRITICAL"
    assert [x["priority"] for x in d["prioritized_remediation"]] == list(range(1, len(d["prioritized_remediation"]) + 1))
    cites = " ".join(x["citation"] for x in d["standards_references"])
    for want in ("FAR 52.228-5 Insurance", "DFARS 252.204-7012 Cyber Incident Reporting",
                 "CIRCIA 72-Hour Cyber Incident Notification", "NIST CSF 2.0 GV.RM-05 Risk Transfer"):
        assert want in cites


def test_finding_severities_and_grades(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    d = _get(TestClient(fastapi_app))
    m = {x["policy_code"]: x for x in d["policies"]}
    assert _codes(d, "CYB-01") == {}
    assert _codes(d, "CYB-02") == {"policy_lapsed_or_expired": "CRITICAL"}
    assert _codes(d, "CYB-03") == {"policy_lapsed_or_expired": "CRITICAL"}
    assert _codes(d, "CYB-04") == {"underwriting_warranty_drift": "CRITICAL"}
    assert _codes(d, "CYB-05") == {"uninsured_gap_critical": "CRITICAL"}
    assert _codes(d, "CYB-06") == {"uninsured_gap": "HIGH"}
    assert _codes(d, "CYB-07") == {"war_exclusion_carveout_unverified": "HIGH"}
    assert _codes(d, "CYB-08") == {"far_coi_missing": "HIGH"}
    assert _codes(d, "CYB-09") == {"renewal_within_45d": "HIGH"}
    assert _codes(d, "CYB-10") == {"renewal_within_45d": "HIGH"}
    assert _codes(d, "CYB-11") == {"ransomware_sublimit_low": "MEDIUM"}
    assert _codes(d, "CYB-12") == {"breach_notice_sla_over_72h": "MEDIUM"}
    assert _codes(d, "CYB-13") == {"renewal_within_90d": "MEDIUM"}
    assert _codes(d, "CYB-14") == {"renewal_within_90d": "MEDIUM"}
    assert _codes(d, "CYB-15") == {}
    assert _codes(d, "CYB-17") == {}
    assert _codes(d, "CYB-18") == {}
    assert _codes(d, "CYB-19") == {"underwriting_warranty_drift": "CRITICAL", "uninsured_gap_critical": "CRITICAL"}
    for code in ("CYB-02", "CYB-03", "CYB-04", "CYB-05", "CYB-19"):
        assert m[code]["risk_grade"] == "FAIL", code
    for code in ("CYB-06", "CYB-07", "CYB-08", "CYB-09", "CYB-10"):
        assert m[code]["risk_grade"] == "WARN" and m[code]["compliance_score"] == 88.0, code
    # Medium-only findings keep the score at or above 85 with no high finding, so the grade stays PASS per the scoring rule.
    for code in ("CYB-11", "CYB-12", "CYB-13", "CYB-14"):
        assert m[code]["risk_grade"] == "PASS" and m[code]["compliance_score"] == 95.0, code
    assert m["CYB-04"]["compliance_score"] == 75.0
    assert m["CYB-19"]["compliance_score"] == 50.0
    sev = [f["severity"] for f in d["findings"]]
    assert sev == sorted(sev, key={"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}.get)


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    client = TestClient(fastapi_app)
    d = _get(client, policy_tier="Excess-Cyber")
    assert d["policy_tier_filter"] == "excess_cyber"
    assert [x["policy_code"] for x in d["policies"]] == ["CYB-16"]
    d = _get(client, status="lapsed")
    assert d["status_filter"] == "lapsed" and [x["policy_code"] for x in d["policies"]] == ["CYB-02"]
    d = _get(client, status="UNDER_REVIEW")
    assert [x["policy_code"] for x in d["policies"]] == ["CYB-20"]
    d = _get(client, status="expiring")
    assert [x["policy_code"] for x in d["policies"]] == ["CYB-09"]
    d = _get(client, warranty_drift_only="1")
    assert d["warranty_drift_only_filter"] is True
    assert sorted(x["policy_code"] for x in d["policies"]) == ["CYB-04", "CYB-19"]
    assert {f["policy_code"] for f in d["findings"]} <= {"CYB-04", "CYB-19"}
    d = _get(client, warranty_drift_only="true")
    assert len(d["policies"]) == 2
    d = _get(client, warranty_drift_only="0")
    assert d["summary"]["total_policies"] == 20
    d = _get(client, uninsured_gap_only="true")
    assert d["uninsured_gap_only_filter"] is True
    assert sorted(x["policy_code"] for x in d["policies"]) == ["CYB-05", "CYB-06", "CYB-19"]
    d = _get(client, contract_id=6262)
    assert [x["policy_code"] for x in d["policies"]] == ["CYB-16"]
    d = _get(client, policy_tier="bogus", status="bogus", contract_id="abc")
    assert d["summary"]["total_policies"] == 20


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
        assert body.startswith("# Executive Cyber Insurance")
        for h in ("## Summary", "## Policies", "## Findings", "## Prioritized Remediation", "## Standards References"):
            assert h in body
        assert "CYB-05" in body and "uninsured_gap_critical" in body
        assert "FAR 52.228-5" in body and "NIST CSF 2.0 GV.RM-05" in body
        assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "policy_tier": "excess_cyber"})
    assert "uninsured_gap_critical" not in r.text and "CYB-16" in r.text


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v600", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_db(mod, runs=1):
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    c = sqlite3.connect(db)
    c.execute("CREATE TABLE fin_customer_contracts (id INTEGER PRIMARY KEY, name TEXT)")
    c.executemany("INSERT INTO fin_customer_contracts(id, name) VALUES(?, ?)", [(1, "Demo A"), (2, "Demo B")])
    c.commit()
    c.close()
    s = mod.Seeder(db)
    for _ in range(runs):
        mod.seed_600_cyber_insurance_liability_demo(s, 1, {})
    s.db.commit()
    s.db.row_factory = sqlite3.Row
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_cyber_insurance_policies ORDER BY policy_code").fetchall()]
    s.db.close()
    return td, rows


def test_demo_seed_six_policies_grades_and_idempotent(monkeypatch):
    _auth(monkeypatch)
    mod = _load_seed()
    main_src = inspect.getsource(mod.main)
    assert "seed_600_cyber_insurance_liability_demo(s, org, A)" in main_src
    assert main_src.index("seed_560_ma_novation_legal_hold_demo(s, org, A)") < main_src.index("seed_600_cyber_insurance_liability_demo(s, org, A)")
    assert BANNED not in inspect.getsource(mod.seed_600_cyber_insurance_liability_demo).lower()
    td, rows = _seed_demo_db(mod, runs=2)
    with td:
        assert len(rows) == 6
        assert {r["policy_tier"] for r in rows} == set(kcontracts.CYBER_INS_TIERS)
        for r in rows:
            assert BANNED not in " ".join(str(x) for x in r.values()).lower()

    with conn() as c:
        _reset(c)
        for row in rows:
            row.pop("id")
            cols = list(row)
            c.execute("INSERT INTO k_cyber_insurance_policies(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(row[k] for k in cols))
    d = _get(TestClient(fastapi_app))
    m = {x["policy_code"]: x for x in d["policies"]}
    assert d["summary"]["total_policies"] == 6
    assert m["CYB-PRIMARY-01"]["risk_grade"] == "FAIL"
    assert m["CYB-PRIMARY-01"]["warranty_drift_count"] == 2
    assert _codes(d, "CYB-PRIMARY-01") == {"underwriting_warranty_drift": "CRITICAL"}
    assert m["CYB-DEFENSE-DSR-02"]["risk_grade"] == "FAIL"
    assert m["CYB-DEFENSE-DSR-02"]["uninsured_gap_usd"] == 3000000.0
    assert _codes(d, "CYB-DEFENSE-DSR-02") == {"uninsured_gap_critical": "CRITICAL", "far_coi_missing": "HIGH"}
    assert m["CYB-EXCESS-03"]["risk_grade"] == "WARN"
    assert m["CYB-EXCESS-03"]["days_to_renewal"] == 30
    assert _codes(d, "CYB-EXCESS-03") == {"renewal_within_45d": "HIGH"}
    assert m["CYB-TECHEO-04"]["risk_grade"] == "WARN"
    assert m["CYB-TECHEO-04"]["ransomware_ratio_pct"] == 15.0
    assert _codes(d, "CYB-TECHEO-04") == {
        "war_exclusion_carveout_unverified": "HIGH", "ransomware_sublimit_low": "MEDIUM", "breach_notice_sla_over_72h": "MEDIUM",
    }
    assert m["CYB-SAAS-POOL-05"]["risk_grade"] == "PASS" and _codes(d, "CYB-SAAS-POOL-05") == {}
    assert m["CYB-IR-RETAINER-06"]["risk_grade"] == "PASS" and _codes(d, "CYB-IR-RETAINER-06") == {}
    s = d["summary"]
    assert (s["pass_count"], s["warn_count"], s["fail_count"]) == (2, 2, 2)
    assert s["overall_grade"] == "FAIL"


def test_registered_in_apispec_and_sources_scrubbed():
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert key in apispec.SINGLE_OBJECTS
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index("CYBER_INSURANCE_POLICY_SCHEMA = "):]
    assert BANNED not in txt.lower()
    assert BANNED not in (ROOT / "tests/test_v600_cyber_insurance_liability_audit.py").read_text().lower()
    assert "cyber-insurance-liability-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
