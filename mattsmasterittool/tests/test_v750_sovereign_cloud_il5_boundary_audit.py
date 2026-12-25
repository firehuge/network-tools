"""Tests for v7.50 Enterprise & GovCon Sovereign Cloud Data-Residency, FedRAMP High / DoD IL4-IL6 Boundary, BYOK/FIPS HSM & ITAR Geo-Fencing Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v750_scb_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

URL = "/api/v1/contracts/sovereign-cloud-il5-boundary-audit"
ROOT = Path(__file__).resolve().parent.parent
BANNED = "c" + "ov"
ALL_CODES = {
    "high_impact_outside_sovereign_partition", "non_us_person_admin_access", "unapproved_cross_region_flows", "ato_expired",
    "missing_byok_fips140_3_hsm", "dod_cap_egress_not_enforced", "ato_expiring_within_60_days", "annual_pentest_overdue",
    "ato_renewal_within_120_days", "enclave_in_boundary_remediation",
}
COLUMNS = (
    "id", "enclave_code", "enclave_name", "cloud_provider", "region_code", "impact_level", "contract_id", "handles_itar_tdp",
    "sovereign_partition_verified", "us_person_admin_only", "byok_fips140_3_hsm", "dod_cap_egress_enforced",
    "unapproved_cross_region_flows", "pa_ato_expiry_date", "last_pentest_date", "status", "notes", "created_at", "updated_at",
)
SUMMARY_KEYS = (
    "total_enclaves", "pass_count", "warn_count", "fail_count", "overall_grade", "average_score", "itar_enclave_count",
    "sovereign_partition_drift_count", "non_us_admin_drift_count", "unapproved_egress_flows_total", "missing_byok_hsm_count",
    "expired_or_expiring_ato_count", "critical_findings", "high_findings", "medium_findings",
)
REFERENCES = [
    "DoD Cloud Computing Security Requirements Guide (CC SRG) IL4\u2013IL6",
    "FedRAMP High Baseline & Boundary Protection (NIST SC-7)",
    "ITAR 22 CFR Part 120\u2013130 US-Person Technical Data Controls",
    "FIPS 140-3 Level 3 Customer-Managed HSM Key Custody",
]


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
    kcontracts.ensure_sovereign_cloud_enclave_table()
    c.execute("DELETE FROM k_sovereign_cloud_enclaves")


def _enc(c, code, name="Generic Enclave", **kw):
    row = dict(
        enclave_code=code, enclave_name=name, cloud_provider="aws_govcloud", region_code="gov-west-1",
        impact_level="dod_il5", contract_id=None, handles_itar_tdp=0, sovereign_partition_verified=1,
        us_person_admin_only=1, byok_fips140_3_hsm=1, dod_cap_egress_enforced=1, unapproved_cross_region_flows=0,
        pa_ato_expiry_date=_shift(300), last_pentest_date=_shift(-100), status="active", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_sovereign_cloud_enclaves(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _seed_portfolio(c):
    _reset(c)
    _enc(c, "SCB-01")
    _enc(c, "SCB-02", cloud_provider="commercial_cloud")
    _enc(c, "SCB-03", sovereign_partition_verified=0)
    _enc(c, "SCB-04", impact_level="fedramp_moderate", cloud_provider="commercial_cloud")
    _enc(c, "SCB-05", impact_level="fedramp_moderate", cloud_provider="commercial_cloud", handles_itar_tdp=1)
    _enc(c, "SCB-06", us_person_admin_only=0)
    _enc(c, "SCB-07", impact_level="fedramp_high", us_person_admin_only=0)
    _enc(c, "SCB-08", impact_level="fedramp_moderate", handles_itar_tdp=1, us_person_admin_only=0)
    _enc(c, "SCB-09", unapproved_cross_region_flows=2)
    _enc(c, "SCB-10", pa_ato_expiry_date=_shift(-1))
    _enc(c, "SCB-11", pa_ato_expiry_date=_shift(0))
    _enc(c, "SCB-12", pa_ato_expiry_date=_shift(60))
    _enc(c, "SCB-13", pa_ato_expiry_date=_shift(61))
    _enc(c, "SCB-14", pa_ato_expiry_date=_shift(120))
    _enc(c, "SCB-15", pa_ato_expiry_date=_shift(121))
    _enc(c, "SCB-16", pa_ato_expiry_date=None)
    _enc(c, "SCB-17", pa_ato_expiry_date="not-a-date")
    _enc(c, "SCB-18", byok_fips140_3_hsm=0)
    _enc(c, "SCB-19", dod_cap_egress_enforced=0)
    _enc(c, "SCB-20", impact_level="fedramp_high", dod_cap_egress_enforced=0)
    _enc(c, "SCB-21", last_pentest_date=None)
    _enc(c, "SCB-22", last_pentest_date="bad")
    _enc(c, "SCB-23", last_pentest_date=_shift(-366))
    _enc(c, "SCB-24", last_pentest_date=_shift(-365))
    _enc(c, "SCB-25", status="remediation")
    _enc(c, "SCB-26", cloud_provider="eu_sovereign", impact_level="eu_sovereign", region_code="eu-sovereign-west-1",
         status="quarantined", contract_id=7575)
    _enc(c, "SCB-27", cloud_provider="azure_gov", impact_level="dod_il4", handles_itar_tdp=1, status="decommissioned")
    _enc(c, "SCB-28", cloud_provider="gcp_assured", impact_level="dod_il6", byok_fips140_3_hsm=0,
         dod_cap_egress_enforced=0, pa_ato_expiry_date=_shift(90), status="remediation")


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _codes(d, code):
    return {f["code"]: f["severity"] for f in d["findings"] if f["enclave_code"] == code}


def test_empty_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_sovereign_cloud_enclaves")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    assert s["total_enclaves"] == 0
    assert s["average_score"] == 100.0
    assert s["overall_grade"] == "PASS"
    assert s["pass_count"] == s["warn_count"] == s["fail_count"] == 0
    assert d["enclaves"] == [] and d["findings"] == [] and d["prioritized_remediation"] == []
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_sovereign_cloud_enclaves)").fetchall()}
    assert cols == set(COLUMNS)


def test_json_structure_and_summary(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    d = _get(TestClient(fastapi_app))
    for k in ("generated_at", "as_of_date", "filters", "summary", "enclaves", "findings",
              "prioritized_remediation", "calculation_notes", "standards_references"):
        assert k in d, k
    assert d["as_of_date"] == dt.date.today().isoformat()
    assert set(d["filters"]) == {"cloud_provider", "impact_level", "status", "itar_only", "boundary_drift_only", "contract_id"}
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_enclaves"] == 28
    assert s["pass_count"] + s["warn_count"] + s["fail_count"] == 28
    assert s["average_score"] == round(sum(x["compliance_score"] for x in d["enclaves"]) / 28, 1)
    assert s["overall_grade"] == "FAIL"
    assert s["itar_enclave_count"] == sum(1 for x in d["enclaves"] if x["handles_itar_tdp"])
    assert s["unapproved_egress_flows_total"] == 2
    assert s["missing_byok_hsm_count"] == 2
    assert s["critical_findings"] == sum(1 for f in d["findings"] if f["severity"] == "CRITICAL")
    assert s["high_findings"] == sum(1 for f in d["findings"] if f["severity"] == "HIGH")
    assert s["medium_findings"] == sum(1 for f in d["findings"] if f["severity"] == "MEDIUM")
    assert {f["code"] for f in d["findings"]} == ALL_CODES
    assert d["prioritized_remediation"] and d["prioritized_remediation"][0]["severity"] == "CRITICAL"
    assert [x["priority"] for x in d["prioritized_remediation"]] == list(range(1, len(d["prioritized_remediation"]) + 1))
    assert [x["citation"] for x in d["standards_references"]] == REFERENCES
    m = {x["enclave_code"]: x for x in d["enclaves"]}
    assert m["SCB-01"]["days_to_ato_expiry"] == 300
    assert m["SCB-01"]["days_since_pentest"] == 100
    assert m["SCB-10"]["days_to_ato_expiry"] == -1
    assert m["SCB-16"]["days_to_ato_expiry"] is None
    assert m["SCB-17"]["days_to_ato_expiry"] is None
    assert m["SCB-21"]["days_since_pentest"] is None
    assert m["SCB-22"]["days_since_pentest"] is None
    assert m["SCB-23"]["days_since_pentest"] == 366


def test_finding_rules_and_grades(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    d = _get(TestClient(fastapi_app))
    m = {x["enclave_code"]: x for x in d["enclaves"]}
    assert _codes(d, "SCB-01") == {}
    assert _codes(d, "SCB-02") == {"high_impact_outside_sovereign_partition": "CRITICAL"}
    assert _codes(d, "SCB-03") == {"high_impact_outside_sovereign_partition": "CRITICAL"}
    assert _codes(d, "SCB-04") == {}
    assert _codes(d, "SCB-05") == {"high_impact_outside_sovereign_partition": "CRITICAL"}
    assert _codes(d, "SCB-06") == {"non_us_person_admin_access": "CRITICAL"}
    assert _codes(d, "SCB-07") == {}
    assert _codes(d, "SCB-08") == {"non_us_person_admin_access": "CRITICAL"}
    assert _codes(d, "SCB-09") == {"unapproved_cross_region_flows": "CRITICAL"}
    assert _codes(d, "SCB-10") == {"ato_expired": "CRITICAL"}
    assert _codes(d, "SCB-11") == {"ato_expiring_within_60_days": "HIGH"}
    assert _codes(d, "SCB-12") == {"ato_expiring_within_60_days": "HIGH"}
    assert _codes(d, "SCB-13") == {"ato_renewal_within_120_days": "MEDIUM"}
    assert _codes(d, "SCB-14") == {"ato_renewal_within_120_days": "MEDIUM"}
    assert _codes(d, "SCB-15") == {}
    assert _codes(d, "SCB-16") == {}
    assert _codes(d, "SCB-17") == {}
    assert _codes(d, "SCB-18") == {"missing_byok_fips140_3_hsm": "HIGH"}
    assert _codes(d, "SCB-19") == {"dod_cap_egress_not_enforced": "HIGH"}
    assert _codes(d, "SCB-20") == {}
    assert _codes(d, "SCB-21") == {"annual_pentest_overdue": "HIGH"}
    assert _codes(d, "SCB-22") == {"annual_pentest_overdue": "HIGH"}
    assert _codes(d, "SCB-23") == {"annual_pentest_overdue": "HIGH"}
    assert _codes(d, "SCB-24") == {}
    assert _codes(d, "SCB-25") == {"enclave_in_boundary_remediation": "MEDIUM"}
    assert _codes(d, "SCB-26") == {}
    assert _codes(d, "SCB-27") == {}
    assert _codes(d, "SCB-28") == {
        "missing_byok_fips140_3_hsm": "HIGH", "dod_cap_egress_not_enforced": "HIGH",
        "ato_renewal_within_120_days": "MEDIUM", "enclave_in_boundary_remediation": "MEDIUM",
    }
    for code in ("SCB-02", "SCB-03", "SCB-05", "SCB-06", "SCB-08", "SCB-09", "SCB-10"):
        assert m[code]["risk_grade"] == "FAIL", code
        assert m[code]["compliance_score"] == 75.0, code
    for code in ("SCB-11", "SCB-12", "SCB-18", "SCB-19", "SCB-21", "SCB-22", "SCB-23", "SCB-28"):
        assert m[code]["risk_grade"] == "WARN", code
    for code in ("SCB-01", "SCB-04", "SCB-07", "SCB-13", "SCB-14", "SCB-15", "SCB-16", "SCB-17",
                 "SCB-20", "SCB-24", "SCB-25", "SCB-26", "SCB-27"):
        assert m[code]["risk_grade"] == "PASS", code
    assert m["SCB-18"]["compliance_score"] == 88.0
    assert m["SCB-25"]["compliance_score"] == 95.0
    assert m["SCB-28"]["compliance_score"] == 66.0
    sev = [f["severity"] for f in d["findings"]]
    assert sev == sorted(sev, key={"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}.get)


def test_score_floor_at_zero(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _enc(c, "SCB-FLOOR", cloud_provider="commercial_cloud", handles_itar_tdp=1, us_person_admin_only=0,
             unapproved_cross_region_flows=4, pa_ato_expiry_date=_shift(-30), byok_fips140_3_hsm=0,
             dod_cap_egress_enforced=0, last_pentest_date=None, status="remediation")
    d = _get(TestClient(fastapi_app))
    x = d["enclaves"][0]
    assert x["critical_findings"] == 4 and x["high_findings"] == 3 and x["medium_findings"] == 1
    assert x["compliance_score"] == 0.0 and x["risk_grade"] == "FAIL"


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    client = TestClient(fastapi_app)
    d = _get(client, cloud_provider="EU-Sovereign")
    assert d["filters"]["cloud_provider"] == "eu_sovereign"
    assert [x["enclave_code"] for x in d["enclaves"]] == ["SCB-26"]
    d = _get(client, cloud_provider="commercial cloud")
    assert sorted(x["enclave_code"] for x in d["enclaves"]) == ["SCB-02", "SCB-04", "SCB-05"]
    d = _get(client, impact_level="dod_il4")
    assert d["filters"]["impact_level"] == "dod_il4"
    assert [x["enclave_code"] for x in d["enclaves"]] == ["SCB-27"]
    d = _get(client, status="QUARANTINED")
    assert [x["enclave_code"] for x in d["enclaves"]] == ["SCB-26"]
    d = _get(client, status="remediation")
    assert sorted(x["enclave_code"] for x in d["enclaves"]) == ["SCB-25", "SCB-28"]
    d = _get(client, itar_only="1")
    assert d["filters"]["itar_only"] is True
    assert sorted(x["enclave_code"] for x in d["enclaves"]) == ["SCB-05", "SCB-08", "SCB-27"]
    d = _get(client, itar_only="true")
    assert len(d["enclaves"]) == 3
    d = _get(client, itar_only="0")
    assert d["summary"]["total_enclaves"] == 28
    d = _get(client, boundary_drift_only="true")
    assert d["filters"]["boundary_drift_only"] is True
    codes = sorted(x["enclave_code"] for x in d["enclaves"])
    assert codes == ["SCB-02", "SCB-03", "SCB-05", "SCB-06", "SCB-08", "SCB-09"]
    assert {f["enclave_code"] for f in d["findings"]} <= set(codes)
    d = _get(client, contract_id=7575)
    assert d["filters"]["contract_id"] == 7575
    assert [x["enclave_code"] for x in d["enclaves"]] == ["SCB-26"]
    d = _get(client, cloud_provider="bogus", impact_level="bogus", status="bogus", contract_id="abc")
    assert d["summary"]["total_enclaves"] == 28
    assert d["filters"]["cloud_provider"] is None and d["filters"]["contract_id"] is None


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
        assert body.startswith("# Executive Sovereign Cloud")
        for h in ("## Summary", "## Enclaves", "## Findings", "## Prioritized Remediation", "## Standards References"):
            assert h in body
        assert "SCB-02" in body and "high_impact_outside_sovereign_partition" in body
        assert "FedRAMP High Baseline" in body and "FIPS 140-3" in body
        assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "cloud_provider": "eu_sovereign"})
    assert "high_impact_outside_sovereign_partition" not in r.text and "SCB-26" in r.text
    r = client.get(URL, params={"format": "json"})
    assert r.headers["content-type"].startswith("application/json")


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v750", ROOT / "scripts" / "seed_full_demo.py")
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
        mod.seed_750_sovereign_cloud_il5_boundary_demo(s, 1, {})
    s.db.commit()
    s.db.row_factory = sqlite3.Row
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_sovereign_cloud_enclaves ORDER BY enclave_code").fetchall()]
    s.db.close()
    return td, rows


def test_demo_seed_six_enclaves_grades_and_idempotent(monkeypatch):
    _auth(monkeypatch)
    mod = _load_seed()
    main_src = inspect.getsource(mod.main)
    assert "seed_750_sovereign_cloud_il5_boundary_demo(s, org, A)" in main_src
    assert main_src.index("seed_740_scrm_subcontractor_flowdown_demo(s, org, A)") < main_src.index("seed_750_sovereign_cloud_il5_boundary_demo(s, org, A)")
    assert BANNED not in inspect.getsource(mod.seed_750_sovereign_cloud_il5_boundary_demo).lower()
    td, rows = _seed_demo_db(mod, runs=2)
    with td:
        assert len(rows) == 6
        for r in rows:
            assert BANNED not in " ".join(str(x) for x in r.values()).lower()

    with conn() as c:
        _reset(c)
        for row in rows:
            cols = [k for k in row if k != "id"]
            c.execute("INSERT INTO k_sovereign_cloud_enclaves(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(row[k] for k in cols))
    d = _get(TestClient(fastapi_app))
    m = {x["enclave_name"]: x for x in d["enclaves"]}
    assert d["summary"]["total_enclaves"] == 6
    p = m["Propulsion TDP Dev Enclave"]
    assert p["risk_grade"] == "FAIL" and p["cloud_provider"] == "commercial_cloud" and p["handles_itar_tdp"] == 1
    assert {"high_impact_outside_sovereign_partition", "non_us_person_admin_access"} <= set(p["finding_codes"])
    t = m["Mission Telemetry IL5 Enclave"]
    assert t["risk_grade"] == "FAIL" and t["unapproved_cross_region_flows"] == 3 and t["days_to_ato_expiry"] == -20
    assert {"unapproved_cross_region_flows", "ato_expired"} <= set(t["finding_codes"])
    a = m["Federal Analytics High Enclave"]
    assert a["risk_grade"] == "WARN" and a["byok_fips140_3_hsm"] == 0 and a["days_since_pentest"] == 400
    assert {"missing_byok_fips140_3_hsm", "annual_pentest_overdue"} <= set(a["finding_codes"])
    g = m["Defense Logistics IL4 Enclave"]
    assert g["risk_grade"] == "WARN" and g["dod_cap_egress_enforced"] == 0 and g["days_to_ato_expiry"] == 40
    assert {"dod_cap_egress_not_enforced", "ato_expiring_within_60_days"} <= set(g["finding_codes"])
    assert m["Classified Command IL6 Enclave"]["risk_grade"] == "PASS"
    assert m["Classified Command IL6 Enclave"]["finding_codes"] == []
    assert m["Sovereign Finance EU Enclave"]["risk_grade"] == "PASS"
    assert m["Sovereign Finance EU Enclave"]["finding_codes"] == []
    s = d["summary"]
    assert (s["pass_count"], s["warn_count"], s["fail_count"]) == (2, 2, 2)
    assert s["overall_grade"] == "FAIL"
    assert s["itar_enclave_count"] == 1
    assert s["unapproved_egress_flows_total"] == 3


def test_registered_in_apispec_and_sources_scrubbed():
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert key in apispec.SINGLE_OBJECTS
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index("SOVEREIGN_CLOUD_ENCLAVE_SCHEMA = "):]
    assert BANNED not in txt.lower()
    assert BANNED not in (ROOT / "tests/test_v750_sovereign_cloud_il5_boundary_audit.py").read_text().lower()
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_750_sovereign_cloud_il5_boundary_demo"):seed_src.index("def main(argv=None):")]
    assert BANNED not in seed_src.lower()
    assert "sovereign-cloud-il5-boundary-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    spec_src = (ROOT / "app/p4/apispec.py").read_text()
    i = spec_src.index('("GET", "/api/v1/contracts/sovereign-cloud-il5-boundary-audit"): dict(')
    assert BANNED not in spec_src[i:spec_src.index("\n", spec_src.index("desc=", i))].lower()
