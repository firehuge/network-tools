"""Tests for v11.30 FedRAMP & DoD Continuous Monitoring, Annual 3PAO Assessment & POA&M SLA Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1130_fedramp_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

URL = "/api/v1/contracts/fedramp-conmon-3pao-audit"
ROOT = Path(__file__).resolve().parent.parent
BANNED = "c" + "ov"
COLUMNS = (
    "id", "org_id", "contract_id", "package_code", "cso_name", "impact_level", "authorization_type", "sponsoring_agency",
    "assessor_3pao", "last_monthly_conmon_date", "last_annual_3pao_date", "overdue_high_poam_30d", "overdue_moderate_poam_90d",
    "overdue_low_poam_180d", "unapproved_significant_changes", "expired_deviation_requests", "oscal_ssp_current",
    "ir_tabletop_date", "status", "remediation_note", "updated_at",
)
SUMMARY_KEYS = (
    "total_packages", "pass_count", "warn_count", "fail_count", "overdue_monthly_conmon_count", "overdue_annual_3pao_count",
    "overdue_high_poam_total", "overdue_moderate_poam_total", "overdue_low_poam_total", "unapproved_scr_total",
    "expired_dr_total", "oscal_gap_count", "overall_score", "overall_grade", "fedramp_conmon_ready",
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


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _reset(c):
    kcontracts.ensure_fedramp_conmon_table()
    c.execute("DELETE FROM k_fedramp_conmon_packages")


def _pk(c, code, name="Generic Cloud Service Offering", **kw):
    row = dict(
        org_id=1, contract_id=None, package_code=code, cso_name=name, impact_level="moderate",
        authorization_type="agency_auth", sponsoring_agency="Generic Program Office", assessor_3pao="Generic Assessment Lab",
        last_monthly_conmon_date=_shift(-10), last_annual_3pao_date=_shift(-100), overdue_high_poam_30d=0,
        overdue_moderate_poam_90d=0, overdue_low_poam_180d=0, unapproved_significant_changes=0, expired_deviation_requests=0,
        oscal_ssp_current=1, ir_tabletop_date=_shift(-100), status="pass", remediation_note="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_fedramp_conmon_packages(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _portfolio(c):
    _reset(c)
    _pk(c, "P-01", impact_level="high", contract_id=701)
    _pk(c, "P-02", last_monthly_conmon_date=_shift(-36), impact_level="dod_il5", contract_id=701)
    _pk(c, "P-03", last_monthly_conmon_date=_shift(-35))
    _pk(c, "P-04", last_monthly_conmon_date=None)
    _pk(c, "P-05", last_monthly_conmon_date="not-a-date")
    _pk(c, "P-06", last_annual_3pao_date=_shift(-366), impact_level="li_saas")
    _pk(c, "P-07", last_annual_3pao_date=_shift(-365))
    _pk(c, "P-08", last_annual_3pao_date="")
    _pk(c, "P-09", overdue_high_poam_30d=2, contract_id=702)
    _pk(c, "P-10", unapproved_significant_changes=1)
    _pk(c, "P-11", overdue_moderate_poam_90d=3, impact_level="dod_il4", contract_id=702)
    _pk(c, "P-12", expired_deviation_requests=1)
    _pk(c, "P-13", ir_tabletop_date=_shift(-366))
    _pk(c, "P-14", ir_tabletop_date=_shift(-365))
    _pk(c, "P-15", ir_tabletop_date=None)
    _pk(c, "P-16", overdue_low_poam_180d=4)
    _pk(c, "P-17", oscal_ssp_current=0)
    _pk(c, "P-18", overdue_low_poam_180d=1, oscal_ssp_current=0)
    _pk(c, "P-19", impact_level="li_saas", last_monthly_conmon_date=_shift(3))


def _codes(d, code):
    return {f["code"]: f["severity"] for f in d["findings"] if f["package_code"] == code}


def test_empty_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_fedramp_conmon_packages")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    assert s["total_packages"] == 0
    assert s["overall_score"] == 100.0 and s["overall_grade"] == "A"
    assert s["fedramp_conmon_ready"] is False
    assert s["pass_count"] == s["warn_count"] == s["fail_count"] == 0
    assert d["packages"] == [] and d["findings"] == [] and d["prioritized_remediation"] == []
    for k in SUMMARY_KEYS:
        assert k in s, k
    with conn() as c:
        cols = [r[1] for r in c.execute("PRAGMA table_info(k_fedramp_conmon_packages)").fetchall()]
    assert cols == list(COLUMNS)


def test_scoring_findings_and_grades(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _portfolio(c)
    d = _get(TestClient(fastapi_app))
    assert d["as_of_date"] == dt.date.today().isoformat()
    assert _codes(d, "P-01") == {}
    assert _codes(d, "P-02") == {"monthly_conmon_missing_or_overdue": "CRITICAL"}
    assert _codes(d, "P-03") == {}
    assert _codes(d, "P-04") == {"monthly_conmon_missing_or_overdue": "CRITICAL"}
    assert _codes(d, "P-05") == {"monthly_conmon_missing_or_overdue": "CRITICAL"}
    assert _codes(d, "P-06") == {"annual_3pao_missing_or_overdue": "CRITICAL"}
    assert _codes(d, "P-07") == {}
    assert _codes(d, "P-08") == {"annual_3pao_missing_or_overdue": "CRITICAL"}
    assert _codes(d, "P-09") == {"overdue_high_poam_30d": "CRITICAL"}
    assert _codes(d, "P-10") == {"unapproved_significant_changes": "CRITICAL"}
    assert _codes(d, "P-11") == {"overdue_moderate_poam_90d": "HIGH"}
    assert _codes(d, "P-12") == {"expired_deviation_requests": "HIGH"}
    assert _codes(d, "P-13") == {"ir_tabletop_missing_or_overdue": "HIGH"}
    assert _codes(d, "P-14") == {}
    assert _codes(d, "P-15") == {"ir_tabletop_missing_or_overdue": "HIGH"}
    assert _codes(d, "P-16") == {"overdue_low_poam_180d": "MEDIUM"}
    assert _codes(d, "P-17") == {"oscal_ssp_not_current": "MEDIUM"}
    assert _codes(d, "P-18") == {"overdue_low_poam_180d": "MEDIUM", "oscal_ssp_not_current": "MEDIUM"}
    assert _codes(d, "P-19") == {}

    by = {x["package_code"]: x for x in d["packages"]}
    assert len(by) == 19
    for code in ("P-02", "P-04", "P-05", "P-06", "P-08", "P-09", "P-10"):
        assert by[code]["status"] == "fail", code
    for code in ("P-11", "P-12", "P-13", "P-15"):
        assert by[code]["status"] == "warn", code
    for code in ("P-01", "P-03", "P-07", "P-14", "P-16", "P-17", "P-18", "P-19"):
        assert by[code]["status"] == "pass", code
    assert by["P-02"]["days_since_monthly_conmon"] == 36
    assert by["P-19"]["days_since_monthly_conmon"] == 0
    assert by["P-04"]["days_since_monthly_conmon"] is None
    for x in d["packages"]:
        exp = round(max(0.0, 100.0 - 25.0 * x["critical_findings"] - 12.0 * x["high_findings"] - 5.0 * x["medium_findings"]), 1)
        assert x["compliance_score"] == exp, x["package_code"]

    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert (s["pass_count"], s["warn_count"], s["fail_count"]) == (8, 4, 7)
    assert s["overdue_monthly_conmon_count"] == 3
    assert s["overdue_annual_3pao_count"] == 2
    assert s["overdue_high_poam_total"] == 2
    assert s["overdue_moderate_poam_total"] == 3
    assert s["overdue_low_poam_total"] == 5
    assert s["unapproved_scr_total"] == 1
    assert s["expired_dr_total"] == 1
    assert s["oscal_gap_count"] == 2
    assert s["overall_score"] == round(sum(x["compliance_score"] for x in d["packages"]) / 19, 1)
    assert s["fedramp_conmon_ready"] is False
    assert s["critical_findings"] == 7 and s["high_findings"] == 4 and s["medium_findings"] == 4
    pri = [x["priority"] for x in d["prioritized_remediation"]]
    assert pri == list(range(1, len(pri) + 1))
    sev = [{"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}[x["severity"]] for x in d["prioritized_remediation"]]
    assert sev == sorted(sev)

    with conn() as c:
        _reset(c)
        _pk(c, "OK-1")
        _pk(c, "OK-2", oscal_ssp_current=0)
    d = _get(TestClient(fastapi_app))
    assert d["summary"]["overall_score"] == 97.5 and d["summary"]["overall_grade"] == "A"
    assert d["summary"]["fedramp_conmon_ready"] is True


def test_letter_grades():
    g = kcontracts._fedramp_conmon_letter
    assert [g(x) for x in (100.0, 90.0, 89.9, 80.0, 79.9, 70.0, 69.9, 60.0, 59.9, 0.0)] == ["A", "A", "B", "B", "C", "C", "D", "D", "F", "F"]
    st = kcontracts._fedramp_conmon_row_status
    assert st(50.0, 0, 0) == "fail" and st(90.0, 1, 0) == "fail"
    assert st(90.0, 0, 1) == "warn" and st(84.9, 0, 0) == "warn" and st(85.0, 0, 0) == "pass"


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _portfolio(c)
    client = TestClient(fastapi_app)
    d = _get(client, impact_level="LI-SaaS")
    assert d["filters"]["impact_level"] == "li_saas"
    assert sorted(x["package_code"] for x in d["packages"]) == ["P-06", "P-19"]
    d = _get(client, impact_level="dod il5")
    assert [x["package_code"] for x in d["packages"]] == ["P-02"]
    d = _get(client, status="FAIL")
    assert d["filters"]["status"] == "fail"
    assert sorted(x["package_code"] for x in d["packages"]) == ["P-02", "P-04", "P-05", "P-06", "P-08", "P-09", "P-10"]
    d = _get(client, status="warn")
    assert sorted(x["package_code"] for x in d["packages"]) == ["P-11", "P-12", "P-13", "P-15"]
    d = _get(client, overdue_conmon_only="1")
    assert d["filters"]["overdue_conmon_only"] is True
    assert sorted(x["package_code"] for x in d["packages"]) == ["P-02", "P-04", "P-05", "P-06", "P-08"]
    assert {f["package_code"] for f in d["findings"]} <= {"P-02", "P-04", "P-05", "P-06", "P-08"}
    d = _get(client, overdue_conmon_only="false")
    assert d["summary"]["total_packages"] == 19
    d = _get(client, overdue_poam_only="true")
    assert d["filters"]["overdue_poam_only"] is True
    assert sorted(x["package_code"] for x in d["packages"]) == ["P-09", "P-11", "P-16", "P-18"]
    d = _get(client, contract_id=701)
    assert d["filters"]["contract_id"] == 701
    assert sorted(x["package_code"] for x in d["packages"]) == ["P-01", "P-02"]
    d = _get(client, contract_id=702, status="warn")
    assert [x["package_code"] for x in d["packages"]] == ["P-11"]
    d = _get(client, impact_level="bogus", status="bogus", contract_id="abc")
    assert d["summary"]["total_packages"] == 19


def test_markdown_output(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _portfolio(c)
    client = TestClient(fastapi_app)
    for fmt in ("md", "markdown"):
        r = client.get(URL, params={"format": fmt})
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("text/markdown")
        body = r.text
        assert body.startswith("# Executive FedRAMP Continuous Monitoring")
        for h in ("## Summary", "## Authorization Packages", "## Findings", "## Prioritized Remediation", "## Standards References"):
            assert h in body, h
        assert "P-02" in body and "monthly_conmon_missing_or_overdue" in body
        assert "FedRAMP" in body and "3PAO" in body and "POA&M" in body
        assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "status": "pass", "impact_level": "high"})
    assert "monthly_conmon_missing_or_overdue" not in r.text and "P-01" in r.text


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1130", ROOT / "scripts" / "seed_full_demo.py")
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
        mod.seed_1130_fedramp_conmon_3pao_demo(s, 1, {})
    s.db.commit()
    s.db.row_factory = sqlite3.Row
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_fedramp_conmon_packages ORDER BY package_code").fetchall()]
    s.db.close()
    return td, rows


def test_demo_seed_six_packages_and_idempotent(monkeypatch):
    _auth(monkeypatch)
    mod = _load_seed()
    main_src = inspect.getsource(mod.main)
    assert "seed_1130_fedramp_conmon_3pao_demo(s, org, A)" in main_src
    assert main_src.index("seed_1110_pci_dss_v4_merchant_aoc_demo(s, org, A)") < main_src.index("seed_1130_fedramp_conmon_3pao_demo(s, org, A)")
    assert BANNED not in inspect.getsource(mod.seed_1130_fedramp_conmon_3pao_demo).lower()
    td, rows = _seed_demo_db(mod, runs=2)
    with td:
        assert len(rows) == 6
        assert {r["org_id"] for r in rows} == {1}
        assert {r["cso_name"] for r in rows} == {
            "Mission Analytics High Enclave", "Defense Logistics IL5 Cloud", "Civilian Case Management SaaS",
            "Federal Identity Broker Moderate", "Grants Portal LI-SaaS", "Secure Telemetry Vault IL4"}
        assert {r["impact_level"] for r in rows} == {"high", "dod_il5", "moderate", "li_saas", "dod_il4"}
        for r in rows:
            blob = " ".join(str(x) for x in r.values())
            assert BANNED not in blob.lower()

    with conn() as c:
        _reset(c)
        for row in rows:
            cols = [k for k in row if k != "id"]
            c.execute("INSERT INTO k_fedramp_conmon_packages(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(row[k] for k in cols))
    d = _get(TestClient(fastapi_app))
    m = {x["cso_name"]: x for x in d["packages"]}
    assert m["Mission Analytics High Enclave"]["status"] == "fail"
    assert set(m["Mission Analytics High Enclave"]["finding_codes"]) == {"monthly_conmon_missing_or_overdue", "overdue_high_poam_30d"}
    assert m["Defense Logistics IL5 Cloud"]["status"] == "fail"
    assert set(m["Defense Logistics IL5 Cloud"]["finding_codes"]) == {
        "annual_3pao_missing_or_overdue", "unapproved_significant_changes", "overdue_moderate_poam_90d"}
    assert m["Civilian Case Management SaaS"]["status"] == "warn"
    assert set(m["Civilian Case Management SaaS"]["finding_codes"]) == {"overdue_moderate_poam_90d", "expired_deviation_requests"}
    assert m["Federal Identity Broker Moderate"]["status"] == "warn"
    assert set(m["Federal Identity Broker Moderate"]["finding_codes"]) == {
        "ir_tabletop_missing_or_overdue", "overdue_low_poam_180d", "oscal_ssp_not_current"}
    for name in ("Grants Portal LI-SaaS", "Secure Telemetry Vault IL4"):
        assert m[name]["status"] == "pass" and m[name]["finding_codes"] == [], name
    s = d["summary"]
    assert (s["pass_count"], s["warn_count"], s["fail_count"]) == (2, 2, 2)
    assert s["overdue_monthly_conmon_count"] == 1 and s["overdue_annual_3pao_count"] == 1
    assert s["fedramp_conmon_ready"] is False


def _added_sources():
    kt = (ROOT / "app/p4/kcontracts.py").read_text()
    kt = kt[kt.index("FEDRAMP_CONMON_SCHEMA = "):]
    seed = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed = seed[seed.index("def seed_1130_fedramp_conmon_3pao_demo"):seed.index("def main(argv=None):")]
    spec = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines() if "fedramp-conmon-3pao-audit" in l and "/contracts/" in l)
    test = (ROOT / "tests/test_v1130_fedramp_conmon_3pao_audit.py").read_text()
    return {"kcontracts": kt, "seed": seed, "apispec": spec, "test": test}


def test_registered_in_apispec_and_sources_scrubbed():
    import re
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert key in apispec.SINGLE_OBJECTS
    assert "fedramp-conmon-3pao-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "fedramp-conmon-3pao-audit" in (ROOT / "docs/api/README.md").read_text()
    sys.path.insert(0, str(ROOT / "tests"))
    from public_scrub import find_terms
    plural_auth = "AT" + "Os"
    for name, txt in _added_sources().items():
        if name != "test":
            assert BANNED not in txt.lower(), name
        assert find_terms(txt) == [], name
        if name != "test":
            assert not re.search(r"\bRS-\d", txt), name
            assert plural_auth not in txt, name
    mig = (ROOT / "app/p4/kcontracts.py").read_text()
    assert "c.executescript(FEDRAMP_CONMON_SCHEMA)" in mig
    assert mig.index("c.executescript(PCI_DSS_V4_SCHEMA)\n") < mig.index("        c.executescript(FEDRAMP_CONMON_SCHEMA)\n")
