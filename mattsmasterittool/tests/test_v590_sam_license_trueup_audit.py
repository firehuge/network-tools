"""Tests for v5.90 Enterprise & GovCon Software Asset Management (SAM), License True-Up, Shelfware Reclamation & Open-Source Copyleft Risk Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v590_sam_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

URL = "/api/v1/contracts/sam-license-trueup-audit"
ROOT = Path(__file__).resolve().parent.parent
BANNED = "c" + "ov"
ALL_CODES = {
    "overdeployed_vendor_audit_notice", "copyleft_risk_unapproved", "overdeployed_trueup_exposure_critical",
    "overdeployed_units", "federal_esi_not_compliant", "ea_renewal_expired_or_within_60d", "sbom_license_not_verified",
    "shelfware_low_utilization", "ea_renewal_within_120d",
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
    kcontracts.ensure_sam_license_entitlement_table()
    c.execute("DELETE FROM k_sam_license_entitlements")


def _ent(c, code, vendor, **kw):
    row = dict(
        org_id=1, contract_id=None, entitlement_code=code, vendor_name=vendor, product_suite=vendor + " Suite",
        business_unit="Demo Unit", contract_ref="", license_metric="PER_USER", entitled_units=100, deployed_units=95,
        active_90d_units=90, unit_annual_cost_usd=100.0, trueup_penalty_multiplier=1.25, ea_renewal_date=_shift(200),
        vendor_audit_notice=0, copyleft_risk_flag=0, federal_esi_compliant=1, sbom_license_verified=1,
        sam_owner="SAM Lead", notes="", updated_ts=dt.datetime.now().replace(microsecond=0).isoformat(),
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_sam_license_entitlements(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _seed_portfolio(c):
    _reset(c)
    _ent(c, "SAM-01", "Clean Suite")
    _ent(c, "SAM-02", "Audit Notice Database", license_metric="PER_CORE", entitled_units=50, deployed_units=60,
         active_90d_units=58, unit_annual_cost_usd=1000.0, vendor_audit_notice=1)
    _ent(c, "SAM-03", "Copyleft Runtime", license_metric="OPEN_SOURCE", copyleft_risk_flag=1)
    _ent(c, "SAM-04", "Big Exposure Virtualization", license_metric="PER_CORE", entitled_units=100, deployed_units=200,
         active_90d_units=190, unit_annual_cost_usd=1000.0)
    _ent(c, "SAM-05", "Small Overdeployment", entitled_units=100, deployed_units=110, active_90d_units=105,
         unit_annual_cost_usd=100.0)
    _ent(c, "SAM-06", "ESI Gap Suite", federal_esi_compliant=0)
    _ent(c, "SAM-07", "Renewal In 60 Days", ea_renewal_date=_shift(60))
    _ent(c, "SAM-08", "Renewal Expired", ea_renewal_date=_shift(-1))
    _ent(c, "SAM-09", "SBOM Unverified", sbom_license_verified=0)
    _ent(c, "SAM-10", "Shelfware Suite", entitled_units=1000, deployed_units=900, active_90d_units=480,
         unit_annual_cost_usd=50.0)
    _ent(c, "SAM-11", "Renewal In 90 Days", ea_renewal_date=_shift(90))
    _ent(c, "SAM-12", "Renewal In 61 Days", ea_renewal_date=_shift(61))
    _ent(c, "SAM-13", "Renewal In 120 Days", ea_renewal_date=_shift(120))
    _ent(c, "SAM-14", "Renewal In 121 Days", ea_renewal_date=_shift(121))
    _ent(c, "SAM-15", "Utilization 70 Percent", entitled_units=100, deployed_units=80, active_90d_units=70)
    _ent(c, "SAM-16", "Contract Scoped Concurrent", contract_id=6161, license_metric="CONCURRENT")
    _ent(c, "SAM-17", "Site Agreement", license_metric="SITE_EA")
    _ent(c, "SAM-18", "Audit Notice Without Overdeployment", vendor_audit_notice=1)
    _ent(c, "SAM-19", "Overdeployed Idle Seats", entitled_units=100, deployed_units=130, active_90d_units=60,
         unit_annual_cost_usd=10.0)


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _codes(d, code):
    return {f["code"]: f["severity"] for f in d["findings"] if f["entitlement_code"] == code}


def test_json_structure_scoring_and_scope(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    for k in ("generated_at", "as_of_date", "contract_id_filter", "license_metric_filter", "status_filter",
              "trueup_only_filter", "shelfware_only_filter", "summary", "by_license_metric", "entitlements",
              "findings", "remediation_plan", "references"):
        assert k in d, k
    assert d["as_of_date"] == dt.date.today().isoformat()
    s = d["summary"]
    assert s["total_entitlements"] == 19
    m = {x["entitlement_code"]: x for x in d["entitlements"]}
    assert m["SAM-01"]["compliance_score"] == 100.0 and m["SAM-01"]["risk_grade"] == "PASS"
    assert m["SAM-02"]["risk_grade"] == "FAIL"
    assert m["SAM-05"]["compliance_score"] == 88.0 and m["SAM-05"]["risk_grade"] == "WARN"
    assert m["SAM-10"]["compliance_score"] == 95.0 and m["SAM-10"]["risk_grade"] == "WARN"
    assert all(0.0 <= x["compliance_score"] <= 100.0 for x in d["entitlements"])
    assert s["overall_sam_score"] == round(sum(x["compliance_score"] for x in d["entitlements"]) / 19, 1)
    assert s["entitlements_passing"] + s["entitlements_warning"] + s["entitlements_failing"] == 19
    assert s["risk_grade"] == "FAIL"
    assert s["total_overdeployed_count"] == 4
    assert s["total_overdeployed_units"] == 10 + 100 + 10 + 30
    assert s["active_vendor_audit_notices"] == 2
    assert s["copyleft_risk_count"] == 1
    assert s["approaching_renewals_60d"] == 2
    assert s["total_annual_spend_usd"] == round(sum(x["annual_spend_usd"] for x in d["entitlements"]), 2)
    assert s["total_trueup_exposure_usd"] == round(sum(x["trueup_exposure_usd"] for x in d["entitlements"]), 2)
    assert s["total_reclaimable_shelfware_savings_usd"] == round(sum(x["reclaimable_savings_usd"] for x in d["entitlements"]), 2)
    assert {f["code"] for f in d["findings"]} <= ALL_CODES
    assert d["remediation_plan"] and d["remediation_plan"][0]["severity"] == "CRITICAL"
    assert [x["priority"] for x in d["remediation_plan"]] == list(range(1, len(d["remediation_plan"]) + 1))
    cites = " ".join(x["citation"] for x in d["references"])
    for want in ("ISO/IEC 19770-1", "OMB M-16-12", "DoD ESI / GSA SmartBUY", "OpenChain ISO/IEC 5230"):
        assert want in cites
    assert {g["license_metric"] for g in d["by_license_metric"]} == set(kcontracts.SAM_LICENSE_METRICS)


def test_trueup_and_shelfware_math(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    d = _get(TestClient(fastapi_app))
    m = {x["entitlement_code"]: x for x in d["entitlements"]}
    # SAM-02: 10 over-deployed cores x $1,000 x 1.25 = $12,500
    assert m["SAM-02"]["overdeployed_units"] == 10
    assert m["SAM-02"]["trueup_exposure_usd"] == 12500.0
    # SAM-04: 100 x $1,000 x 1.25 = $125,000
    assert m["SAM-04"]["overdeployed_units"] == 100
    assert m["SAM-04"]["trueup_exposure_usd"] == 125000.0
    assert m["SAM-01"]["overdeployed_units"] == 0 and m["SAM-01"]["trueup_exposure_usd"] == 0.0
    # Shelfware: entitled 1000, deployed 900, active 480 -> idle 520, reclaimable 520 x $50 = $26,000, utilization 48%
    assert m["SAM-10"]["idle_shelfware_units"] == 520
    assert m["SAM-10"]["reclaimable_savings_usd"] == 26000.0
    assert m["SAM-10"]["utilization_pct"] == 48.0
    # Over-deployed: idle shelfware counts deployed minus active (130 - 60), reclaimable uses entitled minus active (40 x $10)
    assert m["SAM-19"]["idle_shelfware_units"] == 70
    assert m["SAM-19"]["reclaimable_savings_usd"] == 400.0
    assert m["SAM-19"]["utilization_pct"] == 60.0
    assert m["SAM-01"]["utilization_pct"] == 90.0
    assert m["SAM-01"]["annual_spend_usd"] == 10000.0
    assert m["SAM-07"]["days_to_renewal"] == 60


def test_critical_high_medium_findings(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "SAM-01") == {}
    assert _codes(d, "SAM-02") == {"overdeployed_vendor_audit_notice": "CRITICAL", "overdeployed_units": "HIGH"}
    assert _codes(d, "SAM-03") == {"copyleft_risk_unapproved": "CRITICAL"}
    assert _codes(d, "SAM-04") == {"overdeployed_trueup_exposure_critical": "CRITICAL", "overdeployed_units": "HIGH"}
    assert _codes(d, "SAM-05") == {"overdeployed_units": "HIGH"}
    assert _codes(d, "SAM-06") == {"federal_esi_not_compliant": "HIGH"}
    assert _codes(d, "SAM-07") == {"ea_renewal_expired_or_within_60d": "HIGH"}
    assert _codes(d, "SAM-08") == {"ea_renewal_expired_or_within_60d": "HIGH"}
    assert _codes(d, "SAM-09") == {"sbom_license_not_verified": "HIGH"}
    assert _codes(d, "SAM-10") == {"shelfware_low_utilization": "MEDIUM"}
    assert _codes(d, "SAM-11") == {"ea_renewal_within_120d": "MEDIUM"}
    assert _codes(d, "SAM-12") == {"ea_renewal_within_120d": "MEDIUM"}
    assert _codes(d, "SAM-13") == {"ea_renewal_within_120d": "MEDIUM"}
    assert _codes(d, "SAM-14") == {}
    assert _codes(d, "SAM-15") == {}
    assert _codes(d, "SAM-18") == {}
    assert _codes(d, "SAM-19") == {"overdeployed_units": "HIGH", "shelfware_low_utilization": "MEDIUM"}
    sev = [f["severity"] for f in d["findings"]]
    assert sev == sorted(sev, key={"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}.get)


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    client = TestClient(fastapi_app)
    d = _get(client, license_metric="per-core")
    assert d["license_metric_filter"] == "PER_CORE"
    assert sorted(x["entitlement_code"] for x in d["entitlements"]) == ["SAM-02", "SAM-04"]
    d = _get(client, license_metric="OPEN_SOURCE")
    assert [x["entitlement_code"] for x in d["entitlements"]] == ["SAM-03"]
    d = _get(client, status="fail")
    assert d["status_filter"] == "FAIL" and d["entitlements"]
    assert all(x["risk_grade"] == "FAIL" for x in d["entitlements"])
    assert {f["entitlement_code"] for f in d["findings"]} <= {x["entitlement_code"] for x in d["entitlements"]}
    d = _get(client, status="PASS")
    assert d["entitlements"] and all(x["risk_grade"] == "PASS" for x in d["entitlements"]) and d["findings"] == []
    d = _get(client, status="warn")
    assert d["entitlements"] and all(x["risk_grade"] == "WARN" for x in d["entitlements"])
    d = _get(client, trueup_only="1")
    assert d["trueup_only_filter"] is True
    assert sorted(x["entitlement_code"] for x in d["entitlements"]) == ["SAM-02", "SAM-04", "SAM-05", "SAM-19"]
    d = _get(client, trueup_only="0")
    assert d["summary"]["total_entitlements"] == 19
    d = _get(client, shelfware_only="1")
    assert d["shelfware_only_filter"] is True
    codes = sorted(x["entitlement_code"] for x in d["entitlements"])
    assert "SAM-10" in codes and "SAM-15" in codes and "SAM-19" in codes
    assert all((x["entitled_units"] - x["active_90d_units"]) > 0 and x["utilization_pct"] < 75.0 for x in d["entitlements"])
    assert "SAM-01" not in codes
    d = _get(client, contract_id=6161)
    assert [x["entitlement_code"] for x in d["entitlements"]] == ["SAM-16"]
    d = _get(client, license_metric="bogus", status="bogus")
    assert d["summary"]["total_entitlements"] == 19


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
        assert body.startswith("# Executive Software Asset Management")
        for h in ("## Summary", "## By License Metric", "## Entitlements", "## Findings", "## Remediation Checklist", "## References"):
            assert h in body
        assert "SAM-02" in body and "overdeployed_vendor_audit_notice" in body
        assert "ISO/IEC 19770-1" in body and "OMB M-16-12" in body
        assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "status": "PASS"})
    assert "overdeployed_vendor_audit_notice" not in r.text


def test_table_created_on_first_request(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_sam_license_entitlements")
    d = _get(TestClient(fastapi_app))
    assert d["summary"]["total_entitlements"] == 0
    assert d["summary"]["overall_sam_score"] == 100.0
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_sam_license_entitlements)").fetchall()}
    for col in ("id", "org_id", "contract_id", "entitlement_code", "vendor_name", "product_suite", "business_unit",
                "contract_ref", "license_metric", "entitled_units", "deployed_units", "active_90d_units",
                "unit_annual_cost_usd", "trueup_penalty_multiplier", "ea_renewal_date", "vendor_audit_notice",
                "copyleft_risk_flag", "federal_esi_compliant", "sbom_license_verified", "sam_owner", "notes", "updated_ts"):
        assert col in cols, col


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v590", ROOT / "scripts" / "seed_full_demo.py")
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
        mod.seed_590_sam_license_trueup_demo(s, 1, {})
    s.db.commit()
    s.db.row_factory = sqlite3.Row
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_sam_license_entitlements ORDER BY entitlement_code").fetchall()]
    s.db.close()
    return td, rows


def test_demo_seed_idempotent_and_scrubbed(monkeypatch):
    _auth(monkeypatch)
    mod = _load_seed()
    main_src = inspect.getsource(mod.main)
    assert "seed_590_sam_license_trueup_demo(s, org, A)" in main_src
    assert main_src.index("seed_560_ma_novation_legal_hold_demo(s, org, A)") < main_src.index("seed_590_sam_license_trueup_demo(s, org, A)")
    src = inspect.getsource(mod.seed_590_sam_license_trueup_demo)
    assert BANNED not in src.lower()
    td, rows = _seed_demo_db(mod, runs=2)
    with td:
        assert len(rows) == 6
        assert {r["license_metric"] for r in rows} <= set(kcontracts.SAM_LICENSE_METRICS)
        vendors = {r["vendor_name"] for r in rows}
        assert vendors == {"Apex Database Systems", "HyperCore Virtualization", "CollabSuite Enterprise",
                           "DevTrack Agile Platform", "OpenMesh Runtime Components", "Federal ERP Cloud"}
        for r in rows:
            assert BANNED not in " ".join(str(x) for x in r.values()).lower()

    with conn() as c:
        _reset(c)
    td, rows = _seed_demo_db(mod)
    with td:
        pass
    with conn() as c:
        for row in rows:
            row.pop("id")
            cols = list(row)
            c.execute("INSERT INTO k_sam_license_entitlements(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(row[k] for k in cols))
    d = _get(TestClient(fastapi_app))
    m = {x["entitlement_code"]: x for x in d["entitlements"]}
    assert m["SAM-DB-APEX-01"]["risk_grade"] == "FAIL"
    assert m["SAM-DB-APEX-01"]["trueup_exposure_usd"] >= 250000.0
    assert _codes(d, "SAM-DB-APEX-01")["overdeployed_vendor_audit_notice"] == "CRITICAL"
    assert m["SAM-VIRT-HYPER-02"]["risk_grade"] == "FAIL"
    assert m["SAM-VIRT-HYPER-02"]["days_to_renewal"] == 35
    assert "ea_renewal_expired_or_within_60d" in _codes(d, "SAM-VIRT-HYPER-02")
    assert m["SAM-COLLAB-SUITE-03"]["risk_grade"] == "WARN"
    assert m["SAM-COLLAB-SUITE-03"]["utilization_pct"] == 48.0
    assert m["SAM-COLLAB-SUITE-03"]["reclaimable_savings_usd"] == 234000.0
    assert m["SAM-OSS-OPENMESH-04"]["risk_grade"] == "FAIL"
    assert _codes(d, "SAM-OSS-OPENMESH-04") == {"copyleft_risk_unapproved": "CRITICAL", "sbom_license_not_verified": "HIGH"}
    assert m["SAM-DEV-DEVTRACK-05"]["risk_grade"] == "PASS"
    assert m["SAM-ERP-FED-06"]["risk_grade"] == "PASS"


def test_registered_in_apispec_and_sources_scrubbed():
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert key in apispec.SINGLE_OBJECTS
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index("SAM_LICENSE_ENTITLEMENT_SCHEMA = "):]
    assert BANNED not in txt.lower()
    assert BANNED not in (ROOT / "tests/test_v590_sam_license_trueup_audit.py").read_text().lower()
