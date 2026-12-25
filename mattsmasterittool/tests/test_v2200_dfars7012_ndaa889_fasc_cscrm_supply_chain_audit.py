"""Tests for v22.00 Enterprise Defense & Federal Supply-Chain Risk Management (DFARS 252.204-7012 / NDAA Section 889 / FASC Exclusion Orders / NIST SP 800-161 Rev. 1 C-SCRM) Subtier-Vendor & Hardware-Provenance Auditor."""
import datetime as dt
import importlib.util
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2200_cscrm_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/dfars7012-ndaa889-fasc-cscrm-supply-chain-audit"
TABLE = "k_cscrm_dfars7012_ndaa889_vendors"
BANNED = "c" + "ov"
MARKER = "# ---------------- v22.00 enterprise defense and federal supply-chain"
COLUMNS = (
    "id", "org_id", "supplier_code", "supplier_name", "uei_code", "supply_tier", "handles_cui_cdi",
    "dfars_7012_flowdown_signed", "dibnet_72h_reporting_ready", "ndaa_889_prohibited_tech_free",
    "fasc_exclusion_screened_clean", "sam_debarment_clean", "foci_foreign_ownership_flag",
    "foci_mitigation_approved", "hardware_provenance_bom_verified", "taa_country_of_origin_compliant",
    "subtier_flowdown_audited", "last_screening_date", "annual_contract_spend_usd", "notes", "created_at",
)
SUMMARY_KEYS = (
    "total_suppliers", "critical_findings", "high_findings", "medium_findings", "compliant_suppliers",
    "ndaa_889_violations", "fasc_or_sam_exclusions", "missing_dfars7012_cui_flowdown",
    "unmitigated_foci_suppliers", "taa_or_provenance_gaps", "stale_screenings",
    "total_at_risk_spend_usd", "cscrm_readiness_score_pct", "overall_status",
)
FRAMEWORK_REFS = [
    "DFARS 252.204-7012 (Safeguarding CDI & 72h Cyber Incident Reporting)",
    "NDAA Section 889 (Prohibited Telecom & Video Equipment)",
    "FASC Exclusion & Removal Orders (41 U.S.C. 1323)",
    "NIST SP 800-161 Rev. 1 (C-SCRM)",
    "Trade Agreements Act (TAA) & FAR 52.225-5",
]
SEED_CODES = ["SCM-01", "SCM-02", "SCM-03", "SCM-04", "SCM-05", "SCM-06"]
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = (
    "INSERT INTO k_cscrm_dfars7012_ndaa889_vendors(" + ", ".join(INSERT_COLS) + ") VALUES("
    + ",".join("?" for _ in INSERT_COLS) + ")"
)


def _auth(monkeypatch, org=1):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": org, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _ago(n):
    return (dt.date.today() - dt.timedelta(days=n)).isoformat()


def _reset(c):
    kcontracts.ensure_cscrm_dfars7012_ndaa889_vendors_table()
    c.execute("DELETE FROM k_cscrm_dfars7012_ndaa889_vendors")


def _sup(c, code, **kw):
    row = dict(
        org_id=1, supplier_code=code, supplier_name="Generic Supplier " + code, uei_code="DEMOUEI" + code,
        supply_tier="tier1_prime_sub", handles_cui_cdi=1, dfars_7012_flowdown_signed=1,
        dibnet_72h_reporting_ready=1, ndaa_889_prohibited_tech_free=1, fasc_exclusion_screened_clean=1,
        sam_debarment_clean=1, foci_foreign_ownership_flag=0, foci_mitigation_approved=0,
        hardware_provenance_bom_verified=1, taa_country_of_origin_compliant=1, subtier_flowdown_audited=1,
        last_screening_date=_ago(30), annual_contract_spend_usd=1000.0, notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["suppliers"] if p["supplier_code"] == code)


def _rules(p):
    return {f["rule_id"] for f in p["findings"]}


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2200_cscrm", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows(runs=2):
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    for _ in range(runs):
        mod.seed_2200_cscrm_dfars7012_ndaa889_vendors_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_cscrm_dfars7012_ndaa889_vendors ORDER BY supplier_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            c.execute(INSERT_SQL, tuple(r[k] for k in INSERT_COLS))
    return mod, rows, td


def test_empty_org_baseline(monkeypatch):
    assert TestClient(fastapi_app).get(URL).status_code in (401, 403)
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_cscrm_dfars7012_ndaa889_vendors_table()
        c.execute("DROP TABLE IF EXISTS k_cscrm_dfars7012_ndaa889_vendors")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_suppliers"] == 0 and s["overall_status"] == "pass"
    assert s["cscrm_readiness_score_pct"] == 0.0 and s["total_at_risk_spend_usd"] == 0.0
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k not in ("overall_status", "cscrm_readiness_score_pct", "total_at_risk_spend_usd"))
    assert d["suppliers"] == [] and d["findings"] == []
    assert d["framework_refs"] == FRAMEWORK_REFS
    with conn() as c:
        cols = tuple(r[1] for r in c.execute("PRAGMA table_info(k_cscrm_dfars7012_ndaa889_vendors)").fetchall())
    assert cols == COLUMNS
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\ndef ")]
    assert "ensure_cscrm_dfars7012_ndaa889_vendors_table()" in mig
    block = src[src.index(MARKER):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block
    assert "WHERE org_id = ?" in block
    assert "date.today()" in block and "utcnow" not in block


def test_compliant_cui_tier1_supplier(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _sup(c, "OK-T1", annual_contract_spend_usd=500000.0)
        _sup(c, "OK-OEM", supply_tier="hardware_oem", handles_cui_cdi=0, last_screening_date=_ago(180),
             annual_contract_spend_usd=250000.0)
        _sup(c, "OK-FOCI-MIT", foci_foreign_ownership_flag=1, foci_mitigation_approved=1)
    d = _get(TestClient(fastapi_app))
    s = d["summary"]
    assert s["total_suppliers"] == 3 and s["compliant_suppliers"] == 3
    assert s["critical_findings"] == 0 and s["high_findings"] == 0 and s["medium_findings"] == 0
    assert s["overall_status"] == "pass" and d["findings"] == []
    assert s["cscrm_readiness_score_pct"] == 100.0 and s["total_at_risk_spend_usd"] == 0.0
    for code in ("OK-T1", "OK-OEM", "OK-FOCI-MIT"):
        p = _one(d, code)
        assert p["status"] == "pass" and p["severity"] == "none" and p["findings"] == []
        assert p["is_at_risk"] is False
    assert _one(d, "OK-OEM")["screening_age_days"] == 180
    assert _one(d, "OK-OEM")["stale_screening"] is False


def test_ndaa_889_and_fasc_sam_critical_findings(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _sup(c, "NDAA", ndaa_889_prohibited_tech_free=0, handles_cui_cdi=0)
        _sup(c, "FASC", fasc_exclusion_screened_clean=0, handles_cui_cdi=0)
        _sup(c, "SAM", sam_debarment_clean=0, handles_cui_cdi=0)
    d = _get(TestClient(fastapi_app))
    for code, rule in (("NDAA", "SCRM-CRIT-NDAA889"), ("FASC", "SCRM-CRIT-FASC-EXCLUSION"),
                       ("SAM", "SCRM-CRIT-SAM-DEBARMENT")):
        p = _one(d, code)
        assert p["status"] == "fail" and p["severity"] == "critical", code
        assert _rules(p) == {rule}, code
        assert p["is_at_risk"] is True
    s = d["summary"]
    assert s["ndaa_889_violations"] == 1 and s["fasc_or_sam_exclusions"] == 2
    assert s["critical_findings"] == 3 and s["compliant_suppliers"] == 0
    assert s["overall_status"] == "fail"


def test_cui_missing_dfars7012_flowdown_critical(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _sup(c, "CUI-NOFLOW", handles_cui_cdi=1, dfars_7012_flowdown_signed=0)
        _sup(c, "NOCUI-NOFLOW", handles_cui_cdi=0, dfars_7012_flowdown_signed=0)
    d = _get(TestClient(fastapi_app))
    p = _one(d, "CUI-NOFLOW")
    assert p["status"] == "fail" and p["severity"] == "critical"
    assert "SCRM-CRIT-DFARS7012-FLOWDOWN" in _rules(p)
    ok = _one(d, "NOCUI-NOFLOW")
    assert ok["status"] == "pass" and "SCRM-CRIT-DFARS7012-FLOWDOWN" not in _rules(ok)
    s = d["summary"]
    assert s["missing_dfars7012_cui_flowdown"] == 1 and s["critical_findings"] == 1
    assert s["compliant_suppliers"] == 1 and s["overall_status"] == "fail"


def test_unmitigated_foci_and_taa_provenance_high(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _sup(c, "FOCI", handles_cui_cdi=0, foci_foreign_ownership_flag=1, foci_mitigation_approved=0)
        _sup(c, "TAA", handles_cui_cdi=0, taa_country_of_origin_compliant=0)
        _sup(c, "PROV-T2", handles_cui_cdi=0, supply_tier="tier2_component", hardware_provenance_bom_verified=0)
        _sup(c, "PROV-SAAS", handles_cui_cdi=0, supply_tier="cloud_saas_isp", hardware_provenance_bom_verified=0)
        _sup(c, "DIBNET", handles_cui_cdi=1, dibnet_72h_reporting_ready=0)
    d = _get(TestClient(fastapi_app))
    for code, rule in (("FOCI", "SCRM-HIGH-FOCI-UNMITIGATED"), ("TAA", "SCRM-HIGH-TAA-ORIGIN"),
                       ("PROV-T2", "SCRM-HIGH-HW-PROVENANCE"), ("DIBNET", "SCRM-HIGH-DIBNET-72H")):
        p = _one(d, code)
        assert p["severity"] == "high" and p["status"] == "warn", code
        assert _rules(p) == {rule}, code
    saas = _one(d, "PROV-SAAS")
    assert saas["status"] == "pass" and saas["findings"] == []
    s = d["summary"]
    assert s["high_findings"] == 4 and s["critical_findings"] == 0
    assert s["unmitigated_foci_suppliers"] == 1 and s["taa_or_provenance_gaps"] == 2
    assert s["compliant_suppliers"] == 1 and s["overall_status"] == "warn"


def test_stale_screening_subtier_and_uei_medium_warnings(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _sup(c, "STALE", last_screening_date=_ago(181))
        _sup(c, "NODATE", last_screening_date="")
        _sup(c, "SUBTIER", subtier_flowdown_audited=0)
        _sup(c, "NOUEI", uei_code="")
        _sup(c, "EDGE-180", last_screening_date=_ago(180))
    d = _get(TestClient(fastapi_app))
    for code, rule in (("STALE", "SCRM-MED-STALE-SCREENING"), ("NODATE", "SCRM-MED-STALE-SCREENING"),
                       ("SUBTIER", "SCRM-MED-SUBTIER-FLOWDOWN"), ("NOUEI", "SCRM-MED-UEI-MISSING")):
        p = _one(d, code)
        assert p["severity"] == "medium" and p["status"] == "warn", code
        assert _rules(p) == {rule}, code
    assert _one(d, "STALE")["screening_age_days"] == 181
    edge = _one(d, "EDGE-180")
    assert edge["status"] == "pass" and edge["findings"] == []
    s = d["summary"]
    assert s["medium_findings"] == 4 and s["critical_findings"] == 0 and s["high_findings"] == 0
    assert s["stale_screenings"] == 2 and s["compliant_suppliers"] == 1
    assert s["overall_status"] == "warn"


def test_total_at_risk_spend_rollup(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _sup(c, "CLEAN", annual_contract_spend_usd=100000.0)
        _sup(c, "CRIT", ndaa_889_prohibited_tech_free=0, annual_contract_spend_usd=20000.50)
        _sup(c, "HIGH", taa_country_of_origin_compliant=0, annual_contract_spend_usd=3000.25)
        _sup(c, "MED", subtier_flowdown_audited=0, annual_contract_spend_usd=400.25)
    d = _get(TestClient(fastapi_app))
    s = d["summary"]
    assert s["total_at_risk_spend_usd"] == 23401.0
    assert _one(d, "CLEAN")["is_at_risk"] is False
    assert all(_one(d, c)["is_at_risk"] is True for c in ("CRIT", "HIGH", "MED"))
    assert s["compliant_suppliers"] == 1 and s["cscrm_readiness_score_pct"] == 25.0
    assert s["overall_status"] == "fail"


def test_strict_org_id_multi_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _sup(c, "ORG1")
        _sup(c, "ORG2-A", org_id=2, ndaa_889_prohibited_tech_free=0)
        _sup(c, "ORG2-B", org_id=2, subtier_flowdown_audited=0)
    _auth(monkeypatch, org=1)
    d1 = _get(TestClient(fastapi_app))
    assert [p["supplier_code"] for p in d1["suppliers"]] == ["ORG1"]
    assert d1["summary"]["overall_status"] == "pass" and d1["org_id"] == 1
    _auth(monkeypatch, org=2)
    d2 = _get(TestClient(fastapi_app))
    assert [p["supplier_code"] for p in d2["suppliers"]] == ["ORG2-A", "ORG2-B"]
    assert all(p["org_id"] == 2 for p in d2["suppliers"])
    assert all(f["supplier_code"].startswith("ORG2") for f in d2["findings"])
    assert d2["summary"]["overall_status"] == "fail"
    _auth(monkeypatch, org=3)
    d3 = _get(TestClient(fastapi_app))
    assert d3["suppliers"] == [] and d3["summary"]["total_suppliers"] == 0
    assert kcontracts.build_dfars7012_ndaa889_fasc_cscrm_supply_chain_audit(org_id=None)["suppliers"] == []
    assert kcontracts.build_dfars7012_ndaa889_fasc_cscrm_supply_chain_audit(org_id="2")["summary"]["total_suppliers"] == 2


def test_demo_seeder_idempotent_and_findings_mix(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows(runs=2)
    try:
        assert [r["supplier_code"] for r in rows] == SEED_CODES
        main_src = (ROOT / "scripts/seed_full_demo.py").read_text()
        assert "seed_2200_cscrm_dfars7012_ndaa889_vendors_demo(s, org, A)" in main_src
    finally:
        td.cleanup()
    d = _get(TestClient(fastapi_app))
    s1 = _one(d, "SCM-01")
    assert s1["status"] == "pass" and s1["handles_cui_cdi"] == 1 and s1["supply_tier"] == "tier1_prime_sub"
    s2 = _one(d, "SCM-02")
    assert s2["status"] == "pass" and s2["supply_tier"] == "hardware_oem"
    s3 = _one(d, "SCM-03")
    assert s3["status"] == "fail" and _rules(s3) == {"SCRM-CRIT-NDAA889", "SCRM-CRIT-FASC-EXCLUSION"}
    s4 = _one(d, "SCM-04")
    assert s4["status"] == "fail" and _rules(s4) == {"SCRM-CRIT-DFARS7012-FLOWDOWN"}
    s5 = _one(d, "SCM-05")
    assert s5["severity"] == "high" and _rules(s5) == {"SCRM-HIGH-FOCI-UNMITIGATED", "SCRM-HIGH-TAA-ORIGIN"}
    s6 = _one(d, "SCM-06")
    assert s6["severity"] == "medium" and _rules(s6) == {"SCRM-MED-STALE-SCREENING", "SCRM-MED-SUBTIER-FLOWDOWN"}
    assert s6["screening_age_days"] == 215
    s = d["summary"]
    assert s["total_suppliers"] == 6 and s["compliant_suppliers"] == 2
    assert s["critical_findings"] == 3 and s["high_findings"] == 2 and s["medium_findings"] == 2
    assert s["ndaa_889_violations"] == 1 and s["fasc_or_sam_exclusions"] == 1
    assert s["missing_dfars7012_cui_flowdown"] == 1 and s["unmitigated_foci_suppliers"] == 1
    assert s["taa_or_provenance_gaps"] == 1 and s["stale_screenings"] == 1
    assert s["total_at_risk_spend_usd"] == 1485000.0
    assert s["cscrm_readiness_score_pct"] == 33.33
    assert s["overall_status"] == "fail"
    for f in d["findings"]:
        assert set(f) == {"supplier_code", "rule_id", "severity", "message", "regulation_ref"}
        assert f["regulation_ref"] in FRAMEWORK_REFS


def test_apispec_and_openapi_registration(monkeypatch):
    _auth(monkeypatch)
    d = _get(TestClient(fastapi_app))
    assert d["framework_refs"] == FRAMEWORK_REFS
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert apispec.PUBLIC[key]["kind"] == "object"
    assert key in apispec.SINGLE_OBJECTS
    assert key in apispec._EXTRA_TREES
    spec_src = (ROOT / "app/p4/apispec.py").read_text()
    assert spec_src.count("SINGLE_OBJECTS = ") == 1
    assert "dfars7012-ndaa889-fasc-cscrm-supply-chain-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "dfars7012-ndaa889-fasc-cscrm-supply-chain-audit" in (ROOT / "docs/api/README.md").read_text()
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index(MARKER):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_2200_cscrm_dfars7012_ndaa889_vendors_demo"):seed_src.index("\ndef main(argv=None):")]
    spec_lines = "\n".join(l for l in spec_src.splitlines()
                            if "contracts/dfars7012-ndaa889-fasc-cscrm-supply-chain-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = Path(__file__).read_text()
    for blob in (txt, seed_src, spec_lines, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
