"""Tests for v20.30 Enterprise HIPAA Security Rule / HITECH ePHI Safeguards, BAA Currency, FIPS Encryption, 6-Year Immutable Audit Logs, Minimum-Necessary RBAC & 60-Day Breach-Notification Readiness Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2030_hipaa_ephi_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/hipaa-hitech-ephi-baa-breach-audit"
TABLE = "k_hipaa_ephi_systems"
BANNED = "c" + "ov"
MARKER = "# ---------------- v20.30 enterprise HIPAA Security Rule"
COLUMNS = (
    "id", "org_id", "system_code", "system_name", "entity_role", "business_unit", "regime",
    "ephi_patient_records_k", "baa_executed_current", "ephi_encryption_at_rest_fips", "ephi_tls_in_transit_enforced",
    "audit_logs_immutable_6yr", "min_necessary_rbac_pct", "breach_60d_notify_playbook_tested", "open_ocr_risk_findings",
    "last_sra_assessment_date", "owner_team", "notes", "created_at", "updated_at",
)
SUMMARY_KEYS = (
    "total_systems", "total_ephi_patient_records_k", "pass_count", "warn_count", "fail_count", "baa_missing_count",
    "encryption_at_rest_missing_count", "tls_in_transit_missing_count", "audit_6yr_missing_count",
    "breach_playbook_untested_count", "systems_with_ocr_findings", "total_open_ocr_risk_findings",
    "avg_min_necessary_rbac_pct", "overall_status", "compliance_crosswalk",
)
CROSSWALK = [
    "HIPAA-164.308(a)(1)-SRA", "HIPAA-164.308(b)-BAA", "HIPAA-164.312(a)-ENCR", "HIPAA-164.312(b)-AUDIT",
    "HIPAA-164.312(e)-TLS", "HITECH-164.404-BREACH60D", "HITRUST-CSF-V11", "NIST-SP-800-66R2",
]
SEED_CODES = ["HIP-01", "HIP-02", "HIP-03", "HIP-04", "HIP-05", "HIP-06"]
ROLES = {"clinical_ehr", "health_plan_claims", "clearinghouse_edi", "business_associate_saas", "medical_imaging_pacs"}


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
    kcontracts.ensure_hipaa_ephi_systems_table()
    c.execute("DELETE FROM k_hipaa_ephi_systems")


def _sys(c, code, name="Generic ePHI System", **kw):
    row = dict(
        org_id=1, system_code=code, system_name=name, entity_role="clinical_ehr", business_unit="Clinical Operations",
        regime="hipaa_security_rule", ephi_patient_records_k=100, baa_executed_current=1,
        ephi_encryption_at_rest_fips=1, ephi_tls_in_transit_enforced=1, audit_logs_immutable_6yr=1,
        min_necessary_rbac_pct=99.0, breach_60d_notify_playbook_tested=1, open_ocr_risk_findings=0,
        last_sra_assessment_date=_ago(10), owner_team="Privacy Office", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_hipaa_ephi_systems(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(z for z in d["systems"] if z["system_code"] == code)


def _codes(d):
    return [x["system_code"] for x in d["systems"]]


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2030_hipaa", ROOT / "scripts" / "seed_full_demo.py")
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
        mod.seed_2030_hipaa_ephi_systems_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_hipaa_ephi_systems ORDER BY system_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_hipaa_ephi_systems(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td


def test_auth_scope_and_schema_in_migrate(monkeypatch):
    assert TestClient(fastapi_app).get(URL).status_code in (401, 403)
    seen = _auth(monkeypatch)
    _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "ensure_hipaa_ephi_systems_table()" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.HIPAA_EPHI_SYSTEMS_SCHEMA)
    scratch.executescript(kcontracts.HIPAA_EPHI_SYSTEMS_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_hipaa_ephi_systems)").fetchall()]
    scratch.execute("INSERT INTO k_hipaa_ephi_systems(org_id, system_code, system_name, entity_role, business_unit, regime) VALUES(1, 'U-1', 'Unique One', 'clinical_ehr', 'Clinical', 'hipaa_security_rule')")
    scratch.execute("INSERT INTO k_hipaa_ephi_systems(org_id, system_code, system_name, entity_role, business_unit, regime) VALUES(2, 'U-1', 'Other Org', 'clinical_ehr', 'Clinical', 'hipaa_security_rule')")
    try:
        scratch.execute("INSERT INTO k_hipaa_ephi_systems(org_id, system_code, system_name, entity_role, business_unit, regime) VALUES(1, 'U-1', 'Unique Two', 'clinical_ehr', 'Clinical', 'hipaa_security_rule')")
        dup = False
    except sqlite3.IntegrityError:
        dup = True
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    block = src[src.index(MARKER):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block and 'f"ALTER' not in block
    assert 'authenticate(request, "compliance:read")' in block
    assert "date.today()" in block and "utcnow" not in block


def test_empty_org_zero_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_hipaa_ephi_systems_table()
        c.execute("DROP TABLE IF EXISTS k_hipaa_ephi_systems")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_systems"] == 0 and s["overall_status"] == "pass"
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k not in ("overall_status", "compliance_crosswalk"))
    assert s["compliance_crosswalk"] == CROSSWALK
    assert d["systems"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_hipaa_ephi_systems)").fetchall()}
    assert cols == set(COLUMNS)
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "No findings." in r.text and "Systems audited: 0" in r.text


def test_seeded_demo_idempotent_and_verdicts(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows(runs=3)
    with td:
        assert [r["system_code"] for r in rows] == SEED_CODES
        assert {r["entity_role"] for r in rows} == ROLES
        main_src = inspect.getsource(mod.main)
        assert "seed_2030_hipaa_ephi_systems_demo(s, org, A)" in main_src
        assert main_src.index("seed_2010_fedramp_conmon_packages_demo(s, org, A)") < main_src.index("seed_2030_hipaa_ephi_systems_demo(s, org, A)")
    d = _get(TestClient(fastapi_app))
    m = {x["system_code"]: x for x in d["systems"]}
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_systems"] == 6
    assert s["total_ephi_patient_records_k"] == sum(r["ephi_patient_records_k"] for r in rows)
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["HIP-01"]["status"] == "fail" and m["HIP-01"]["entity_role"] == "business_associate_saas"
    assert m["HIP-02"]["status"] == "fail" and m["HIP-02"]["entity_role"] == "medical_imaging_pacs"
    assert m["HIP-03"]["status"] == "warn" and m["HIP-03"]["entity_role"] == "health_plan_claims"
    assert m["HIP-04"]["status"] == "warn" and m["HIP-04"]["entity_role"] == "clearinghouse_edi"
    assert m["HIP-05"]["status"] == "pass" and m["HIP-05"]["entity_role"] == "clinical_ehr"
    assert m["HIP-06"]["status"] == "pass"
    assert s["overall_status"] == "fail"
    assert "baa_missing_or_expired" in m["HIP-01"]["gaps"]
    assert "open_ocr_risk_findings_present" in m["HIP-01"]["gaps"]
    assert "breach_60d_notify_playbook_untested" in m["HIP-01"]["gaps"]
    assert "ephi_fips_encryption_at_rest_missing" in m["HIP-02"]["gaps"]
    assert "audit_logs_6yr_retention_missing" in m["HIP-02"]["gaps"]
    assert "annual_sra_overdue" in m["HIP-02"]["gaps"]
    assert m["HIP-02"]["sra_age_days"] == 410
    assert m["HIP-03"]["gaps"] == ["min_necessary_rbac_partial"]
    assert m["HIP-03"]["min_necessary_rbac_pct"] == 91.0
    assert m["HIP-04"]["gaps"] == ["annual_sra_expiring"]
    assert m["HIP-04"]["sra_age_days"] == 345
    assert m["HIP-05"]["gaps"] == [] and m["HIP-06"]["gaps"] == []
    assert m["HIP-06"]["min_necessary_rbac_pct"] == 95.0 and m["HIP-06"]["sra_age_days"] == 330
    assert s["baa_missing_count"] == 1 and s["encryption_at_rest_missing_count"] == 1
    assert s["tls_in_transit_missing_count"] == 0 and s["audit_6yr_missing_count"] == 1
    assert s["breach_playbook_untested_count"] == 1
    assert s["systems_with_ocr_findings"] == 1 and s["total_open_ocr_risk_findings"] == 3
    exp = round(sum(r["min_necessary_rbac_pct"] for r in rows) / 6, 1)
    assert s["avg_min_necessary_rbac_pct"] == exp
    assert d["as_of_date"] == dt.date.today().isoformat()

    mod2 = _load_seed()
    with tempfile.TemporaryDirectory() as t2:
        db = os.path.join(t2, "demo.db")
        sqlite3.connect(db).close()
        sd = mod2.Seeder(db)
        mod2.seed_2030_hipaa_ephi_systems_demo(sd, 1, {})
        first = [tuple(r) for r in sd.db.execute("SELECT * FROM k_hipaa_ephi_systems ORDER BY system_code").fetchall()]
        mod2.seed_2030_hipaa_ephi_systems_demo(sd, 1, {})
        mod2.seed_2030_hipaa_ephi_systems_demo(sd, 1, {})
        again = [tuple(r) for r in sd.db.execute("SELECT * FROM k_hipaa_ephi_systems ORDER BY system_code").fetchall()]
        sd.db.close()
    assert len(first) == 6 and first == again


def test_all_seven_filters(monkeypatch):
    seen = _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    client = TestClient(fastapi_app)
    assert _codes(_get(client, entity_role="business_associate_saas")) == ["HIP-01", "HIP-06"]
    assert _codes(_get(client, entity_role="MEDICAL_IMAGING_PACS")) == ["HIP-02"]
    assert _codes(_get(client, entity_role="health_plan_claims")) == ["HIP-03"]
    assert _codes(_get(client, entity_role="clearinghouse_edi")) == ["HIP-04"]
    assert _codes(_get(client, entity_role="clinical_ehr")) == ["HIP-05"]
    assert _codes(_get(client, business_unit="Research Operations")) == ["HIP-06"]
    assert _codes(_get(client, business_unit="radiology")) == ["HIP-02"]
    assert _codes(_get(client, regime="hitech_omnibus")) == ["HIP-01"]
    assert _codes(_get(client, regime="HIPAA_SECURITY_RULE")) == ["HIP-02", "HIP-03", "HIP-05"]
    assert _codes(_get(client, regime="hitrust_csf_r2")) == ["HIP-04"]
    assert _codes(_get(client, regime="fda_21cfr11_ephi")) == ["HIP-06"]
    assert _codes(_get(client, status="fail")) == ["HIP-01", "HIP-02"]
    assert _codes(_get(client, status="warn")) == ["HIP-03", "HIP-04"]
    assert _codes(_get(client, status="pass")) == ["HIP-05", "HIP-06"]
    for v in ("1", "true", "yes"):
        d = _get(client, baa_current_only=v)
        assert _codes(d) == ["HIP-02", "HIP-03", "HIP-04", "HIP-05", "HIP-06"], v
        assert d["filters"]["baa_current_only"] is True
    for v in ("1", "true", "yes"):
        d = _get(client, ocr_findings_only=v)
        assert _codes(d) == ["HIP-01"], v
        assert d["filters"]["ocr_findings_only"] is True
    d = _get(client, entity_role="bogus", regime="bogus", status="bogus", baa_current_only="0", ocr_findings_only="no")
    assert d["summary"]["total_systems"] == 6
    assert d["filters"]["entity_role"] is None and d["filters"]["baa_current_only"] is None
    d = _get(client, status="pass", entity_role="clinical_ehr")
    assert _codes(d) == ["HIP-05"]
    r = client.get(URL, params={"format": "md", "status": "pass"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/markdown")
    assert "HIP-05" in r.text and "HIP-06" in r.text and "HIP-01" not in r.text
    r = client.get(URL, params={"format": "json"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/json")
    assert seen and seen[-1] == "compliance:read"


def test_exact_boundary_conditions(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _sys(c, "B-EXACT", min_necessary_rbac_pct=95.0, last_sra_assessment_date=_ago(330))
        _sys(c, "B-RBAC951", min_necessary_rbac_pct=95.1)
        _sys(c, "B-RBAC949", min_necessary_rbac_pct=94.9)
        _sys(c, "B-RBAC85", min_necessary_rbac_pct=85.0)
        _sys(c, "B-RBAC849", min_necessary_rbac_pct=84.9)
        _sys(c, "B-AGE331", last_sra_assessment_date=_ago(331))
        _sys(c, "B-AGE365", last_sra_assessment_date=_ago(365))
        _sys(c, "B-AGE366", last_sra_assessment_date=_ago(366))
        _sys(c, "B-NODATE", last_sra_assessment_date=None)
        _sys(c, "B-BADDATE", last_sra_assessment_date="not-a-date")
    d = _get(TestClient(fastapi_app))
    x = _one(d, "B-EXACT")
    assert x["status"] == "pass" and x["gaps"] == [] and x["sra_age_days"] == 330
    assert _one(d, "B-RBAC951")["status"] == "pass" and _one(d, "B-RBAC951")["gaps"] == []
    assert _one(d, "B-RBAC949")["status"] == "warn" and _one(d, "B-RBAC949")["gaps"] == ["min_necessary_rbac_partial"]
    assert _one(d, "B-RBAC85")["status"] == "warn" and _one(d, "B-RBAC85")["gaps"] == ["min_necessary_rbac_partial"]
    assert _one(d, "B-RBAC849")["status"] == "fail" and "min_necessary_rbac_critical" in _one(d, "B-RBAC849")["gaps"]
    assert _one(d, "B-AGE331")["status"] == "warn" and _one(d, "B-AGE331")["gaps"] == ["annual_sra_expiring"]
    assert _one(d, "B-AGE365")["status"] == "warn" and _one(d, "B-AGE365")["sra_age_days"] == 365
    assert _one(d, "B-AGE365")["gaps"] == ["annual_sra_expiring"]
    assert _one(d, "B-AGE366")["status"] == "fail" and "annual_sra_overdue" in _one(d, "B-AGE366")["gaps"]
    assert _one(d, "B-NODATE")["status"] == "fail" and _one(d, "B-NODATE")["sra_age_days"] is None
    assert "annual_sra_overdue" in _one(d, "B-NODATE")["gaps"]
    assert _one(d, "B-BADDATE")["status"] == "fail" and _one(d, "B-BADDATE")["sra_age_days"] is None


def test_gap_flags_for_hipaa_failures(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _sys(c, "G-OK")
        _sys(c, "G-BAA", baa_executed_current=0)
        _sys(c, "G-ENC", ephi_encryption_at_rest_fips=0)
        _sys(c, "G-TLS", ephi_tls_in_transit_enforced=0)
        _sys(c, "G-AUD", audit_logs_immutable_6yr=0)
        _sys(c, "G-BREACH", breach_60d_notify_playbook_tested=0)
        _sys(c, "G-OCR", open_ocr_risk_findings=2)
        _sys(c, "G-RBAC", min_necessary_rbac_pct=50.0)
        _sys(c, "G-SRA", last_sra_assessment_date=_ago(400))
        _sys(c, "G-MIXED", baa_executed_current=0, min_necessary_rbac_pct=90.0, last_sra_assessment_date=_ago(340))
    d = _get(TestClient(fastapi_app))
    assert _one(d, "G-OK")["status"] == "pass" and _one(d, "G-OK")["gaps"] == []
    for code, gap in (("G-BAA", "baa_missing_or_expired"), ("G-ENC", "ephi_fips_encryption_at_rest_missing"),
                      ("G-TLS", "ephi_tls_in_transit_missing"), ("G-AUD", "audit_logs_6yr_retention_missing"),
                      ("G-BREACH", "breach_60d_notify_playbook_untested"), ("G-OCR", "open_ocr_risk_findings_present"),
                      ("G-RBAC", "min_necessary_rbac_critical"), ("G-SRA", "annual_sra_overdue")):
        x = _one(d, code)
        assert x["status"] == "fail" and gap in x["gaps"], code
    mixed = _one(d, "G-MIXED")
    assert mixed["status"] == "fail"
    assert "baa_missing_or_expired" in mixed["gaps"]
    assert "min_necessary_rbac_partial" in mixed["gaps"]
    assert "annual_sra_expiring" in mixed["gaps"]
    s = d["summary"]
    assert s["baa_missing_count"] == 2 and s["encryption_at_rest_missing_count"] == 1
    assert s["tls_in_transit_missing_count"] == 1 and s["audit_6yr_missing_count"] == 1
    assert s["breach_playbook_untested_count"] == 1
    assert s["systems_with_ocr_findings"] == 1 and s["total_open_ocr_risk_findings"] == 2
    assert s["overall_status"] == "fail"
    client = TestClient(fastapi_app)
    assert "G-BAA" not in _codes(_get(client, baa_current_only="1"))
    assert "G-OK" in _codes(_get(client, baa_current_only="yes"))
    assert _codes(_get(client, ocr_findings_only="true")) == ["G-OCR"]


def test_warn_only_overall_status(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _sys(c, "W-01", min_necessary_rbac_pct=91.0)
        _sys(c, "W-02")
    d = _get(TestClient(fastapi_app))
    assert d["summary"]["overall_status"] == "warn"
    assert (d["summary"]["fail_count"], d["summary"]["warn_count"], d["summary"]["pass_count"]) == (0, 1, 1)


def test_multi_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _sys(c, "A-01", org_id=1)
        _sys(c, "A-02", org_id=1, open_ocr_risk_findings=1)
        _sys(c, "B-01", org_id=2, baa_executed_current=0)
        _sys(c, "B-02", org_id=2)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert _codes(d) == ["B-01", "B-02"]
    assert d["summary"]["total_systems"] == 2 and d["summary"]["total_open_ocr_risk_findings"] == 0
    assert d["summary"]["baa_missing_count"] == 1
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert "B-01" in r.text and "A-01" not in r.text and "A-02" not in r.text
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _codes(d) == ["A-01", "A-02"]
    assert d["summary"]["total_open_ocr_risk_findings"] == 1


def test_markdown_report(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "mmit-hipaa-hitech-ephi-baa-breach-audit.md" in r.headers.get("content-disposition", "")
    txt = r.text
    assert txt.startswith("# Enterprise HIPAA Security Rule / HITECH ePHI Safeguards")
    assert "## Summary" in txt and "## Systems" in txt and "| System | Name |" in txt
    assert "Systems audited: 6 (pass 2, warn 2, fail 2)" in txt
    for code in SEED_CODES:
        assert code in txt
    assert "## Findings" in txt and "baa_missing_or_expired" in txt
    assert "## Crosswalk" in txt
    for cid in CROSSWALK:
        assert cid in txt


def test_openapi_spec_and_single_objects(monkeypatch):
    _auth(monkeypatch)
    d = _get(TestClient(fastapi_app))
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["summary"]["compliance_crosswalk"] == CROSSWALK
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert apispec.PUBLIC[key]["kind"] == "object"
    assert key in apispec.SINGLE_OBJECTS
    assert key in apispec._EXTRA_TREES
    spec_src = (ROOT / "app/p4/apispec.py").read_text()
    assert spec_src.count("SINGLE_OBJECTS = ") == 1
    assert "hipaa-hitech-ephi-baa-breach-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "hipaa-hitech-ephi-baa-breach-audit" in (ROOT / "docs/api/README.md").read_text()
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index(MARKER):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_2030_hipaa_ephi_systems_demo"):seed_src.index("\ndef main(argv=None):")]
    spec_lines = "\n".join(l for l in spec_src.splitlines()
                            if "contracts/hipaa-hitech-ephi-baa-breach-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = Path(__file__).read_text()
    for blob in (txt, seed_src, spec_lines, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
