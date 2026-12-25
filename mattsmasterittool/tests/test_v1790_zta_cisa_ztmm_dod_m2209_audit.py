"""Tests for v17.90 Enterprise Zero Trust Architecture Maturity (CISA ZTMM v2.0 / DoD ZT Strategy FY27 / OMB M-22-09), Microsegmentation & Phishing-Resistant FIDO2/PIV Enforcement Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1790_zta_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/zta-cisa-ztmm-dod-m2209-audit"
TABLE = "k_zta_cisa_ztmm_enclaves"
BANNED = "c" + "ov"
MARKER = "# ---------------- v17.90 enterprise Zero Trust Architecture maturity"
COLUMNS = (
    "id", "org_id", "enclave_code", "enclave_name", "enclave_owner",
    "identity_stage", "devices_stage", "networks_stage", "apps_workloads_stage", "data_stage",
    "phishing_resistant_mfa_pct", "device_edr_attestation_pct", "east_west_microseg_pct", "tls13_mtls_enforced",
    "data_at_rest_encrypted_pct", "token_max_ttl_minutes", "dod_fy27_target_pct", "last_zt_assessment_date",
    "open_implicit_trust_exceptions", "status", "notes", "created_at", "updated_at",
)
SUMMARY_KEYS = (
    "total_enclaves", "pass_count", "warn_count", "fail_count", "stage_counts",
    "phishing_mfa_gap_count", "device_attest_gap_count", "microseg_gap_count", "mtls_gap_count",
    "dod_fy27_at_risk_count", "assessment_overdue_count", "open_implicit_trust_exceptions_total",
    "avg_phishing_mfa_pct", "avg_microseg_pct", "avg_dod_fy27_pct", "compliance_score_pct", "crosswalk_ids",
)
CROSSWALK = [
    "CISA-ZTMM-v2.0", "DoD-Zero-Trust-Strategy-FY27", "OMB-M-22-09", "NIST-SP-800-207",
    "NIST-SP-800-53-AC-2", "NIST-SP-800-53-AC-3", "NIST-SP-800-53-SC-7", "NIST-SP-800-53-SC-8",
]
SEED_CODES = ["ZTA-01", "ZTA-02", "ZTA-03", "ZTA-04", "ZTA-05", "ZTA-06"]


def _auth(monkeypatch):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": 1, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _ago(n):
    return (dt.date.today() - dt.timedelta(days=n)).isoformat()


def _reset(c):
    kcontracts.ensure_zta_cisa_ztmm_enclaves_table()
    c.execute("DELETE FROM k_zta_cisa_ztmm_enclaves")


def _enclave(c, code, name="Generic Zero Trust Enclave", **kw):
    row = dict(
        org_id=1, enclave_code=code, enclave_name=name, enclave_owner="Example Zero Trust Lead",
        identity_stage="advanced", devices_stage="advanced", networks_stage="advanced",
        apps_workloads_stage="advanced", data_stage="advanced",
        phishing_resistant_mfa_pct=100.0, device_edr_attestation_pct=98.0, east_west_microseg_pct=90.0,
        tls13_mtls_enforced=1, data_at_rest_encrypted_pct=99.0, token_max_ttl_minutes=30,
        dod_fy27_target_pct=92.0, last_zt_assessment_date=_ago(30), open_implicit_trust_exceptions=0,
        status="active", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_zta_cisa_ztmm_enclaves(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["enclaves"] if p["enclave_code"] == code)


def _codes(d, code):
    return {f["code"]: f["severity"] for f in _one(d, code)["findings"]}


def _listed(d):
    return sorted(x["enclave_code"] for x in d["enclaves"])


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1790", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows():
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    mod.seed_1790_zta_cisa_ztmm_demo(s, 1, {})
    mod.seed_1790_zta_cisa_ztmm_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute(
        "SELECT * FROM k_zta_cisa_ztmm_enclaves ORDER BY enclave_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_zta_cisa_ztmm_enclaves(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td


def test_schema_created_in_migrate_idempotently_and_static_sql():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(ZTA_CISA_ZTMM_ENCLAVES_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.ZTA_CISA_ZTMM_ENCLAVES_SCHEMA)
    scratch.executescript(kcontracts.ZTA_CISA_ZTMM_ENCLAVES_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_zta_cisa_ztmm_enclaves)").fetchall()]
    scratch.execute("INSERT INTO k_zta_cisa_ztmm_enclaves(org_id, enclave_code, enclave_name) VALUES(1, 'U-1', 'Unique One')")
    scratch.execute("INSERT INTO k_zta_cisa_ztmm_enclaves(org_id, enclave_code, enclave_name) VALUES(2, 'U-1', 'Other Org')")
    try:
        scratch.execute("INSERT INTO k_zta_cisa_ztmm_enclaves(org_id, enclave_code, enclave_name) VALUES(1, 'U-1', 'Unique Two')")
        dup = False
    except sqlite3.IntegrityError:
        dup = True
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    block = src[src.index(MARKER):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block and 'f"ALTER' not in block
    assert "{TABLE" not in block and "{table" not in block


def test_seeded_demo_six_enclaves_two_fail_two_warn_two_pass(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        assert [r["enclave_code"] for r in rows] == SEED_CODES
        assert len(rows) == 6
        assert all(not str(r["enclave_code"]).startswith("RS-") for r in rows)
        main_src = inspect.getsource(mod.main)
        assert "seed_1790_zta_cisa_ztmm_demo(s, org, A)" in main_src
        assert main_src.index("seed_1720_pki_kms_hsm_pqc_demo(s, org, A)") < main_src.index("seed_1790_zta_cisa_ztmm_demo(s, org, A)")
    d = _get(TestClient(fastapi_app))
    m = {x["enclave_code"]: x for x in d["enclaves"]}
    s = d["summary"]
    assert s["total_enclaves"] == 6
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["ZTA-01"]["verdict"] == "fail" and m["ZTA-02"]["verdict"] == "fail"
    assert m["ZTA-03"]["verdict"] == "warn" and m["ZTA-04"]["verdict"] == "warn"
    assert m["ZTA-05"]["verdict"] == "pass" and m["ZTA-06"]["verdict"] == "pass"
    assert m["ZTA-01"]["overall_stage"] == "traditional"
    assert m["ZTA-02"]["overall_stage"] == "initial"
    assert m["ZTA-03"]["overall_stage"] == "initial"
    assert m["ZTA-04"]["overall_stage"] == "advanced"
    assert m["ZTA-05"]["overall_stage"] == "advanced"
    assert m["ZTA-06"]["overall_stage"] == "advanced"
    assert m["ZTA-05"]["findings"] == [] and m["ZTA-06"]["findings"] == []
    assert m["ZTA-04"]["days_since_zt_assessment"] == 210 and m["ZTA-04"]["assessment_overdue"] is True
    assert _codes(d, "ZTA-03") == {"zta_overall_stage_initial": "high"}


def test_summary_kpis_overall_stage_and_crosswalk_ids(monkeypatch):
    _auth(monkeypatch)
    _seed_demo_rows()
    d = _get(TestClient(fastapi_app))
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["stage_counts"] == {"traditional": 1, "initial": 2, "advanced": 3, "optimal": 0}
    assert s["phishing_mfa_gap_count"] == 3
    assert s["device_attest_gap_count"] == 2
    assert s["microseg_gap_count"] == 2
    assert s["mtls_gap_count"] == 2
    assert s["dod_fy27_at_risk_count"] == 2
    assert s["assessment_overdue_count"] == 2
    assert s["open_implicit_trust_exceptions_total"] == 9
    assert s["avg_phishing_mfa_pct"] == round((42 + 78 + 100 + 96 + 100 + 100) / 6, 1)
    assert s["avg_microseg_pct"] == round((20 + 62 + 85 + 82 + 95 + 84) / 6, 1)
    assert s["avg_dod_fy27_pct"] == round((35 + 70 + 88 + 86 + 96 + 90) / 6, 1)
    assert s["compliance_score_pct"] == 50.0
    assert d["crosswalk_ids"] == CROSSWALK and s["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()
    assert kcontracts.zta_overall_stage(["optimal", "advanced", "optimal"]) == "advanced"
    assert kcontracts.zta_overall_stage(["optimal", "optimal", "optimal", "optimal", "optimal"]) == "optimal"
    assert kcontracts.zta_overall_stage(["advanced", "initial", "optimal"]) == "initial"
    assert kcontracts.zta_overall_stage(["bogus", "optimal"]) == "traditional"


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    _seed_demo_rows()
    c = TestClient(fastapi_app)
    assert _listed(_get(c, overall_stage="traditional")) == ["ZTA-01"]
    assert _listed(_get(c, overall_stage="initial")) == ["ZTA-02", "ZTA-03"]
    assert _listed(_get(c, overall_stage="advanced")) == ["ZTA-04", "ZTA-05", "ZTA-06"]
    assert _listed(_get(c, overall_stage="optimal")) == []
    assert _listed(_get(c, status="remediation")) == ["ZTA-01", "ZTA-02"]
    assert _listed(_get(c, status="active")) == ["ZTA-03", "ZTA-04", "ZTA-05", "ZTA-06"]
    assert _listed(_get(c, status="archived")) == []
    assert _listed(_get(c, phishing_mfa_gap="true")) == ["ZTA-01", "ZTA-02", "ZTA-04"]
    assert _listed(_get(c, phishing_mfa_gap="false")) == ["ZTA-03", "ZTA-05", "ZTA-06"]
    assert _listed(_get(c, microseg_gap="true")) == ["ZTA-01", "ZTA-02"]
    assert _listed(_get(c, microseg_gap="false")) == ["ZTA-03", "ZTA-04", "ZTA-05", "ZTA-06"]
    assert _listed(_get(c, device_attest_gap="true")) == ["ZTA-01", "ZTA-02"]
    assert _listed(_get(c, device_attest_gap="false")) == ["ZTA-03", "ZTA-04", "ZTA-05", "ZTA-06"]
    assert _listed(_get(c, dod_fy27_at_risk="true")) == ["ZTA-01", "ZTA-02"]
    assert _listed(_get(c, dod_fy27_at_risk="false")) == ["ZTA-03", "ZTA-04", "ZTA-05", "ZTA-06"]
    d = _get(c, status="active", phishing_mfa_gap="true")
    assert _listed(d) == ["ZTA-04"]
    assert d["filters"] == {"overall_stage": None, "status": "active", "phishing_mfa_gap": True,
                            "microseg_gap": None, "device_attest_gap": None, "dod_fy27_at_risk": None}
    d = _get(c, overall_stage="bogus", status="bogus", microseg_gap="maybe")
    assert d["summary"]["total_enclaves"] == 6
    assert all(v is None for v in d["filters"].values())


def test_verdict_thresholds_and_boundaries(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _enclave(c, "P-EDGE", last_zt_assessment_date=_ago(180), token_max_ttl_minutes=60,
                 device_edr_attestation_pct=95.0, east_west_microseg_pct=80.0, dod_fy27_target_pct=85.0,
                 data_at_rest_encrypted_pct=95.0, data_stage="optimal")
        _enclave(c, "W-TTL", token_max_ttl_minutes=61)
        _enclave(c, "F-TTL", token_max_ttl_minutes=481)
        _enclave(c, "W-TTL2", token_max_ttl_minutes=480)
        _enclave(c, "F-MFA", phishing_resistant_mfa_pct=89.9)
        _enclave(c, "W-MFA", phishing_resistant_mfa_pct=90.0)
        _enclave(c, "F-MICRO", east_west_microseg_pct=49.9)
        _enclave(c, "F-ATTEST", device_edr_attestation_pct=84.9)
        _enclave(c, "F-REST", data_at_rest_encrypted_pct=94.9)
        _enclave(c, "F-MTLS", tls13_mtls_enforced=0)
        _enclave(c, "F-DOD", dod_fy27_target_pct=59.9)
        _enclave(c, "F-EXC", open_implicit_trust_exceptions=4)
        _enclave(c, "W-EXC", open_implicit_trust_exceptions=3)
        _enclave(c, "W-ASSESS", last_zt_assessment_date=_ago(181))
        _enclave(c, "W-NODATE", last_zt_assessment_date=None)
        _enclave(c, "F-TRAD", networks_stage="traditional")
    d = _get(TestClient(fastapi_app))
    want = {
        "P-EDGE": "pass", "W-TTL": "warn", "F-TTL": "fail", "W-TTL2": "warn", "F-MFA": "fail", "W-MFA": "warn",
        "F-MICRO": "fail", "F-ATTEST": "fail", "F-REST": "fail", "F-MTLS": "fail", "F-DOD": "fail", "F-EXC": "fail",
        "W-EXC": "warn", "W-ASSESS": "warn", "W-NODATE": "warn", "F-TRAD": "fail",
    }
    assert {x["enclave_code"]: x["verdict"] for x in d["enclaves"]} == want
    assert _one(d, "P-EDGE")["overall_stage"] == "advanced"
    assert _codes(d, "W-NODATE") == {"zta_assessment_overdue_180d": "high"}
    assert _one(d, "W-NODATE")["days_since_zt_assessment"] is None


def test_markdown_report(monkeypatch):
    _auth(monkeypatch)
    _seed_demo_rows()
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "mmit-zta-cisa-ztmm-dod-m2209-audit.md" in r.headers.get("content-disposition", "")
    t = r.text
    assert t.startswith("# Enterprise Zero Trust Architecture Maturity")
    assert "Enclaves audited: 6 (pass 2, warn 2, fail 2)" in t
    for code in SEED_CODES:
        assert code in t
    assert "## Findings" in t and "zta_overall_stage_traditional" in t
    assert "## Crosswalk" in t
    for cid in CROSSWALK:
        assert cid in t


def test_empty_org_zero_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_zta_cisa_ztmm_enclaves_table()
        c.execute("DROP TABLE IF EXISTS k_zta_cisa_ztmm_enclaves")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_enclaves"] == 0 and s["compliance_score_pct"] == 100.0
    assert s["stage_counts"] == {"traditional": 0, "initial": 0, "advanced": 0, "optimal": 0}
    assert d["enclaves"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_zta_cisa_ztmm_enclaves)").fetchall()}
    assert cols == set(COLUMNS)
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "No findings." in r.text and "Enclaves audited: 0" in r.text


def test_registered_in_apispec_openapi_and_sources_scrubbed(monkeypatch):
    _auth(monkeypatch)
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert apispec.PUBLIC[key]["kind"] == "object"
    assert key in apispec.SINGLE_OBJECTS
    assert key in apispec._EXTRA_TREES
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index(MARKER):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1790_zta_cisa_ztmm_demo"):seed_src.index("def main(argv=None):")]
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines()
                         if "contracts/zta-cisa-ztmm-dod-m2209-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = (ROOT / "tests/test_v1790_zta_cisa_ztmm_dod_m2209_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
    assert "zta-cisa-ztmm-dod-m2209-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "zta-cisa-ztmm-dod-m2209-audit" in (ROOT / "docs/api/README.md").read_text()


def test_seeded_findings_and_filtered_markdown(monkeypatch):
    _auth(monkeypatch)
    _seed_demo_rows()
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "ZTA-01") == {
        "zta_overall_stage_traditional": "critical",
        "zta_phishing_resistant_mfa_below_90": "critical",
        "zta_device_edr_attestation_below_85": "critical",
        "zta_east_west_microseg_below_50": "critical",
        "zta_tls13_mtls_not_enforced": "critical",
        "zta_data_at_rest_encryption_below_95": "critical",
        "zta_token_ttl_over_480_minutes": "critical",
        "zta_dod_fy27_target_below_60": "critical",
        "zta_implicit_trust_exceptions_over_3": "critical",
    }
    assert _codes(d, "ZTA-02") == {
        "zta_phishing_resistant_mfa_below_90": "critical",
        "zta_tls13_mtls_not_enforced": "critical",
    }
    assert _codes(d, "ZTA-04") == {
        "zta_phishing_resistant_mfa_below_100": "high",
        "zta_token_ttl_over_60_minutes": "high",
        "zta_implicit_trust_exceptions_open": "high",
        "zta_assessment_overdue_180d": "high",
    }
    r = TestClient(fastapi_app).get(URL, params={"format": "markdown", "status": "remediation"})
    assert r.status_code == 200, r.text
    assert "Enclaves audited: 2 (pass 0, warn 0, fail 2)" in r.text
    assert "ZTA-01" in r.text and "ZTA-05" not in r.text
