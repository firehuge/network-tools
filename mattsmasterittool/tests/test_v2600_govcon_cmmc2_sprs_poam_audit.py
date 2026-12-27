"""Tests for v26.00 Enterprise GovCon CMMC 2.0 (32 CFR Part 170) SPRS Score, 180-Day POA&M Closeout Eligibility, Annual Affirmation (32 CFR 170.22) & NIST SP 800-171 Rev 3 Organization-Defined Parameter (ODP) Auditor."""
import datetime as dt
import importlib.util
import os
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2600_cmmc2_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent

URL = "/api/v1/contracts/govcon-cmmc2-sprs-poam-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_cmmc2_sprs_poam_assessments"
COLUMNS = (
    "id", "org_id", "contract_id", "cmmc_ref", "enclave_name", "target_cmmc_level", "cui_contract_value_usd",
    "sprs_score", "open_poam_count", "prohibited_high_weight_poam_count", "poam_180d_deadline", "ssp_current",
    "rev3_odp_defined_pct", "annual_affirmation_current", "c3pao_cert_expiry", "subcontractor_flowdown_verified",
    "notes", "created_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = "INSERT INTO " + TABLE + "(" + ", ".join(INSERT_COLS) + ") VALUES(" + ",".join("?" for _ in INSERT_COLS) + ")"
SUMMARY_KEYS = (
    "total_enclaves", "compliant_count", "at_risk_count", "non_compliant_count",
    "below_88_floor_count", "ineligible_poam_enclave_count", "lapsed_affirmation_count", "total_open_poam_items",
    "avg_sprs_score", "avg_rev3_odp_defined_pct", "total_cui_contract_value_usd",
    "at_risk_cui_contract_value_usd", "cmmc2_readiness_pct",
)
CLAUSE_REFS = ["32 CFR Part 170", "32 CFR 170.21", "32 CFR 170.22", "DFARS 252.204-7021", "NIST SP 800-171 Rev 3"]
SEED_REFS = ["CMM-01", "CMM-02", "CMM-03", "CMM-04", "CMM-05", "CMM-06"]
SEVERITY_SORTED = ["CMM-04", "CMM-05", "CMM-06", "CMM-03", "CMM-01", "CMM-02"]


def _auth(monkeypatch, org=1):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": org, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _ahead(n):
    return (dt.date.today() + dt.timedelta(days=n)).isoformat()


def _reset(c):
    kcontracts.ensure_govcon_cmmc2_sprs_poam_assessments_table()
    c.execute("DELETE FROM k_govcon_cmmc2_sprs_poam_assessments")


def _row(c, ref, **kw):
    # Default: L2_C3PAO enclave, perfect SPRS score, clean checks, certification far ahead.
    row = dict(
        org_id=1, contract_id=None, cmmc_ref=ref, enclave_name="Test Engineering Enclave",
        target_cmmc_level="L2_C3PAO", cui_contract_value_usd=100000.0, sprs_score=110,
        open_poam_count=0, prohibited_high_weight_poam_count=0, poam_180d_deadline=None, ssp_current=1,
        rev3_odp_defined_pct=100.0, annual_affirmation_current=1, c3pao_cert_expiry=_ahead(400),
        subcontractor_flowdown_verified=1, notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, ref):
    return next(x for x in d["enclaves"] if x["cmmc_ref"] == ref)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _refs(d):
    return [x["cmmc_ref"] for x in d["enclaves"]]


def _seed_demo_rows():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2600_cmmc2", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        mod.seed_govcon_cmmc2_sprs_poam_assessments(s, 1, {})


def _seeded(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _auth(monkeypatch, org=1)
    return TestClient(fastapi_app)


def test_schema_columns_unique_index_and_empty_org(monkeypatch):
    with conn() as c:
        _reset(c)
        cols = tuple(r[1] for r in c.execute("PRAGMA table_info(k_govcon_cmmc2_sprs_poam_assessments)").fetchall())
        assert cols == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_cmmc2_sprs_poam_assessments)").fetchall() if r[2]]
        assert "ux_k_govcon_cmmc2_sprs_poam_assessments_org_ref" in idx
        defaults = {r[1]: r[4] for r in c.execute("PRAGMA table_info(k_govcon_cmmc2_sprs_poam_assessments)").fetchall()}
        assert "L2_C3PAO" in str(defaults["target_cmmc_level"])
        assert str(defaults["sprs_score"]) == "110"
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["enclaves"] == [] and d["findings"] == []
    sm = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in sm, k
    assert sm["total_enclaves"] == 0 and sm["total_cui_contract_value_usd"] == 0.0
    assert sm["at_risk_cui_contract_value_usd"] == 0.0 and sm["total_open_poam_items"] == 0
    assert sm["avg_sprs_score"] == 110.0 and sm["avg_rev3_odp_defined_pct"] == 100.0
    assert sm["cmmc2_readiness_pct"] == 100.0
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["as_of_date"] == dt.date.today().isoformat()
    assert d["filters"] == {"target_cmmc_level": None, "status": None}
    for k in ("generated_at", "as_of_date", "org_id", "filters", "summary", "enclaves", "findings", "clause_refs"):
        assert k in d, k


def test_unique_index_blocks_duplicate_ref_per_org():
    with conn() as c:
        _reset(c)
        _row(c, "U-01")
        _row(c, "U-01", org_id=2)
        try:
            _row(c, "U-01")
            dup = False
        except Exception:
            dup = True
        assert dup
        n = c.execute("SELECT COUNT(*) FROM k_govcon_cmmc2_sprs_poam_assessments").fetchone()[0]
    assert n == 2


def test_seed_idempotent_six_enclaves(monkeypatch):
    client = _seeded(monkeypatch)
    _seed_demo_rows()
    _seed_demo_rows()
    d = _get(client)
    assert sorted(_refs(d)) == SEED_REFS
    assert d["summary"]["total_enclaves"] == 6
    with conn() as c:
        n = c.execute("SELECT COUNT(*) FROM k_govcon_cmmc2_sprs_poam_assessments WHERE org_id=1").fetchone()[0]
    assert n == 6
    src = (ROOT / "scripts" / "seed_full_demo.py").read_text()
    assert "def seed_govcon_cmmc2_sprs_poam_assessments(s, org, A):" in src
    assert "        seed_govcon_cmmc2_sprs_poam_assessments(s, org, A)" in src


def test_seeded_summary_rollup_averages_and_cui_dollar_math(monkeypatch):
    d = _get(_seeded(monkeypatch))
    assert _refs(d) == SEVERITY_SORTED
    sm = d["summary"]
    assert sm["total_enclaves"] == 6
    assert sm["compliant_count"] == 2 and sm["at_risk_count"] == 1 and sm["non_compliant_count"] == 3
    assert sm["below_88_floor_count"] == 1
    assert sm["ineligible_poam_enclave_count"] == 1
    assert sm["lapsed_affirmation_count"] == 1
    assert sm["total_open_poam_items"] == 14
    # (110 + 110 + 96 + 74 + 104 + 92) / 6 = 586 / 6
    assert sm["avg_sprs_score"] == 97.67
    # (100 + 100 + 82.5 + 100 + 100 + 65) / 6 = 547.5 / 6
    assert sm["avg_rev3_odp_defined_pct"] == 91.25
    assert sm["total_cui_contract_value_usd"] == 61500000.0
    # 8,400,000 + 11,800,000 + 19,000,000 + 4,600,000
    assert sm["at_risk_cui_contract_value_usd"] == 43800000.0
    assert sm["cmmc2_readiness_pct"] == 33.3
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["org_id"] == 1
    assert len(d["findings"]) == sum(x["finding_count"] for x in d["enclaves"])
    assert {f["code"] for f in d["findings"]} == {
        "sprs_conditional_band", "poam_180d_closeout_due_soon", "rev3_odp_incomplete", "c3pao_cert_expiring_soon",
        "sprs_below_88_conditional_floor", "ineligible_high_weight_poam", "poam_180d_closeout_overdue",
        "ssp_stale", "annual_affirmation_lapsed", "c3pao_cert_expired", "missing_cui_sub_flowdown",
    }
    for f in d["findings"]:
        assert f["clause_ref"].startswith(("32 CFR", "NIST SP 800-171"))
        assert f["severity"] in ("critical", "high", "medium", "low")
        assert f["cmmc_ref"] in SEED_REFS


def test_compliant_enclaves_have_no_findings(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x1, x2 = _one(d, "CMM-01"), _one(d, "CMM-02")
    assert _codes(x1) == set() and x1["status"] == "compliant"
    assert x1["target_cmmc_level"] == "L2_C3PAO" and x1["cui_contract_value_usd"] == 14500000.0
    assert x1["sprs_score"] == 110 and x1["open_poam_count"] == 0 and x1["rev3_odp_defined_pct"] == 100.0
    assert x1["days_until_c3pao_cert_expiry"] == 540 and x1["days_until_poam_deadline"] is None
    assert _codes(x2) == set() and x2["status"] == "compliant"
    assert x2["target_cmmc_level"] == "L1_SELF" and x2["cui_contract_value_usd"] == 3200000.0
    assert x2["sprs_score"] == 110 and x2["open_poam_count"] == 0 and x2["rev3_odp_defined_pct"] == 100.0
    assert x2["days_until_c3pao_cert_expiry"] == 700
    for x in (x1, x2):
        assert x["ssp_current"] == 1 and x["annual_affirmation_current"] == 1
        assert x["subcontractor_flowdown_verified"] == 1
        assert x["days_until_c3pao_cert_expiry"] > 365
        assert x["finding_count"] == 0


def test_at_risk_conditional_band_poam_due_soon_odp_and_cert_expiring(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "CMM-03")
    assert _codes(x) == {"sprs_conditional_band", "poam_180d_closeout_due_soon", "rev3_odp_incomplete",
                         "c3pao_cert_expiring_soon"}
    assert x["status"] == "at_risk"
    assert x["target_cmmc_level"] == "L2_C3PAO" and x["cui_contract_value_usd"] == 8400000.0
    assert x["sprs_score"] == 96 and x["open_poam_count"] == 3 and x["prohibited_high_weight_poam_count"] == 0
    assert x["days_until_poam_deadline"] == 20 and x["rev3_odp_defined_pct"] == 82.5
    assert x["days_until_c3pao_cert_expiry"] == 45


def test_non_compliant_below_floor_ineligible_poam_and_overdue_closeout(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "CMM-04")
    assert _codes(x) == {"sprs_below_88_conditional_floor", "ineligible_high_weight_poam",
                         "poam_180d_closeout_overdue"}
    assert x["status"] == "non_compliant"
    assert x["target_cmmc_level"] == "L2_C3PAO" and x["cui_contract_value_usd"] == 11800000.0
    assert x["sprs_score"] == 74 and x["open_poam_count"] == 9 and x["prohibited_high_weight_poam_count"] == 2
    assert x["days_until_poam_deadline"] == -10


def test_non_compliant_stale_ssp_and_lapsed_affirmation(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "CMM-05")
    assert _codes(x) == {"sprs_conditional_band", "ssp_stale", "annual_affirmation_lapsed"}
    assert x["status"] == "non_compliant"
    assert x["target_cmmc_level"] == "L3_DIBCAC" and x["cui_contract_value_usd"] == 19000000.0
    assert x["sprs_score"] == 104 and x["open_poam_count"] == 2
    assert x["ssp_current"] == 0 and x["annual_affirmation_current"] == 0
    assert x["days_until_poam_deadline"] == 60


def test_non_compliant_expired_cert_missing_flowdown_and_odp_gap(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "CMM-06")
    assert _codes(x) == {"sprs_conditional_band", "c3pao_cert_expired", "missing_cui_sub_flowdown",
                         "rev3_odp_incomplete"}
    assert x["status"] == "non_compliant"
    assert x["target_cmmc_level"] == "L2_SELF" and x["cui_contract_value_usd"] == 4600000.0
    assert x["sprs_score"] == 92 and x["open_poam_count"] == 0
    assert x["days_until_c3pao_cert_expiry"] == -15 and x["subcontractor_flowdown_verified"] == 0
    assert x["rev3_odp_defined_pct"] == 65.0


def test_finding_rules_sprs_and_date_window_edges(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "T-SPRS-87", sprs_score=87)
        _row(c, "T-SPRS-88", sprs_score=88)
        _row(c, "T-SPRS-109", sprs_score=109)
        _row(c, "T-SPRS-110", sprs_score=110)
        _row(c, "T-SPRS-NEG", sprs_score=-203)
        _row(c, "T-POAM-TODAY", open_poam_count=1, poam_180d_deadline=_ahead(0))
        _row(c, "T-POAM-30", open_poam_count=2, poam_180d_deadline=_ahead(30))
        _row(c, "T-POAM-31", open_poam_count=2, poam_180d_deadline=_ahead(31))
        _row(c, "T-POAM-OVERDUE", open_poam_count=1, poam_180d_deadline=_ahead(-1))
        _row(c, "T-POAM-MISSING", open_poam_count=4, poam_180d_deadline=None)
        _row(c, "T-POAM-CLOSED-OLD", open_poam_count=0, poam_180d_deadline=_ahead(-40))
        _row(c, "T-CERT-TODAY", c3pao_cert_expiry=_ahead(0))
        _row(c, "T-CERT-60", c3pao_cert_expiry=_ahead(60))
        _row(c, "T-CERT-61", c3pao_cert_expiry=_ahead(61))
        _row(c, "T-CERT-NONE", c3pao_cert_expiry=None)
        _row(c, "T-ODP-9999", rev3_odp_defined_pct=99.99)
        _row(c, "T-PROHIBITED", prohibited_high_weight_poam_count=1)
        _row(c, "T-SSP", ssp_current=0)
        _row(c, "T-AFFIRM", annual_affirmation_current=0)
        _row(c, "T-FLOW", subcontractor_flowdown_verified=0)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    for ref in ("T-SPRS-87", "T-SPRS-NEG"):
        assert _codes(_one(d, ref)) == {"sprs_below_88_conditional_floor"} and _one(d, ref)["status"] == "non_compliant", ref
    for ref in ("T-SPRS-88", "T-SPRS-109"):
        assert _codes(_one(d, ref)) == {"sprs_conditional_band"} and _one(d, ref)["status"] == "at_risk", ref
    assert _codes(_one(d, "T-SPRS-110")) == set() and _one(d, "T-SPRS-110")["status"] == "compliant"
    for ref in ("T-POAM-TODAY", "T-POAM-30"):
        assert _codes(_one(d, ref)) == {"poam_180d_closeout_due_soon"} and _one(d, ref)["status"] == "at_risk", ref
    for ref in ("T-POAM-31", "T-POAM-CLOSED-OLD"):
        assert _codes(_one(d, ref)) == set() and _one(d, ref)["status"] == "compliant", ref
    x = _one(d, "T-POAM-OVERDUE")
    assert _codes(x) == {"poam_180d_closeout_overdue"} and x["status"] == "non_compliant"
    x = _one(d, "T-POAM-MISSING")
    assert _codes(x) == {"missing_poam_deadline"} and x["status"] == "non_compliant"
    for ref in ("T-CERT-TODAY", "T-CERT-60"):
        assert _codes(_one(d, ref)) == {"c3pao_cert_expiring_soon"} and _one(d, ref)["status"] == "at_risk", ref
    for ref in ("T-CERT-61", "T-CERT-NONE"):
        assert _codes(_one(d, ref)) == set() and _one(d, ref)["status"] == "compliant", ref
    assert _one(d, "T-CERT-NONE")["days_until_c3pao_cert_expiry"] is None
    x = _one(d, "T-ODP-9999")
    assert _codes(x) == {"rev3_odp_incomplete"} and x["status"] == "at_risk"
    for ref, code in (("T-PROHIBITED", "ineligible_high_weight_poam"), ("T-SSP", "ssp_stale"),
                      ("T-AFFIRM", "annual_affirmation_lapsed"), ("T-FLOW", "missing_cui_sub_flowdown")):
        assert _codes(_one(d, ref)) == {code} and _one(d, ref)["status"] == "non_compliant", ref


def test_query_filters_target_cmmc_level_and_status(monkeypatch):
    client = _seeded(monkeypatch)
    assert _refs(_get(client, target_cmmc_level="L2_C3PAO")) == ["CMM-04", "CMM-03", "CMM-01"]
    assert _refs(_get(client, target_cmmc_level="l1-self")) == ["CMM-02"]
    assert _refs(_get(client, target_cmmc_level="L3 DIBCAC")) == ["CMM-05"]
    assert _refs(_get(client, target_cmmc_level="l2_self")) == ["CMM-06"]
    assert _refs(_get(client, status="compliant")) == ["CMM-01", "CMM-02"]
    assert _refs(_get(client, status="at_risk")) == ["CMM-03"]
    assert _refs(_get(client, status="non-compliant")) == ["CMM-04", "CMM-05", "CMM-06"]
    d = _get(client, target_cmmc_level="L2_C3PAO", status="non_compliant")
    assert _refs(d) == ["CMM-04"] and d["summary"]["total_enclaves"] == 1
    assert d["summary"]["at_risk_cui_contract_value_usd"] == 11800000.0
    assert d["filters"] == {"target_cmmc_level": "L2_C3PAO", "status": "non_compliant"}
    d = _get(client, target_cmmc_level="L1_SELF", status="non_compliant")
    assert d["enclaves"] == [] and d["summary"]["cmmc2_readiness_pct"] == 100.0
    assert d["summary"]["avg_sprs_score"] == 110.0 and d["summary"]["avg_rev3_odp_defined_pct"] == 100.0
    # unknown filter values are ignored
    assert _get(client, status="bogus", target_cmmc_level="nope")["summary"]["total_enclaves"] == 6


def test_org_isolation_and_empty_org_defaults(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", cui_contract_value_usd=1000.0)
        _row(c, "ORGB-01", org_id=2, cui_contract_value_usd=2000.0, sprs_score=100)
        _row(c, "ORGB-02", org_id=2, cui_contract_value_usd=4000.0, sprs_score=80, rev3_odp_defined_pct=50.0)
    _auth(monkeypatch, org=2)
    d2 = _get(TestClient(fastapi_app))
    assert sorted(_refs(d2)) == ["ORGB-01", "ORGB-02"]
    assert all(x["org_id"] == 2 for x in d2["enclaves"]) and d2["org_id"] == 2
    assert d2["summary"]["total_cui_contract_value_usd"] == 6000.0
    assert d2["summary"]["at_risk_cui_contract_value_usd"] == 6000.0
    assert d2["summary"]["avg_sprs_score"] == 90.0
    assert d2["summary"]["avg_rev3_odp_defined_pct"] == 75.0
    assert d2["summary"]["cmmc2_readiness_pct"] == 0.0
    _auth(monkeypatch, org=1)
    d1 = _get(TestClient(fastapi_app))
    assert _refs(d1) == ["ORGA-01"]
    assert d1["summary"]["non_compliant_count"] == 0 and d1["summary"]["cmmc2_readiness_pct"] == 100.0
    _auth(monkeypatch, org=3)
    d3 = _get(TestClient(fastapi_app))
    assert d3["enclaves"] == [] and d3["summary"]["total_enclaves"] == 0
    assert d3["summary"]["cmmc2_readiness_pct"] == 100.0
    assert d3["summary"]["avg_sprs_score"] == 110.0 and d3["summary"]["avg_rev3_odp_defined_pct"] == 100.0
    _auth(monkeypatch, org=None)
    assert _get(TestClient(fastapi_app))["enclaves"] == []


def test_scope_is_compliance_read(monkeypatch):
    seen = _auth(monkeypatch, org=1)
    _get(TestClient(fastapi_app))
    assert seen == ["compliance:read"]


def test_unauthenticated_and_wrong_scope_rejected():
    import hashlib
    import time

    client = TestClient(fastapi_app)
    r = client.get(URL)
    assert r.status_code == 401, r.text
    with conn() as c:
        c.execute("CREATE TABLE IF NOT EXISTS api_tokens(token_hash TEXT PRIMARY KEY, client_id TEXT, org_id INTEGER, "
                  "scopes TEXT, exp REAL)")
        cols = {row[1] for row in c.execute("PRAGMA table_info(api_tokens)").fetchall()}
        for col, decl in (("kind", "TEXT"), ("revoked", "INTEGER"), ("allow_ips", "TEXT")):
            if col not in cols:
                c.execute("ALTER TABLE api_tokens ADD COLUMN " + col + " " + decl)
        for raw, scopes in (("v2600-cmmc2-wrong-scope", "assets:read"),):
            c.execute("INSERT OR REPLACE INTO api_tokens(token_hash, client_id, org_id, scopes, exp) VALUES(?,?,?,?,?)",
                      (hashlib.sha256(raw.encode()).hexdigest(), "v2600-test", 1, scopes, time.time() + 3600))
    r = client.get(URL, headers={"Authorization": "Bearer not-a-real-token"})
    assert r.status_code == 401, r.text
    r = client.get(URL, headers={"Authorization": "Bearer v2600-cmmc2-wrong-scope"})
    assert r.status_code == 403, r.text


def test_api_spec_presence():
    assert KEY in apispec.PUBLIC
    assert apispec.PUBLIC[KEY]["scope"] == "compliance:read"
    assert KEY in apispec._EXTRA_TREES
    assert KEY in apispec.SINGLE_OBJECTS
    src = (ROOT / "app/p4/apispec.py").read_text()
    assert src.count("SINGLE_OBJECTS = ") == 1
    spec = (ROOT / "docs/api/openapi-v1.json").read_text()
    assert URL in spec
    assert URL in (ROOT / "docs/api/README.md").read_text()
