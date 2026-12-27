"""Tests for v28.10 GovCon FAR 52.204-25 (Section 889), 52.204-27 (TikTok), 52.204-30 (FASCSA Orders) & 52.204-23 (Kaspersky) Prohibited-Tech Representation & Flowdown Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2810_sec889_fpr_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_govcon_sec889_fascsa_prohibited_tech_attestations"

URL = "/api/v1/contracts/govcon-sec889-fascsa-prohibited-tech-audit"
OLD_URL = "/api/v1/contracts/govcon-sec889-fascsa-supply-chain-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_sec889_fascsa_prohibited_tech_attestations"
COLUMNS = (
    "id", "org_id", "attestation_key", "contract_id", "vendor_name", "supplier_tier", "sec889_part_a_compliant",
    "sec889_part_b_compliant", "fascsa_order_screened", "fascsa_hits", "tiktok_52_204_27_compliant",
    "kaspersky_52_204_23_compliant", "sam_annual_rep_date", "sub_flowdown_clause_signed", "contract_value_usd",
    "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_sec889_fascsa_prohibited_tech_attestations(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
SUMMARY_KEYS = (
    "total_suppliers", "compliant", "at_risk", "non_compliant", "sec889_violations", "fascsa_hit_count",
    "fascsa_unscreened_count", "tiktok_or_kaspersky_violations", "stale_sam_rep_count", "missing_flowdown_count",
    "total_contract_value_usd", "at_risk_or_non_compliant_usd", "readiness_pct",
)
CLAUSE_REFS = ["FAR 52.204-23", "FAR 52.204-25(b)(1)", "FAR 52.204-25(b)(2)", "FAR 52.204-27", "FAR 52.204-30"]
SEED_KEYS = ["FPR-01", "FPR-02", "FPR-03", "FPR-04", "FPR-05", "FPR-06"]
SEVERITY_SORTED = ["FPR-05", "FPR-06", "FPR-03", "FPR-04", "FPR-01", "FPR-02"]
TODAY = dt.date.today()


def _ago(days):
    return (TODAY - dt.timedelta(days=days)).isoformat()


def _auth(monkeypatch, org=1):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": org, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _reset(c):
    kcontracts.ensure_govcon_sec889_fascsa_prohibited_tech_table()
    c.execute("DELETE FROM k_govcon_sec889_fascsa_prohibited_tech_attestations")


def _row(c, key, **kw):
    # Default: healthy prime, all representations met, screened, 0 hits, SAM rep 30 days ago, flowdown signed.
    row = dict(
        org_id=1, attestation_key=key, contract_id=None, vendor_name="Test Supplier", supplier_tier="prime",
        sec889_part_a_compliant=1, sec889_part_b_compliant=1, fascsa_order_screened=1, fascsa_hits=0,
        tiktok_52_204_27_compliant=1, kaspersky_52_204_23_compliant=1, sam_annual_rep_date=_ago(30),
        sub_flowdown_clause_signed=1, contract_value_usd=1000000.0, notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, key):
    return next(x for x in d["suppliers"] if x["attestation_key"] == key)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _keys(d):
    return [x["attestation_key"] for x in d["suppliers"]]


def _load_seed():
    if not SEED_PATH.exists():
        pytest.skip("private demo seed absent in public tree")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2810_fpr", SEED_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows():
    mod = _load_seed()

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        getattr(mod, SEED_FN)(s, 1, {})


def _seeded(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _auth(monkeypatch, org=1)
    return TestClient(fastapi_app)


def _custom(monkeypatch, rows, org=1):
    with conn() as c:
        _reset(c)
        for key, kw in rows:
            _row(c, key, **kw)
    _auth(monkeypatch, org=org)
    return TestClient(fastapi_app)


def test_schema_columns_unique_index_and_defaults():
    with conn() as c:
        _reset(c)
        info = c.execute("PRAGMA table_info(k_govcon_sec889_fascsa_prohibited_tech_attestations)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute(
            "PRAGMA index_list(k_govcon_sec889_fascsa_prohibited_tech_attestations)").fetchall() if r[2]]
        assert "ux_k_govcon_sec889_fascsa_prohibited_tech_attestations_org_key" in idx
        defaults = {r[1]: r[4] for r in info}
        for col in ("sec889_part_a_compliant", "sec889_part_b_compliant", "fascsa_order_screened", "fascsa_hits",
                    "tiktok_52_204_27_compliant", "kaspersky_52_204_23_compliant", "sub_flowdown_clause_signed",
                    "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "attestation_key", "vendor_name", "supplier_tier"):
            assert notnull[col] == 1, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_sec889_fascsa_prohibited_tech_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_sec889_fascsa_prohibited_tech_attestations")
    kcontracts.ensure_govcon_sec889_fascsa_prohibited_tech_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_sec889_fascsa_prohibited_tech_attestations")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["suppliers"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_sec889_fascsa_prohibited_tech_table()


def test_unique_index_blocks_duplicate_key_per_org():
    with conn() as c:
        _reset(c)
        _row(c, "DUP-01")
        _row(c, "DUP-01", org_id=2)
        with pytest.raises(sqlite3.IntegrityError):
            _row(c, "DUP-01")


def test_empty_org_returns_zeros(monkeypatch):
    with conn() as c:
        _reset(c)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["suppliers"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    for k in SUMMARY_KEYS:
        assert sm[k] == 0, k
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["as_of_date"] == TODAY.isoformat()
    assert d["org_id"] == 1
    assert d["filters"] == {"supplier_tier": None, "status": None}
    for k in ("generated_at", "as_of_date", "org_id", "filters", "summary", "suppliers", "findings", "clause_refs"):
        assert k in d, k


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT attestation_key, supplier_tier, contract_value_usd "
                         "FROM k_govcon_sec889_fascsa_prohibited_tech_attestations "
                         "WHERE org_id=1 ORDER BY attestation_key").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["prime", "oem_vendor", "tier1_sub", "tier2_sub", "oem_vendor", "saas_provider"]
    assert sum(r[2] for r in rows) == 390000000.0


def test_seed_function_called_from_main():
    mod = _load_seed()
    params = list(inspect.signature(getattr(mod, SEED_FN)).parameters)
    assert params == ["s", "org", "A"]
    assert SEED_FN + "(s, org, A)" in inspect.getsource(mod.main)
    assert "def seed_govcon_sec889_fascsa_attestations(s, org, A):" in SEED_PATH.read_text()


def test_seeded_rollup_math(monkeypatch):
    sm = _get(_seeded(monkeypatch))["summary"]
    assert sm["total_suppliers"] == 6
    assert sm["compliant"] == 2
    assert sm["at_risk"] == 2
    assert sm["non_compliant"] == 2
    assert sm["sec889_violations"] == 1
    assert sm["fascsa_hit_count"] == 1
    assert sm["fascsa_unscreened_count"] == 1
    assert sm["tiktok_or_kaspersky_violations"] == 1
    assert sm["stale_sam_rep_count"] == 1
    assert sm["missing_flowdown_count"] == 1
    assert sm["total_contract_value_usd"] == 390000000.0
    assert sm["at_risk_or_non_compliant_usd"] == 175000000.0
    assert sm["readiness_pct"] == 33.3


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_fpr01_fpr02(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "FPR-01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["supplier_tier"] == "prime" and a["sam_rep_age_days"] == 40
    assert a["contract_value_usd"] == 140000000.0
    b = _one(d, "FPR-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["supplier_tier"] == "oem_vendor" and b["sam_rep_age_days"] == 90
    assert b["sub_flowdown_clause_signed"] == 1
    assert b["contract_value_usd"] == 75000000.0


def test_seeded_at_risk_fpr03_stale_sam_rep(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "FPR-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_sam_rep"}
    assert x["supplier_tier"] == "tier1_sub" and x["sam_rep_age_days"] == 410 and x["stale_sam_rep"] is True
    assert x["fascsa_order_screened"] == 1 and x["missing_flowdown"] is False
    assert x["contract_value_usd"] == 48000000.0


def test_seeded_at_risk_fpr04_unscreened_and_missing_flowdown(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "FPR-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"fascsa_unscreened", "missing_flowdown"}
    assert x["supplier_tier"] == "tier2_sub" and x["fascsa_order_screened"] == 0
    assert x["sub_flowdown_clause_signed"] == 0 and x["sam_rep_age_days"] == 100
    assert x["contract_value_usd"] == 32000000.0


def test_seeded_non_compliant_fpr05_sec889_part_a_and_b(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "FPR-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"sec889_part_a_violation", "sec889_part_b_violation"}
    refs = {f["code"]: f["clause_ref"] for f in x["findings"]}
    assert refs["sec889_part_a_violation"] == "FAR 52.204-25(b)(1)"
    assert refs["sec889_part_b_violation"] == "FAR 52.204-25(b)(2)"
    assert x["sec889_violation"] is True and x["contract_value_usd"] == 54000000.0


def test_seeded_non_compliant_fpr06_fascsa_tiktok_kaspersky(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "FPR-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"fascsa_hit", "tiktok_violation", "kaspersky_violation"}
    refs = {f["code"]: f["clause_ref"] for f in x["findings"]}
    assert refs["fascsa_hit"] == "FAR 52.204-30"
    assert refs["tiktok_violation"] == "FAR 52.204-27"
    assert refs["kaspersky_violation"] == "FAR 52.204-23"
    assert x["supplier_tier"] == "saas_provider" and x["fascsa_hits"] == 1
    assert x["sec889_violation"] is False and x["tiktok_or_kaspersky_violation"] is True
    assert x["contract_value_usd"] == 41000000.0


def test_sec889_part_a_and_part_b_each_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("A-ONLY", {"sec889_part_a_compliant": 0}),
        ("B-ONLY", {"sec889_part_b_compliant": 0}),
        ("BOTH-OK", {}),
    ]))
    assert _one(d, "A-ONLY")["status"] == "non_compliant" and _codes(_one(d, "A-ONLY")) == {"sec889_part_a_violation"}
    assert _one(d, "B-ONLY")["status"] == "non_compliant" and _codes(_one(d, "B-ONLY")) == {"sec889_part_b_violation"}
    assert _one(d, "BOTH-OK")["status"] == "compliant"
    assert d["summary"]["sec889_violations"] == 2


def test_fascsa_hits_non_compliant_vs_unscreened_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("HIT", {"fascsa_hits": 2}),
        ("UNSCREENED", {"fascsa_order_screened": 0}),
        ("CLEAN", {}),
    ]))
    hit = _one(d, "HIT")
    assert hit["status"] == "non_compliant" and _codes(hit) == {"fascsa_hit"} and hit["fascsa_hits"] == 2
    un = _one(d, "UNSCREENED")
    assert un["status"] == "at_risk" and _codes(un) == {"fascsa_unscreened"}
    assert _one(d, "CLEAN")["status"] == "compliant"
    assert d["summary"]["fascsa_hit_count"] == 1 and d["summary"]["fascsa_unscreened_count"] == 1


def test_tiktok_and_kaspersky_each_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("TIKTOK", {"tiktok_52_204_27_compliant": 0}),
        ("KASP", {"kaspersky_52_204_23_compliant": 0}),
    ]))
    assert _one(d, "TIKTOK")["status"] == "non_compliant" and _codes(_one(d, "TIKTOK")) == {"tiktok_violation"}
    assert _one(d, "KASP")["status"] == "non_compliant" and _codes(_one(d, "KASP")) == {"kaspersky_violation"}
    assert d["summary"]["tiktok_or_kaspersky_violations"] == 2


def test_sam_rep_staleness_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D365", {"sam_annual_rep_date": _ago(365)}),
        ("D366", {"sam_annual_rep_date": _ago(366)}),
        ("MISSING", {"sam_annual_rep_date": None}),
        ("BAD", {"sam_annual_rep_date": "not-a-date"}),
    ]))
    assert _one(d, "D365")["status"] == "compliant" and _one(d, "D365")["stale_sam_rep"] is False
    for k in ("D366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_sam_rep"}, k
    assert _one(d, "MISSING")["sam_rep_age_days"] is None
    assert d["summary"]["stale_sam_rep_count"] == 3


def test_flowdown_rule_for_non_prime_and_prime_exemption(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("PRIME-NOFD", {"supplier_tier": "prime", "sub_flowdown_clause_signed": 0}),
        ("T1-NOFD", {"supplier_tier": "tier1_sub", "sub_flowdown_clause_signed": 0}),
        ("T2-NOFD", {"supplier_tier": "Tier2-Sub", "sub_flowdown_clause_signed": 0}),
        ("OEM-NOFD", {"supplier_tier": "oem_vendor", "sub_flowdown_clause_signed": 0}),
        ("SAAS-NOFD", {"supplier_tier": "saas_provider", "sub_flowdown_clause_signed": 0}),
        ("T1-FD", {"supplier_tier": "tier1_sub", "sub_flowdown_clause_signed": 1}),
    ]))
    assert _one(d, "PRIME-NOFD")["status"] == "compliant" and _one(d, "PRIME-NOFD")["missing_flowdown"] is False
    assert _one(d, "T1-FD")["status"] == "compliant"
    for k in ("T1-NOFD", "T2-NOFD", "OEM-NOFD", "SAAS-NOFD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"missing_flowdown"}, k
    assert _one(d, "T2-NOFD")["supplier_tier"] == "tier2_sub"
    assert d["summary"]["missing_flowdown_count"] == 4


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"kaspersky_52_204_23_compliant": 0, "fascsa_order_screened": 0, "sam_annual_rep_date": None,
                   "supplier_tier": "tier1_sub", "sub_flowdown_clause_signed": 0}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"kaspersky_violation", "fascsa_unscreened", "stale_sam_rep", "missing_flowdown"}
    assert d["summary"]["non_compliant"] == 1 and d["summary"]["at_risk"] == 0
    assert d["summary"]["at_risk_or_non_compliant_usd"] == 1000000.0


def test_supplier_tier_filter(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, supplier_tier="oem_vendor")
    assert sorted(_keys(d)) == ["FPR-02", "FPR-05"]
    assert d["summary"]["total_suppliers"] == 2 and d["filters"]["supplier_tier"] == "oem_vendor"
    assert d["summary"]["total_contract_value_usd"] == 129000000.0
    assert _keys(_get(client, supplier_tier="prime")) == ["FPR-01"]
    assert _get(client, supplier_tier="SaaS-Provider")["summary"]["total_suppliers"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["FPR-05", "FPR-06"]
    assert _keys(_get(client, status="at_risk")) == ["FPR-03", "FPR-04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["FPR-01", "FPR-02"] and d["summary"]["readiness_pct"] == 100.0
    assert _get(client, status="at-risk", supplier_tier="tier2_sub")["summary"]["total_suppliers"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", supplier_tier="nope")
    assert d["summary"]["total_suppliers"] == 6
    assert d["filters"] == {"supplier_tier": None, "status": None}


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, sec889_part_a_compliant=0)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert sorted(_keys(d)) == ["ORGB-01", "ORGB-02"] and d["org_id"] == 2
    assert d["summary"]["total_contract_value_usd"] == 10000.0
    _auth(monkeypatch, org=1)
    d1 = _get(TestClient(fastapi_app))
    assert _keys(d1) == ["ORGA-01"] and d1["summary"]["total_contract_value_usd"] == 1000000.0
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["summary"]["total_suppliers"] == 0


def test_existing_v2560_supply_chain_table_untouched(monkeypatch):
    kcontracts.ensure_govcon_sec889_fascsa_attestations_table()
    with conn() as c:
        cols = tuple(r[1] for r in c.execute("PRAGMA table_info(k_govcon_sec889_fascsa_attestations)").fetchall())
        before = c.execute("SELECT COUNT(*) FROM k_govcon_sec889_fascsa_attestations").fetchone()[0]
    assert "att_ref" in cols and "attestation_key" not in cols
    _seed_demo_rows()
    with conn() as c:
        after = c.execute("SELECT COUNT(*) FROM k_govcon_sec889_fascsa_attestations").fetchone()[0]
    assert after == before


def test_scope_requested_is_compliance_read(monkeypatch):
    with conn() as c:
        _reset(c)
    seen = _auth(monkeypatch, org=1)
    _get(TestClient(fastapi_app))
    assert seen == ["compliance:read"]


def test_api_spec_presence_and_no_overlap():
    assert KEY in apispec.PUBLIC
    assert apispec.PUBLIC[KEY]["scope"] == "compliance:read"
    assert KEY in apispec._EXTRA_TREES
    assert KEY in apispec.SINGLE_OBJECTS
    assert ("GET", OLD_URL) in apispec.PUBLIC and OLD_URL != URL
    src = (ROOT / "app/p4/apispec.py").read_text()
    assert src.count("SINGLE_OBJECTS = ") == 1
    assert URL in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert URL in (ROOT / "docs/api/README.md").read_text()


def test_findings_are_flat_and_reference_clauses(monkeypatch):
    d = _get(_seeded(monkeypatch))
    assert d["findings"]
    for f in d["findings"]:
        assert set(f) == {"code", "severity", "attestation_key", "vendor_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
    assert {f["attestation_key"] for f in d["findings"]} == {"FPR-03", "FPR-04", "FPR-05", "FPR-06"}
    assert d["findings"][0]["attestation_key"] == "FPR-05"
    assert set(CLAUSE_REFS) <= {f["clause_ref"] for f in d["findings"]}
    assert d["clause_refs"] == CLAUSE_REFS


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py",
                "tests/test_v2810_govcon_sec889_fascsa_prohibited_tech_audit.py"):
        src = (ROOT / rel).read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_sec889_fascsa_prohibited_tech_audit)
    assert "FROM k_govcon_sec889_fascsa_prohibited_tech_attestations WHERE org_id = ?" in src
    assert "ensure_govcon_sec889_fascsa_prohibited_tech_table()" not in src
