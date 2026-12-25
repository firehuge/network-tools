"""Tests for v20.80 Enterprise SOX 404 ITGC / PCAOB AS 2201 Change-Management, Quarterly User Access Review (UAR), Privileged Access & Segregation-of-Duties (SoD) Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2080_sox_itgc_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/sox404-itgc-pcaob-sod-uar-audit"
TABLE = "k_sox_itgc_financial_apps"
BANNED = "c" + "ov"
MARKER = "# ---------------- v20.80 enterprise SOX 404 ITGC / PCAOB AS 2201"
COLUMNS = (
    "id", "org_id", "app_code", "app_name", "app_tier", "deployment_model", "sod_enforced",
    "change_approval_ticket_enforced", "terminated_user_24h_revoked", "privileged_session_logged",
    "open_material_weaknesses", "open_significant_deficiencies", "unapproved_prod_changes",
    "itgc_key_controls_effective_pct", "last_quarterly_uar_date", "owner_team", "notes",
    "created_at", "updated_at",
)
SUMMARY_KEYS = (
    "total_apps", "pass_count", "warn_count", "fail_count", "sod_bypass_count", "change_gate_missing_count",
    "leaver_revocation_gap_count", "priv_logging_gap_count", "apps_with_material_weakness",
    "total_material_weaknesses", "total_significant_deficiencies", "total_unapproved_prod_changes",
    "avg_itgc_effective_pct", "overall_status", "compliance_crosswalk",
)
CROSSWALK = [
    "SOX-SEC-404-ITGC", "PCAOB-AS-2201", "COSO-2013-ICIF", "COBIT-2019-BAI06-CHG",
    "COBIT-2019-DSS05-IAM", "SEC-ITEM-308-ICFR",
]
SEED_CODES = ["SOX-01", "SOX-02", "SOX-03", "SOX-04", "SOX-05", "SOX-06"]
TIERS = {"erp_general_ledger", "billing_revenue", "payroll_hris", "treasury_banking", "financial_consolidation"}
BOOLS = ("sod_enforced", "change_approval_ticket_enforced", "terminated_user_24h_revoked", "privileged_session_logged")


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
    kcontracts.ensure_sox_itgc_financial_apps_table()
    c.execute("DELETE FROM k_sox_itgc_financial_apps")


def _app(c, code, name="Generic Financial Application", **kw):
    row = dict(
        org_id=1, app_code=code, app_name=name, app_tier="erp_general_ledger", deployment_model="hybrid_erp",
        sod_enforced=1, change_approval_ticket_enforced=1, terminated_user_24h_revoked=1,
        privileged_session_logged=1, open_material_weaknesses=0, open_significant_deficiencies=0,
        unapproved_prod_changes=0, itgc_key_controls_effective_pct=100.0,
        last_quarterly_uar_date=_ago(10), owner_team="Financial Systems", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_sox_itgc_financial_apps(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(z for z in d["apps"] if z["app_code"] == code)


def _codes(d):
    return [x["app_code"] for x in d["apps"]]


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2080_sox_itgc", ROOT / "scripts" / "seed_full_demo.py")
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
        mod.seed_2080_sox_itgc_financial_apps_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_sox_itgc_financial_apps ORDER BY app_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_sox_itgc_financial_apps(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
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
    assert "ensure_sox_itgc_financial_apps_table()" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.SOX_ITGC_FINANCIAL_APPS_SCHEMA)
    scratch.executescript(kcontracts.SOX_ITGC_FINANCIAL_APPS_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_sox_itgc_financial_apps)").fetchall()]
    scratch.execute("INSERT INTO k_sox_itgc_financial_apps(org_id, app_code, app_name, app_tier, deployment_model) VALUES(1, 'U-1', 'Unique One', 'erp_general_ledger', 'hybrid_erp')")
    scratch.execute("INSERT INTO k_sox_itgc_financial_apps(org_id, app_code, app_name, app_tier, deployment_model) VALUES(2, 'U-1', 'Other Org', 'erp_general_ledger', 'hybrid_erp')")
    try:
        scratch.execute("INSERT INTO k_sox_itgc_financial_apps(org_id, app_code, app_name, app_tier, deployment_model) VALUES(1, 'U-1', 'Unique Two', 'erp_general_ledger', 'hybrid_erp')")
        dup = False
    except sqlite3.IntegrityError:
        dup = True
    defaults = scratch.execute("SELECT sod_enforced, itgc_key_controls_effective_pct, owner_team, notes FROM k_sox_itgc_financial_apps WHERE org_id=1").fetchone()
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    assert tuple(defaults) == (0, 0.0, "", "")
    block = src[src.index(MARKER):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block and 'f"ALTER' not in block
    assert 'authenticate(request, "compliance:read")' in block
    assert "date.today()" in block and "utcnow" not in block


def test_empty_org_zero_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_sox_itgc_financial_apps_table()
        c.execute("DROP TABLE IF EXISTS k_sox_itgc_financial_apps")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_apps"] == 0 and s["overall_status"] == "pass"
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k not in ("overall_status", "compliance_crosswalk"))
    assert s["compliance_crosswalk"] == CROSSWALK
    assert d["apps"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_sox_itgc_financial_apps)").fetchall()}
    assert cols == set(COLUMNS)
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "No findings." in r.text and "Applications audited: 0" in r.text


def test_seeded_demo_idempotent_and_verdicts(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows(runs=3)
    with td:
        assert [r["app_code"] for r in rows] == SEED_CODES
        assert {r["app_tier"] for r in rows} == TIERS
        main_src = inspect.getsource(mod.main)
        assert "seed_2080_sox_itgc_financial_apps_demo(s, org, A)" in main_src
        assert main_src.index("seed_2060_cmmc_cui_enclaves_demo(s, org, A)") < main_src.index("seed_2080_sox_itgc_financial_apps_demo(s, org, A)")
    d = _get(TestClient(fastapi_app))
    m = {x["app_code"]: x for x in d["apps"]}
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_apps"] == 6
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    a1 = m["SOX-01"]
    assert a1["status"] == "fail" and a1["app_tier"] == "erp_general_ledger"
    assert a1["sod_enforced"] == 0 and a1["open_material_weaknesses"] == 1 and a1["unapproved_prod_changes"] == 2
    assert "sod_bypass_detected" in a1["gaps"] and "material_weakness_open" in a1["gaps"]
    assert "unapproved_prod_change_detected" in a1["gaps"]
    a2 = m["SOX-02"]
    assert a2["status"] == "fail" and a2["app_tier"] == "billing_revenue"
    assert a2["terminated_user_24h_revoked"] == 0 and a2["uar_age_days"] == 112
    assert a2["itgc_key_controls_effective_pct"] == 86.5
    assert "leaver_24h_revocation_failed" in a2["gaps"] and "quarterly_uar_overdue" in a2["gaps"]
    assert "itgc_effectiveness_critical" in a2["gaps"]
    a3 = m["SOX-03"]
    assert a3["status"] == "warn" and a3["app_tier"] == "payroll_hris"
    assert a3["open_significant_deficiencies"] == 2 and a3["itgc_key_controls_effective_pct"] == 95.0
    assert a3["gaps"] == ["itgc_effectiveness_partial", "significant_deficiency_open"]
    a4 = m["SOX-04"]
    assert a4["status"] == "warn" and a4["app_tier"] == "treasury_banking"
    assert a4["uar_age_days"] == 88 and a4["gaps"] == ["quarterly_uar_due_soon"]
    a5 = m["SOX-05"]
    assert a5["status"] == "pass" and a5["app_tier"] == "financial_consolidation"
    assert a5["itgc_key_controls_effective_pct"] == 100.0 and a5["uar_age_days"] == 25 and a5["gaps"] == []
    a6 = m["SOX-06"]
    assert a6["status"] == "pass" and a6["app_tier"] == "erp_general_ledger"
    assert a6["itgc_key_controls_effective_pct"] == 98.0 and a6["uar_age_days"] == 80 and a6["gaps"] == []
    assert all(a6[k] == 1 for k in BOOLS)
    assert a6["open_material_weaknesses"] == 0 and a6["open_significant_deficiencies"] == 0
    assert a6["unapproved_prod_changes"] == 0
    assert s["overall_status"] == "fail"
    assert s["sod_bypass_count"] == 1 and s["change_gate_missing_count"] == 0
    assert s["leaver_revocation_gap_count"] == 1 and s["priv_logging_gap_count"] == 0
    assert s["apps_with_material_weakness"] == 1 and s["total_material_weaknesses"] == 1
    assert s["total_significant_deficiencies"] == 2 and s["total_unapproved_prod_changes"] == 2
    exp = round(sum(r["itgc_key_controls_effective_pct"] for r in rows) / 6, 1)
    assert s["avg_itgc_effective_pct"] == exp
    assert d["as_of_date"] == dt.date.today().isoformat()

    mod2 = _load_seed()
    with tempfile.TemporaryDirectory() as t2:
        db = os.path.join(t2, "demo.db")
        sqlite3.connect(db).close()
        sd = mod2.Seeder(db)
        mod2.seed_2080_sox_itgc_financial_apps_demo(sd, 1, {})
        first = [tuple(r) for r in sd.db.execute("SELECT * FROM k_sox_itgc_financial_apps ORDER BY app_code").fetchall()]
        mod2.seed_2080_sox_itgc_financial_apps_demo(sd, 1, {})
        mod2.seed_2080_sox_itgc_financial_apps_demo(sd, 1, {})
        again = [tuple(r) for r in sd.db.execute("SELECT * FROM k_sox_itgc_financial_apps ORDER BY app_code").fetchall()]
        sd.db.close()
    assert len(first) == 6 and first == again


def test_all_seven_filters(monkeypatch):
    seen = _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    client = TestClient(fastapi_app)
    assert _codes(_get(client, app_tier="erp_general_ledger")) == ["SOX-01", "SOX-06"]
    assert _codes(_get(client, app_tier="BILLING_REVENUE")) == ["SOX-02"]
    assert _codes(_get(client, app_tier="payroll_hris")) == ["SOX-03"]
    assert _codes(_get(client, app_tier="treasury_banking")) == ["SOX-04"]
    assert _codes(_get(client, app_tier="financial_consolidation")) == ["SOX-05"]
    models = {}
    for r in rows:
        models.setdefault(r["deployment_model"], []).append(r["app_code"])
    for model, codes in models.items():
        assert _codes(_get(client, deployment_model=model)) == sorted(codes), model
    assert _codes(_get(client, deployment_model=rows[1]["deployment_model"].upper())) == sorted(models[rows[1]["deployment_model"]])
    assert _codes(_get(client, status="fail")) == ["SOX-01", "SOX-02"]
    assert _codes(_get(client, status="warn")) == ["SOX-03", "SOX-04"]
    assert _codes(_get(client, status="pass")) == ["SOX-05", "SOX-06"]
    for v in ("1", "true", "yes"):
        d = _get(client, sod_enforced_only=v)
        assert _codes(d) == ["SOX-02", "SOX-03", "SOX-04", "SOX-05", "SOX-06"], v
        assert d["filters"]["sod_enforced_only"] is True
    for v in ("1", "true", "yes"):
        d = _get(client, material_weakness_only=v)
        assert _codes(d) == ["SOX-01"], v
        assert d["filters"]["material_weakness_only"] is True
    for v in ("1", "true", "yes"):
        d = _get(client, unapproved_changes_only=v)
        assert _codes(d) == ["SOX-01"], v
        assert d["filters"]["unapproved_changes_only"] is True
    d = _get(client, app_tier="bogus", deployment_model="bogus", status="bogus",
             sod_enforced_only="0", material_weakness_only="no", unapproved_changes_only="false")
    assert d["summary"]["total_apps"] == 6
    assert d["filters"]["app_tier"] is None and d["filters"]["sod_enforced_only"] is None
    d = _get(client, status="pass", app_tier="erp_general_ledger")
    assert _codes(d) == ["SOX-06"]
    r = client.get(URL, params={"format": "md", "status": "pass"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/markdown")
    assert "SOX-05" in r.text and "SOX-06" in r.text and "SOX-01" not in r.text
    r = client.get(URL, params={"format": "json"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/json")
    assert seen and seen[-1] == "compliance:read"


def test_exact_boundary_conditions(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _app(c, "B-EXACT", itgc_key_controls_effective_pct=98.0, last_quarterly_uar_date=_ago(80))
        _app(c, "B-PCT979", itgc_key_controls_effective_pct=97.9)
        _app(c, "B-PCT90", itgc_key_controls_effective_pct=90.0)
        _app(c, "B-PCT899", itgc_key_controls_effective_pct=89.9)
        _app(c, "B-AGE81", last_quarterly_uar_date=_ago(81))
        _app(c, "B-AGE95", last_quarterly_uar_date=_ago(95))
        _app(c, "B-AGE96", last_quarterly_uar_date=_ago(96))
        _app(c, "B-NODATE", last_quarterly_uar_date=None)
        _app(c, "B-BADDATE", last_quarterly_uar_date="not-a-date")
    d = _get(TestClient(fastapi_app))
    x = _one(d, "B-EXACT")
    assert x["status"] == "pass" and x["gaps"] == [] and x["itgc_key_controls_effective_pct"] == 98.0
    assert x["uar_age_days"] == 80 and all(x[k] == 1 for k in BOOLS)
    assert _one(d, "B-PCT979")["status"] == "warn" and _one(d, "B-PCT979")["gaps"] == ["itgc_effectiveness_partial"]
    assert _one(d, "B-PCT90")["status"] == "warn" and _one(d, "B-PCT90")["gaps"] == ["itgc_effectiveness_partial"]
    assert _one(d, "B-PCT899")["status"] == "fail" and _one(d, "B-PCT899")["gaps"] == ["itgc_effectiveness_critical"]
    assert _one(d, "B-AGE81")["status"] == "warn" and _one(d, "B-AGE81")["gaps"] == ["quarterly_uar_due_soon"]
    assert _one(d, "B-AGE95")["status"] == "warn" and _one(d, "B-AGE95")["uar_age_days"] == 95
    assert _one(d, "B-AGE95")["gaps"] == ["quarterly_uar_due_soon"]
    assert _one(d, "B-AGE96")["status"] == "fail" and "quarterly_uar_overdue" in _one(d, "B-AGE96")["gaps"]
    assert _one(d, "B-NODATE")["status"] == "fail" and _one(d, "B-NODATE")["uar_age_days"] is None
    assert "quarterly_uar_overdue" in _one(d, "B-NODATE")["gaps"]
    assert _one(d, "B-BADDATE")["status"] == "fail" and _one(d, "B-BADDATE")["uar_age_days"] is None


def test_gap_flags_for_sox_itgc_failures(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _app(c, "G-OK")
        _app(c, "G-SOD", sod_enforced=0)
        _app(c, "G-CHG", change_approval_ticket_enforced=0)
        _app(c, "G-LEAVER", terminated_user_24h_revoked=0)
        _app(c, "G-PRIV", privileged_session_logged=0)
        _app(c, "G-MW", open_material_weaknesses=2)
        _app(c, "G-UNAPP", unapproved_prod_changes=3)
        _app(c, "G-SD", open_significant_deficiencies=1)
        _app(c, "G-PCT", itgc_key_controls_effective_pct=50.0)
        _app(c, "G-UAR", last_quarterly_uar_date=_ago(120))
        _app(c, "G-MIXED", sod_enforced=0, itgc_key_controls_effective_pct=95.0,
             last_quarterly_uar_date=_ago(85), open_significant_deficiencies=1)
    d = _get(TestClient(fastapi_app))
    assert _one(d, "G-OK")["status"] == "pass" and _one(d, "G-OK")["gaps"] == []
    for code, gap in (("G-SOD", "sod_bypass_detected"), ("G-CHG", "change_approval_gate_missing"),
                      ("G-LEAVER", "leaver_24h_revocation_failed"), ("G-PRIV", "privileged_session_audit_missing"),
                      ("G-MW", "material_weakness_open"), ("G-UNAPP", "unapproved_prod_change_detected"),
                      ("G-PCT", "itgc_effectiveness_critical"), ("G-UAR", "quarterly_uar_overdue")):
        x = _one(d, code)
        assert x["status"] == "fail" and gap in x["gaps"], code
    sd = _one(d, "G-SD")
    assert sd["status"] == "warn" and sd["gaps"] == ["significant_deficiency_open"]
    mixed = _one(d, "G-MIXED")
    assert mixed["status"] == "fail"
    assert "sod_bypass_detected" in mixed["gaps"]
    assert "itgc_effectiveness_partial" in mixed["gaps"]
    assert "quarterly_uar_due_soon" in mixed["gaps"]
    assert "significant_deficiency_open" in mixed["gaps"]
    s = d["summary"]
    assert s["sod_bypass_count"] == 2 and s["change_gate_missing_count"] == 1
    assert s["leaver_revocation_gap_count"] == 1 and s["priv_logging_gap_count"] == 1
    assert s["apps_with_material_weakness"] == 1 and s["total_material_weaknesses"] == 2
    assert s["total_significant_deficiencies"] == 2 and s["total_unapproved_prod_changes"] == 3
    assert s["overall_status"] == "fail"
    client = TestClient(fastapi_app)
    assert "G-SOD" not in _codes(_get(client, sod_enforced_only="1"))
    assert "G-OK" in _codes(_get(client, sod_enforced_only="yes"))
    assert _codes(_get(client, material_weakness_only="true")) == ["G-MW"]
    assert _codes(_get(client, unapproved_changes_only="1")) == ["G-UNAPP"]


def test_warn_only_overall_status(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _app(c, "W-01", open_significant_deficiencies=1)
        _app(c, "W-02")
    d = _get(TestClient(fastapi_app))
    assert d["summary"]["overall_status"] == "warn"
    assert (d["summary"]["fail_count"], d["summary"]["warn_count"], d["summary"]["pass_count"]) == (0, 1, 1)


def test_multi_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _app(c, "A-01", org_id=1)
        _app(c, "A-02", org_id=1, open_material_weaknesses=1)
        _app(c, "B-01", org_id=2, sod_enforced=0)
        _app(c, "B-02", org_id=2)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert _codes(d) == ["B-01", "B-02"]
    assert d["summary"]["total_apps"] == 2 and d["summary"]["apps_with_material_weakness"] == 0
    assert d["summary"]["sod_bypass_count"] == 1
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert "B-01" in r.text and "A-01" not in r.text and "A-02" not in r.text
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _codes(d) == ["A-01", "A-02"]
    assert d["summary"]["apps_with_material_weakness"] == 1


def test_markdown_report(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "mmit-sox404-itgc-pcaob-sod-uar-audit.md" in r.headers.get("content-disposition", "")
    txt = r.text
    assert txt.startswith("# Enterprise SOX 404 ITGC / PCAOB AS 2201 Change-Management")
    assert "## Summary" in txt and "## Applications" in txt and "| Application | Name |" in txt
    assert "Applications audited: 6 (pass 2, warn 2, fail 2)" in txt
    for code in SEED_CODES:
        assert code in txt
    assert "## Findings" in txt and "sod_bypass_detected" in txt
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
    assert "sox404-itgc-pcaob-sod-uar-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "sox404-itgc-pcaob-sod-uar-audit" in (ROOT / "docs/api/README.md").read_text()
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index(MARKER):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_2080_sox_itgc_financial_apps_demo"):seed_src.index("\ndef main(argv=None):")]
    spec_lines = "\n".join(l for l in spec_src.splitlines()
                            if "contracts/sox404-itgc-pcaob-sod-uar-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = Path(__file__).read_text()
    for blob in (txt, seed_src, spec_lines, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
