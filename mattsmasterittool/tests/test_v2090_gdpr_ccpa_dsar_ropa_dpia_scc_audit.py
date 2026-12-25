"""Tests for v20.90 Enterprise GDPR / CCPA-CPRA / US State Privacy DSAR 30-Day SLA, Art. 30 ROPA, Art. 35 DPIA, 72-Hour Supervisory-Authority Breach Notice & Cross-Border SCC/TIA Transfer Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2090_privacy_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/gdpr-ccpa-dsar-ropa-dpia-scc-audit"
TABLE = "k_privacy_ropa_dsar_systems"
BANNED = "c" + "ov"
MARKER = "# ---------------- v20.90 enterprise GDPR / CCPA-CPRA / US state privacy"
COLUMNS = (
    "id", "org_id", "system_code", "system_name", "jurisdiction_scope", "data_category", "data_subject_records",
    "ropa_art30_current", "dpia_art35_completed", "scc_tia_transfer_valid", "breach_72h_runbook_tested",
    "dsar_overdue_30d_count", "dsar_open_pending_count", "retention_purge_automated_pct", "last_dpia_review_date",
    "dpo_owner", "notes", "created_at", "updated_at",
)
SUMMARY_KEYS = (
    "total_systems", "total_data_subject_records", "pass_count", "warn_count", "fail_count", "ropa_stale_count",
    "dpia_incomplete_count", "scc_invalid_count", "breach_runbook_gap_count", "systems_with_overdue_dsar",
    "total_dsar_overdue_30d", "total_dsar_open_pending", "avg_retention_purge_pct", "overall_status",
    "compliance_crosswalk",
)
CROSSWALK = [
    "GDPR-ART30-ROPA", "GDPR-ART35-DPIA", "GDPR-ART33-72H-BREACH", "GDPR-ART46-SCC-TIA",
    "GDPR-ART15-17-DSAR", "CCPA-CPRA-1798.105", "US-STATE-PRIVACY-DSAR", "ISO-27701-PIMS",
]
SEED_CODES = ["PRV-01", "PRV-02", "PRV-03", "PRV-04", "PRV-05", "PRV-06"]
JURISDICTIONS = {"eu_uk_gdpr", "us_ccpa_cpra", "global_multi_regime", "us_state_privacy", "apac_cross_border"}
INSERT_SQL = (
    "INSERT INTO k_privacy_ropa_dsar_systems(org_id, system_code, system_name, jurisdiction_scope, data_category, "
    "data_subject_records, ropa_art30_current, dpia_art35_completed, scc_tia_transfer_valid, "
    "breach_72h_runbook_tested, dsar_overdue_30d_count, dsar_open_pending_count, retention_purge_automated_pct, "
    "last_dpia_review_date, dpo_owner, notes, created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
)
INSERT_COLS = (
    "org_id", "system_code", "system_name", "jurisdiction_scope", "data_category", "data_subject_records",
    "ropa_art30_current", "dpia_art35_completed", "scc_tia_transfer_valid", "breach_72h_runbook_tested",
    "dsar_overdue_30d_count", "dsar_open_pending_count", "retention_purge_automated_pct", "last_dpia_review_date",
    "dpo_owner", "notes", "created_at", "updated_at",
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
    kcontracts.ensure_privacy_ropa_dsar_systems_table()
    c.execute("DELETE FROM k_privacy_ropa_dsar_systems")


def _system(c, code, name="Generic Privacy System", **kw):
    row = dict(
        org_id=1, system_code=code, system_name=name, jurisdiction_scope="eu_uk_gdpr", data_category="customer_pii",
        data_subject_records=1000, ropa_art30_current=1, dpia_art35_completed=1, scc_tia_transfer_valid=1,
        breach_72h_runbook_tested=1, dsar_overdue_30d_count=0, dsar_open_pending_count=0,
        retention_purge_automated_pct=99.0, last_dpia_review_date=_ago(10), dpo_owner="Privacy Office", notes="",
    )
    row.update(kw)
    c.execute(
        "INSERT INTO k_privacy_ropa_dsar_systems(org_id, system_code, system_name, jurisdiction_scope, data_category, "
        "data_subject_records, ropa_art30_current, dpia_art35_completed, scc_tia_transfer_valid, "
        "breach_72h_runbook_tested, dsar_overdue_30d_count, dsar_open_pending_count, retention_purge_automated_pct, "
        "last_dpia_review_date, dpo_owner, notes) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        tuple(row[k] for k in INSERT_COLS[:16]),
    )


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(z for z in d["systems"] if z["system_code"] == code)


def _codes(d):
    return [x["system_code"] for x in d["systems"]]


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2090_privacy", ROOT / "scripts" / "seed_full_demo.py")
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
        mod.seed_2090_privacy_ropa_dsar_systems_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_privacy_ropa_dsar_systems ORDER BY system_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            c.execute(INSERT_SQL, tuple(r[k] for k in INSERT_COLS))
    return mod, rows, td


def test_auth_scope_and_schema_in_migrate(monkeypatch):
    assert TestClient(fastapi_app).get(URL).status_code in (401, 403)
    seen = _auth(monkeypatch)
    _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "ensure_privacy_ropa_dsar_systems_table()" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.PRIVACY_ROPA_DSAR_SYSTEMS_SCHEMA)
    scratch.executescript(kcontracts.PRIVACY_ROPA_DSAR_SYSTEMS_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_privacy_ropa_dsar_systems)").fetchall()]
    scratch.execute("INSERT INTO k_privacy_ropa_dsar_systems(org_id, system_code, system_name, jurisdiction_scope, data_category) VALUES(1, 'U-1', 'Unique One', 'eu_uk_gdpr', 'customer_pii')")
    scratch.execute("INSERT INTO k_privacy_ropa_dsar_systems(org_id, system_code, system_name, jurisdiction_scope, data_category) VALUES(2, 'U-1', 'Other Org', 'eu_uk_gdpr', 'customer_pii')")
    try:
        scratch.execute("INSERT INTO k_privacy_ropa_dsar_systems(org_id, system_code, system_name, jurisdiction_scope, data_category) VALUES(1, 'U-1', 'Unique Two', 'eu_uk_gdpr', 'customer_pii')")
        dup = False
    except sqlite3.IntegrityError:
        dup = True
    defaults = scratch.execute("SELECT data_subject_records, ropa_art30_current, retention_purge_automated_pct, dpo_owner FROM k_privacy_ropa_dsar_systems WHERE org_id=1").fetchone()
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    assert tuple(defaults) == (0, 0, 0.0, "")
    block = src[src.index(MARKER):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block and 'f"ALTER' not in block
    assert 'authenticate(request, "compliance:read")' in block
    assert "date.today()" in block and "utcnow" not in block


def test_empty_org_zero_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_privacy_ropa_dsar_systems_table()
        c.execute("DROP TABLE IF EXISTS k_privacy_ropa_dsar_systems")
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
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_privacy_ropa_dsar_systems)").fetchall()}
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
        assert {r["jurisdiction_scope"] for r in rows} == JURISDICTIONS
        main_src = inspect.getsource(mod.main)
        assert "seed_2090_privacy_ropa_dsar_systems_demo(s, org, A)" in main_src
        assert main_src.index("seed_2060_cmmc_cui_enclaves_demo(s, org, A)") < main_src.index("seed_2090_privacy_ropa_dsar_systems_demo(s, org, A)")
    d = _get(TestClient(fastapi_app))
    m = {x["system_code"]: x for x in d["systems"]}
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_systems"] == 6
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["PRV-01"]["status"] == "fail" and m["PRV-01"]["jurisdiction_scope"] == "eu_uk_gdpr"
    assert m["PRV-01"]["dsar_overdue_30d_count"] == 3
    assert m["PRV-01"]["scc_tia_transfer_valid"] == 0 and m["PRV-01"]["dpia_art35_completed"] == 0
    assert m["PRV-02"]["status"] == "fail" and m["PRV-02"]["jurisdiction_scope"] == "global_multi_regime"
    assert m["PRV-02"]["ropa_art30_current"] == 0 and m["PRV-02"]["breach_72h_runbook_tested"] == 0
    assert m["PRV-02"]["dpia_age_days"] == 400 and m["PRV-02"]["retention_purge_automated_pct"] == 78.5
    assert m["PRV-03"]["status"] == "warn" and m["PRV-03"]["jurisdiction_scope"] == "us_ccpa_cpra"
    assert m["PRV-03"]["dsar_open_pending_count"] == 16 and m["PRV-03"]["retention_purge_automated_pct"] == 91.0
    assert m["PRV-04"]["status"] == "warn" and m["PRV-04"]["jurisdiction_scope"] == "us_state_privacy"
    assert m["PRV-04"]["dpia_age_days"] == 345
    assert m["PRV-05"]["status"] == "pass" and m["PRV-05"]["jurisdiction_scope"] == "apac_cross_border"
    assert m["PRV-05"]["retention_purge_automated_pct"] == 99.5 and m["PRV-05"]["dpia_age_days"] == 40
    assert m["PRV-05"]["dsar_open_pending_count"] == 2
    assert m["PRV-06"]["status"] == "pass" and m["PRV-06"]["jurisdiction_scope"] == "eu_uk_gdpr"
    assert s["overall_status"] == "fail"
    assert set(m["PRV-01"]["gaps"]) == {"dpia_art35_incomplete", "cross_border_scc_tia_invalid", "dsar_30d_sla_breached"}
    assert set(m["PRV-02"]["gaps"]) == {"ropa_art30_missing_or_stale", "breach_72h_runbook_untested",
                                        "retention_purge_automation_critical", "dpia_annual_review_overdue"}
    assert set(m["PRV-03"]["gaps"]) == {"retention_purge_automation_partial", "dsar_backlog_elevated"}
    assert m["PRV-04"]["gaps"] == ["dpia_review_due_soon"]
    assert m["PRV-05"]["gaps"] == [] and m["PRV-06"]["gaps"] == []
    assert m["PRV-06"]["retention_purge_automated_pct"] == 95.0 and m["PRV-06"]["dpia_age_days"] == 330
    assert all(m["PRV-06"][k] == 1 for k in ("ropa_art30_current", "dpia_art35_completed", "scc_tia_transfer_valid", "breach_72h_runbook_tested"))
    assert m["PRV-06"]["dsar_overdue_30d_count"] == 0 and m["PRV-06"]["dsar_open_pending_count"] == 10
    assert s["ropa_stale_count"] == 1 and s["dpia_incomplete_count"] == 1
    assert s["scc_invalid_count"] == 1 and s["breach_runbook_gap_count"] == 1
    assert s["systems_with_overdue_dsar"] == 1 and s["total_dsar_overdue_30d"] == 3
    assert s["total_dsar_open_pending"] == sum(r["dsar_open_pending_count"] for r in rows)
    assert s["total_data_subject_records"] == sum(r["data_subject_records"] for r in rows)
    exp = round(sum(r["retention_purge_automated_pct"] for r in rows) / 6, 1)
    assert s["avg_retention_purge_pct"] == exp
    assert d["as_of_date"] == dt.date.today().isoformat()

    mod2 = _load_seed()
    with tempfile.TemporaryDirectory() as t2:
        db = os.path.join(t2, "demo.db")
        sqlite3.connect(db).close()
        sd = mod2.Seeder(db)
        mod2.seed_2090_privacy_ropa_dsar_systems_demo(sd, 1, {})
        first = [tuple(r) for r in sd.db.execute("SELECT * FROM k_privacy_ropa_dsar_systems ORDER BY system_code").fetchall()]
        mod2.seed_2090_privacy_ropa_dsar_systems_demo(sd, 1, {})
        mod2.seed_2090_privacy_ropa_dsar_systems_demo(sd, 1, {})
        again = [tuple(r) for r in sd.db.execute("SELECT * FROM k_privacy_ropa_dsar_systems ORDER BY system_code").fetchall()]
        sd.db.close()
    assert len(first) == 6 and first == again


def test_all_seven_filters(monkeypatch):
    seen = _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    client = TestClient(fastapi_app)
    assert _codes(_get(client, jurisdiction_scope="eu_uk_gdpr")) == ["PRV-01", "PRV-06"]
    assert _codes(_get(client, jurisdiction_scope="US_CCPA_CPRA")) == ["PRV-03"]
    assert _codes(_get(client, jurisdiction_scope="global_multi_regime")) == ["PRV-02"]
    assert _codes(_get(client, jurisdiction_scope="us_state_privacy")) == ["PRV-04"]
    assert _codes(_get(client, jurisdiction_scope="apac_cross_border")) == ["PRV-05"]
    cats = {}
    for r in rows:
        cats.setdefault(r["data_category"], []).append(r["system_code"])
    for cat, codes in cats.items():
        assert _codes(_get(client, data_category=cat)) == codes, cat
    assert _codes(_get(client, data_category="EMPLOYEE_HR_PII")) == ["PRV-02"]
    assert _codes(_get(client, status="fail")) == ["PRV-01", "PRV-02"]
    assert _codes(_get(client, status="warn")) == ["PRV-03", "PRV-04"]
    assert _codes(_get(client, status="pass")) == ["PRV-05", "PRV-06"]
    for v in ("1", "true", "yes"):
        d = _get(client, dsar_overdue_only=v)
        assert _codes(d) == ["PRV-01"], v
        assert d["filters"]["dsar_overdue_only"] is True
    for v in ("1", "true", "yes"):
        d = _get(client, scc_valid_only=v)
        assert _codes(d) == ["PRV-02", "PRV-03", "PRV-04", "PRV-05", "PRV-06"], v
        assert d["filters"]["scc_valid_only"] is True
    for v in ("1", "true", "yes"):
        d = _get(client, dpia_completed_only=v)
        assert _codes(d) == ["PRV-02", "PRV-03", "PRV-04", "PRV-05", "PRV-06"], v
        assert d["filters"]["dpia_completed_only"] is True
    d = _get(client, jurisdiction_scope="bogus", data_category="bogus", status="bogus",
             dsar_overdue_only="0", scc_valid_only="no", dpia_completed_only="false")
    assert d["summary"]["total_systems"] == 6
    assert d["filters"]["jurisdiction_scope"] is None and d["filters"]["dsar_overdue_only"] is None
    d = _get(client, status="pass", jurisdiction_scope="eu_uk_gdpr")
    assert _codes(d) == ["PRV-06"]
    r = client.get(URL, params={"format": "md", "status": "pass"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/markdown")
    assert "PRV-05" in r.text and "PRV-06" in r.text and "PRV-01" not in r.text
    r = client.get(URL, params={"format": "json"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/json")
    assert seen and seen[-1] == "compliance:read"


def test_exact_boundary_conditions(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _system(c, "B-EXACT", retention_purge_automated_pct=95.0, last_dpia_review_date=_ago(330), dsar_open_pending_count=10)
        _system(c, "B-RET949", retention_purge_automated_pct=94.9)
        _system(c, "B-RET85", retention_purge_automated_pct=85.0)
        _system(c, "B-RET849", retention_purge_automated_pct=84.9)
        _system(c, "B-OPEN11", dsar_open_pending_count=11)
        _system(c, "B-AGE331", last_dpia_review_date=_ago(331))
        _system(c, "B-AGE365", last_dpia_review_date=_ago(365))
        _system(c, "B-AGE366", last_dpia_review_date=_ago(366))
        _system(c, "B-NODATE", last_dpia_review_date=None)
        _system(c, "B-BADDATE", last_dpia_review_date="not-a-date")
    d = _get(TestClient(fastapi_app))
    x = _one(d, "B-EXACT")
    assert x["status"] == "pass" and x["gaps"] == [] and x["retention_purge_automated_pct"] == 95.0
    assert x["dpia_age_days"] == 330 and x["dsar_open_pending_count"] == 10
    assert _one(d, "B-RET949")["status"] == "warn" and _one(d, "B-RET949")["gaps"] == ["retention_purge_automation_partial"]
    assert _one(d, "B-RET85")["status"] == "warn" and _one(d, "B-RET85")["gaps"] == ["retention_purge_automation_partial"]
    assert _one(d, "B-RET849")["status"] == "fail" and _one(d, "B-RET849")["gaps"] == ["retention_purge_automation_critical"]
    assert _one(d, "B-OPEN11")["status"] == "warn" and _one(d, "B-OPEN11")["gaps"] == ["dsar_backlog_elevated"]
    assert _one(d, "B-AGE331")["status"] == "warn" and _one(d, "B-AGE331")["gaps"] == ["dpia_review_due_soon"]
    assert _one(d, "B-AGE365")["status"] == "warn" and _one(d, "B-AGE365")["dpia_age_days"] == 365
    assert _one(d, "B-AGE365")["gaps"] == ["dpia_review_due_soon"]
    assert _one(d, "B-AGE366")["status"] == "fail" and "dpia_annual_review_overdue" in _one(d, "B-AGE366")["gaps"]
    assert _one(d, "B-NODATE")["status"] == "fail" and _one(d, "B-NODATE")["dpia_age_days"] is None
    assert "dpia_annual_review_overdue" in _one(d, "B-NODATE")["gaps"]
    assert _one(d, "B-BADDATE")["status"] == "fail" and _one(d, "B-BADDATE")["dpia_age_days"] is None


def test_gap_flags_for_privacy_failures(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _system(c, "G-OK")
        _system(c, "G-ROPA", ropa_art30_current=0)
        _system(c, "G-DPIA", dpia_art35_completed=0)
        _system(c, "G-SCC", scc_tia_transfer_valid=0)
        _system(c, "G-BREACH", breach_72h_runbook_tested=0)
        _system(c, "G-DSAR30", dsar_overdue_30d_count=2)
        _system(c, "G-BACKLOG", dsar_open_pending_count=12)
        _system(c, "G-PURGE", retention_purge_automated_pct=60.0)
        _system(c, "G-REVIEW", last_dpia_review_date=_ago(400))
        _system(c, "G-MIXED", ropa_art30_current=0, retention_purge_automated_pct=90.0,
                last_dpia_review_date=_ago(340), dsar_open_pending_count=15)
    d = _get(TestClient(fastapi_app))
    assert _one(d, "G-OK")["status"] == "pass" and _one(d, "G-OK")["gaps"] == []
    for code, gap in (("G-ROPA", "ropa_art30_missing_or_stale"), ("G-DPIA", "dpia_art35_incomplete"),
                      ("G-SCC", "cross_border_scc_tia_invalid"), ("G-BREACH", "breach_72h_runbook_untested"),
                      ("G-DSAR30", "dsar_30d_sla_breached"), ("G-PURGE", "retention_purge_automation_critical"),
                      ("G-REVIEW", "dpia_annual_review_overdue")):
        x = _one(d, code)
        assert x["status"] == "fail" and gap in x["gaps"], code
    bk = _one(d, "G-BACKLOG")
    assert bk["status"] == "warn" and bk["gaps"] == ["dsar_backlog_elevated"]
    mixed = _one(d, "G-MIXED")
    assert mixed["status"] == "fail"
    assert "ropa_art30_missing_or_stale" in mixed["gaps"]
    assert "retention_purge_automation_partial" in mixed["gaps"]
    assert "dpia_review_due_soon" in mixed["gaps"]
    assert "dsar_backlog_elevated" in mixed["gaps"]
    s = d["summary"]
    assert s["ropa_stale_count"] == 2 and s["dpia_incomplete_count"] == 1
    assert s["scc_invalid_count"] == 1 and s["breach_runbook_gap_count"] == 1
    assert s["systems_with_overdue_dsar"] == 1 and s["total_dsar_overdue_30d"] == 2
    assert s["total_dsar_open_pending"] == 27
    assert s["overall_status"] == "fail"
    client = TestClient(fastapi_app)
    assert "G-SCC" not in _codes(_get(client, scc_valid_only="1"))
    assert "G-OK" in _codes(_get(client, scc_valid_only="yes"))
    assert "G-DPIA" not in _codes(_get(client, dpia_completed_only="true"))
    assert _codes(_get(client, dsar_overdue_only="true")) == ["G-DSAR30"]


def test_warn_only_overall_status(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _system(c, "W-01", dsar_open_pending_count=11)
        _system(c, "W-02")
    d = _get(TestClient(fastapi_app))
    assert d["summary"]["overall_status"] == "warn"
    assert (d["summary"]["fail_count"], d["summary"]["warn_count"], d["summary"]["pass_count"]) == (0, 1, 1)


def test_multi_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _system(c, "A-01", org_id=1)
        _system(c, "A-02", org_id=1, dsar_overdue_30d_count=1)
        _system(c, "B-01", org_id=2, ropa_art30_current=0)
        _system(c, "B-02", org_id=2)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert _codes(d) == ["B-01", "B-02"]
    assert d["summary"]["total_systems"] == 2 and d["summary"]["systems_with_overdue_dsar"] == 0
    assert d["summary"]["ropa_stale_count"] == 1
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert "B-01" in r.text and "A-01" not in r.text and "A-02" not in r.text
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _codes(d) == ["A-01", "A-02"]
    assert d["summary"]["systems_with_overdue_dsar"] == 1


def test_markdown_report(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "mmit-gdpr-ccpa-dsar-ropa-dpia-scc-audit.md" in r.headers.get("content-disposition", "")
    txt = r.text
    assert txt.startswith("# Enterprise GDPR / CCPA-CPRA / US State Privacy DSAR 30-Day SLA")
    assert "## Summary" in txt and "## Systems" in txt and "| System | Name |" in txt
    assert "Systems audited: 6 (pass 2, warn 2, fail 2)" in txt
    for code in SEED_CODES:
        assert code in txt
    assert "## Findings" in txt and "dsar_30d_sla_breached" in txt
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
    assert "gdpr-ccpa-dsar-ropa-dpia-scc-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "gdpr-ccpa-dsar-ropa-dpia-scc-audit" in (ROOT / "docs/api/README.md").read_text()
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index(MARKER):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_2090_privacy_ropa_dsar_systems_demo"):seed_src.index("\ndef main(argv=None):")]
    spec_lines = "\n".join(l for l in spec_src.splitlines()
                            if "contracts/gdpr-ccpa-dsar-ropa-dpia-scc-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = Path(__file__).read_text()
    for blob in (txt, seed_src, spec_lines, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
