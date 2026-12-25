"""Tests for v20.50 Enterprise SOC 2 Type II Trust Services Criteria, Observation-Window Continuity, Bridge Letter, Qualified Opinion & Subservice-Org CUEC/CSOC Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2050_soc2_type2_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/soc2-type2-tsc-bridge-cuec-audit"
TABLE = "k_soc2_type2_reports"
BANNED = "c" + "ov"
MARKER = "# ---------------- v20.50 enterprise SOC 2 Type II"
COLUMNS = (
    "id", "org_id", "report_code", "service_name", "entity_role", "opinion_type", "in_scope_tsc",
    "observation_window_days", "period_end_date", "bridge_letter_current", "cuec_mapped_verified",
    "subservice_carveout_reviewed", "open_exceptions", "controls_tested_effective_pct",
    "cpa_firm_name", "owner_team", "notes", "created_at", "updated_at",
)
SUMMARY_KEYS = (
    "total_reports", "pass_count", "warn_count", "fail_count", "non_unqualified_count", "expired_report_count",
    "bridge_letter_missing_count", "cuec_unverified_count", "subservice_unreviewed_count", "reports_with_exceptions",
    "total_open_exceptions", "avg_controls_effective_pct", "overall_status", "compliance_crosswalk",
)
CROSSWALK = [
    "AICPA-TSC-CC1-9", "AICPA-TSC-AVAILABILITY", "AICPA-TSC-CONFIDENTIALITY", "AICPA-TSC-PROCESSING-INT",
    "AICPA-TSC-PRIVACY", "AICPA-SSAE18-AT-C-205", "AICPA-SOC2-CUEC-CSOC", "AICPA-SOC2-BRIDGE-LETTER",
]
SEED_CODES = ["SOC-01", "SOC-02", "SOC-03", "SOC-04", "SOC-05", "SOC-06"]
ROLES = {"first_party_platform", "saas_vendor", "iaas_subservice", "managed_security_provider", "payment_processor"}
ALL_TSC = "security,availability,processing_integrity,confidentiality,privacy"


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
    kcontracts.ensure_soc2_type2_reports_table()
    c.execute("DELETE FROM k_soc2_type2_reports")


def _report(c, code, name="Generic SOC 2 Type II Report", **kw):
    row = dict(
        org_id=1, report_code=code, service_name=name, entity_role="saas_vendor", opinion_type="unqualified",
        in_scope_tsc="security,availability", observation_window_days=365, period_end_date=_ago(30),
        bridge_letter_current=0, cuec_mapped_verified=1, subservice_carveout_reviewed=1, open_exceptions=0,
        controls_tested_effective_pct=99.0, cpa_firm_name="Northbridge Assurance LLP",
        owner_team="Vendor Risk Management", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_soc2_type2_reports(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(z for z in d["reports"] if z["report_code"] == code)


def _codes(d):
    return [x["report_code"] for x in d["reports"]]


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2050_soc2", ROOT / "scripts" / "seed_full_demo.py")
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
        mod.seed_2050_soc2_type2_reports_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_soc2_type2_reports ORDER BY report_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_soc2_type2_reports(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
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
    assert "ensure_soc2_type2_reports_table()" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.SOC2_TYPE2_REPORTS_SCHEMA)
    scratch.executescript(kcontracts.SOC2_TYPE2_REPORTS_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_soc2_type2_reports)").fetchall()]
    scratch.execute("INSERT INTO k_soc2_type2_reports(org_id, report_code, service_name, entity_role, opinion_type, in_scope_tsc) VALUES(1, 'U-1', 'Unique One', 'saas_vendor', 'unqualified', 'security')")
    scratch.execute("INSERT INTO k_soc2_type2_reports(org_id, report_code, service_name, entity_role, opinion_type, in_scope_tsc) VALUES(2, 'U-1', 'Other Org', 'saas_vendor', 'unqualified', 'security')")
    try:
        scratch.execute("INSERT INTO k_soc2_type2_reports(org_id, report_code, service_name, entity_role, opinion_type, in_scope_tsc) VALUES(1, 'U-1', 'Unique Two', 'saas_vendor', 'unqualified', 'security')")
        dup = False
    except sqlite3.IntegrityError:
        dup = True
    defaults = scratch.execute("SELECT observation_window_days, bridge_letter_current, cuec_mapped_verified, subservice_carveout_reviewed, open_exceptions, controls_tested_effective_pct FROM k_soc2_type2_reports WHERE org_id=1").fetchone()
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    assert tuple(defaults) == (365, 0, 0, 0, 0, 0.0)
    block = src[src.index(MARKER):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block and 'f"ALTER' not in block
    assert 'authenticate(request, "compliance:read")' in block
    assert "date.today()" in block and "utcnow" not in block


def test_empty_org_zero_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_soc2_type2_reports_table()
        c.execute("DROP TABLE IF EXISTS k_soc2_type2_reports")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_reports"] == 0 and s["overall_status"] == "pass"
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k not in ("overall_status", "compliance_crosswalk"))
    assert s["compliance_crosswalk"] == CROSSWALK
    assert d["reports"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_soc2_type2_reports)").fetchall()}
    assert cols == set(COLUMNS)
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "No findings." in r.text and "Reports audited: 0" in r.text


def test_seeded_demo_idempotent_and_verdicts(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows(runs=3)
    with td:
        assert [r["report_code"] for r in rows] == SEED_CODES
        assert {r["entity_role"] for r in rows} == ROLES
        main_src = inspect.getsource(mod.main)
        assert "seed_2050_soc2_type2_reports_demo(s, org, A)" in main_src
        assert main_src.index("seed_2020_pci_v4_cde_enclaves_demo(s, org, A)") < main_src.index("seed_2050_soc2_type2_reports_demo(s, org, A)")
    d = _get(TestClient(fastapi_app))
    m = {x["report_code"]: x for x in d["reports"]}
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_reports"] == 6
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["SOC-01"]["status"] == "fail" and m["SOC-01"]["entity_role"] == "saas_vendor"
    assert m["SOC-02"]["status"] == "fail" and m["SOC-02"]["entity_role"] == "managed_security_provider"
    assert m["SOC-03"]["status"] == "warn" and m["SOC-03"]["entity_role"] == "iaas_subservice"
    assert m["SOC-04"]["status"] == "warn" and m["SOC-04"]["entity_role"] == "payment_processor"
    assert m["SOC-05"]["status"] == "pass" and m["SOC-05"]["entity_role"] == "first_party_platform"
    assert m["SOC-06"]["status"] == "pass" and m["SOC-06"]["entity_role"] == "saas_vendor"
    assert s["overall_status"] == "fail"
    assert m["SOC-01"]["opinion_type"] == "qualified"
    assert set(m["SOC-01"]["gaps"]) == {"opinion_not_unqualified", "bridge_letter_missing", "cuec_unverified"}
    assert set(m["SOC-02"]["gaps"]) == {"report_period_expired", "subservice_csoc_unreviewed", "control_effectiveness_critical"}
    assert m["SOC-02"]["period_age_days"] == 400 and m["SOC-02"]["controls_tested_effective_pct"] == 87.5
    assert m["SOC-03"]["gaps"] == ["control_effectiveness_partial", "open_test_exceptions"]
    assert m["SOC-03"]["open_exceptions"] == 2 and m["SOC-03"]["controls_tested_effective_pct"] == 95.5
    assert m["SOC-04"]["gaps"] == ["report_renewal_imminent"]
    assert m["SOC-04"]["period_age_days"] == 325 and m["SOC-04"]["bridge_letter_current"] == 1
    assert m["SOC-05"]["gaps"] == [] and m["SOC-05"]["in_scope_tsc"] == ALL_TSC
    assert len(m["SOC-05"]["tsc_criteria"]) == 5
    assert m["SOC-06"]["gaps"] == []
    assert m["SOC-06"]["observation_window_days"] == 180 and m["SOC-06"]["period_age_days"] == 300
    assert m["SOC-06"]["bridge_letter_current"] == 1 and m["SOC-06"]["controls_tested_effective_pct"] == 98.0
    assert s["non_unqualified_count"] == 1 and s["expired_report_count"] == 1
    assert s["bridge_letter_missing_count"] == 1
    assert s["cuec_unverified_count"] == 1 and s["subservice_unreviewed_count"] == 1
    assert s["reports_with_exceptions"] == 1 and s["total_open_exceptions"] == 2
    exp = round(sum(r["controls_tested_effective_pct"] for r in rows) / 6, 1)
    assert s["avg_controls_effective_pct"] == exp
    assert d["as_of_date"] == dt.date.today().isoformat()

    mod2 = _load_seed()
    with tempfile.TemporaryDirectory() as t2:
        db = os.path.join(t2, "demo.db")
        sqlite3.connect(db).close()
        sd = mod2.Seeder(db)
        mod2.seed_2050_soc2_type2_reports_demo(sd, 1, {})
        first = [tuple(r) for r in sd.db.execute("SELECT * FROM k_soc2_type2_reports ORDER BY report_code").fetchall()]
        mod2.seed_2050_soc2_type2_reports_demo(sd, 1, {})
        mod2.seed_2050_soc2_type2_reports_demo(sd, 1, {})
        again = [tuple(r) for r in sd.db.execute("SELECT * FROM k_soc2_type2_reports ORDER BY report_code").fetchall()]
        sd.db.close()
    assert len(first) == 6 and first == again


def test_all_seven_filters(monkeypatch):
    seen = _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    client = TestClient(fastapi_app)
    assert _codes(_get(client, entity_role="saas_vendor")) == ["SOC-01", "SOC-06"]
    assert _codes(_get(client, entity_role="MANAGED_SECURITY_PROVIDER")) == ["SOC-02"]
    assert _codes(_get(client, entity_role="iaas_subservice")) == ["SOC-03"]
    assert _codes(_get(client, entity_role="payment_processor")) == ["SOC-04"]
    assert _codes(_get(client, entity_role="first_party_platform")) == ["SOC-05"]
    assert _codes(_get(client, opinion_type="qualified")) == ["SOC-01"]
    assert _codes(_get(client, opinion_type="UNQUALIFIED")) == ["SOC-02", "SOC-03", "SOC-04", "SOC-05", "SOC-06"]
    assert _codes(_get(client, opinion_type="adverse")) == []
    assert _codes(_get(client, tsc_criterion="privacy")) == ["SOC-05"]
    assert _codes(_get(client, tsc_criterion="PROCESSING_INTEGRITY")) == ["SOC-04", "SOC-05"]
    assert _codes(_get(client, tsc_criterion="availability")) == ["SOC-01", "SOC-02", "SOC-03", "SOC-04", "SOC-05"]
    assert _codes(_get(client, tsc_criterion="confidentiality")) == ["SOC-01", "SOC-03", "SOC-04", "SOC-05", "SOC-06"]
    assert _codes(_get(client, tsc_criterion="security")) == SEED_CODES
    assert _codes(_get(client, status="fail")) == ["SOC-01", "SOC-02"]
    assert _codes(_get(client, status="warn")) == ["SOC-03", "SOC-04"]
    assert _codes(_get(client, status="pass")) == ["SOC-05", "SOC-06"]
    for v in ("1", "true", "yes"):
        d = _get(client, bridge_letter_only=v)
        assert _codes(d) == ["SOC-04", "SOC-06"], v
        assert d["filters"]["bridge_letter_only"] is True
    for v in ("1", "true", "yes"):
        d = _get(client, exceptions_only=v)
        assert _codes(d) == ["SOC-03"], v
        assert d["filters"]["exceptions_only"] is True
    d = _get(client, entity_role="bogus", opinion_type="bogus", status="bogus", bridge_letter_only="0", exceptions_only="no")
    assert d["summary"]["total_reports"] == 6
    assert d["filters"]["entity_role"] is None and d["filters"]["bridge_letter_only"] is None
    d = _get(client, status="pass", entity_role="saas_vendor")
    assert _codes(d) == ["SOC-06"]
    r = client.get(URL, params={"format": "md", "status": "pass"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/markdown")
    assert "SOC-05" in r.text and "SOC-06" in r.text and "SOC-01" not in r.text
    r = client.get(URL, params={"format": "json"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/json")
    assert seen and seen[-1] == "compliance:read"


def test_exact_boundary_conditions(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _report(c, "B-EXACT", observation_window_days=180, period_end_date=_ago(300), bridge_letter_current=1,
                controls_tested_effective_pct=98.0)
        _report(c, "B-WIN179", observation_window_days=179)
        _report(c, "B-WIN180", observation_window_days=180)
        _report(c, "B-EFF98", controls_tested_effective_pct=98.0)
        _report(c, "B-EFF979", controls_tested_effective_pct=97.9)
        _report(c, "B-EFF90", controls_tested_effective_pct=90.0)
        _report(c, "B-EFF899", controls_tested_effective_pct=89.9)
        _report(c, "B-AGE90", period_end_date=_ago(90), bridge_letter_current=0)
        _report(c, "B-AGE91", period_end_date=_ago(91), bridge_letter_current=0)
        _report(c, "B-AGE91B", period_end_date=_ago(91), bridge_letter_current=1)
        _report(c, "B-AGE300", period_end_date=_ago(300), bridge_letter_current=1)
        _report(c, "B-AGE301", period_end_date=_ago(301), bridge_letter_current=1)
        _report(c, "B-AGE365", period_end_date=_ago(365), bridge_letter_current=1)
        _report(c, "B-AGE365N", period_end_date=_ago(365), bridge_letter_current=0)
        _report(c, "B-AGE366", period_end_date=_ago(366), bridge_letter_current=0)
        _report(c, "B-NODATE", period_end_date=None)
        _report(c, "B-BADDATE", period_end_date="not-a-date")
    d = _get(TestClient(fastapi_app))
    x = _one(d, "B-EXACT")
    assert x["status"] == "pass" and x["gaps"] == [] and x["period_age_days"] == 300
    assert _one(d, "B-WIN179")["status"] == "fail" and _one(d, "B-WIN179")["gaps"] == ["observation_window_under_6m"]
    assert _one(d, "B-WIN180")["status"] == "pass" and _one(d, "B-WIN180")["gaps"] == []
    assert _one(d, "B-EFF98")["status"] == "pass" and _one(d, "B-EFF98")["gaps"] == []
    assert _one(d, "B-EFF979")["status"] == "warn" and _one(d, "B-EFF979")["gaps"] == ["control_effectiveness_partial"]
    assert _one(d, "B-EFF90")["status"] == "warn" and _one(d, "B-EFF90")["gaps"] == ["control_effectiveness_partial"]
    assert _one(d, "B-EFF899")["status"] == "fail" and _one(d, "B-EFF899")["gaps"] == ["control_effectiveness_critical"]
    assert _one(d, "B-AGE90")["status"] == "pass" and _one(d, "B-AGE90")["gaps"] == []
    assert _one(d, "B-AGE91")["status"] == "fail" and _one(d, "B-AGE91")["gaps"] == ["bridge_letter_missing"]
    assert _one(d, "B-AGE91B")["status"] == "pass" and _one(d, "B-AGE91B")["gaps"] == []
    assert _one(d, "B-AGE300")["status"] == "pass" and _one(d, "B-AGE300")["gaps"] == []
    assert _one(d, "B-AGE301")["status"] == "warn" and _one(d, "B-AGE301")["gaps"] == ["report_renewal_imminent"]
    assert _one(d, "B-AGE365")["status"] == "warn" and _one(d, "B-AGE365")["gaps"] == ["report_renewal_imminent"]
    assert _one(d, "B-AGE365N")["status"] == "fail"
    assert set(_one(d, "B-AGE365N")["gaps"]) == {"bridge_letter_missing", "report_renewal_imminent"}
    x = _one(d, "B-AGE366")
    assert x["status"] == "fail" and x["gaps"] == ["report_period_expired"]
    assert _one(d, "B-NODATE")["status"] == "fail" and _one(d, "B-NODATE")["period_age_days"] is None
    assert "report_period_expired" in _one(d, "B-NODATE")["gaps"]
    assert _one(d, "B-BADDATE")["status"] == "fail" and _one(d, "B-BADDATE")["period_age_days"] is None


def test_gap_flags_for_soc2_failures(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _report(c, "G-OK")
        _report(c, "G-QUAL", opinion_type="qualified")
        _report(c, "G-ADV", opinion_type="adverse")
        _report(c, "G-DISC", opinion_type="disclaimer")
        _report(c, "G-WIN", observation_window_days=90)
        _report(c, "G-EXP", period_end_date=_ago(400))
        _report(c, "G-BRIDGE", period_end_date=_ago(120), bridge_letter_current=0)
        _report(c, "G-CUEC", cuec_mapped_verified=0)
        _report(c, "G-CSOC", subservice_carveout_reviewed=0)
        _report(c, "G-EXC", open_exceptions=3)
        _report(c, "G-EFF", controls_tested_effective_pct=50.0)
        _report(c, "G-MIXED", opinion_type="qualified", open_exceptions=1, controls_tested_effective_pct=94.0,
                period_end_date=_ago(340), bridge_letter_current=1)
    d = _get(TestClient(fastapi_app))
    assert _one(d, "G-OK")["status"] == "pass" and _one(d, "G-OK")["gaps"] == []
    for code, gap in (("G-QUAL", "opinion_not_unqualified"), ("G-ADV", "opinion_not_unqualified"),
                      ("G-DISC", "opinion_not_unqualified"), ("G-WIN", "observation_window_under_6m"),
                      ("G-EXP", "report_period_expired"), ("G-BRIDGE", "bridge_letter_missing"),
                      ("G-CUEC", "cuec_unverified"), ("G-CSOC", "subservice_csoc_unreviewed"),
                      ("G-EFF", "control_effectiveness_critical")):
        x = _one(d, code)
        assert x["status"] == "fail" and gap in x["gaps"], code
    exc = _one(d, "G-EXC")
    assert exc["status"] == "warn" and exc["gaps"] == ["open_test_exceptions"]
    mixed = _one(d, "G-MIXED")
    assert mixed["status"] == "fail"
    assert "opinion_not_unqualified" in mixed["gaps"]
    assert "control_effectiveness_partial" in mixed["gaps"]
    assert "open_test_exceptions" in mixed["gaps"]
    assert "report_renewal_imminent" in mixed["gaps"]
    assert "bridge_letter_missing" not in mixed["gaps"]
    s = d["summary"]
    assert s["non_unqualified_count"] == 4
    assert s["expired_report_count"] == 1 and s["bridge_letter_missing_count"] == 1
    assert s["cuec_unverified_count"] == 1 and s["subservice_unreviewed_count"] == 1
    assert s["reports_with_exceptions"] == 2 and s["total_open_exceptions"] == 4
    assert s["overall_status"] == "fail"
    client = TestClient(fastapi_app)
    assert "G-BRIDGE" not in _codes(_get(client, bridge_letter_only="1"))
    assert "G-MIXED" in _codes(_get(client, bridge_letter_only="yes"))
    assert _codes(_get(client, exceptions_only="true")) == ["G-EXC", "G-MIXED"]
    assert _codes(_get(client, opinion_type="disclaimer")) == ["G-DISC"]


def test_warn_only_overall_status(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _report(c, "W-01", open_exceptions=1)
        _report(c, "W-02")
    d = _get(TestClient(fastapi_app))
    assert d["summary"]["overall_status"] == "warn"
    assert (d["summary"]["fail_count"], d["summary"]["warn_count"], d["summary"]["pass_count"]) == (0, 1, 1)


def test_multi_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _report(c, "A-01", org_id=1)
        _report(c, "A-02", org_id=1, open_exceptions=4)
        _report(c, "B-01", org_id=2, opinion_type="qualified")
        _report(c, "B-02", org_id=2)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert _codes(d) == ["B-01", "B-02"]
    assert d["summary"]["total_reports"] == 2 and d["summary"]["total_open_exceptions"] == 0
    assert d["summary"]["non_unqualified_count"] == 1
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert "B-01" in r.text and "A-01" not in r.text and "A-02" not in r.text
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _codes(d) == ["A-01", "A-02"]
    assert d["summary"]["total_open_exceptions"] == 4


def test_markdown_report(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "mmit-soc2-type2-tsc-bridge-cuec-audit.md" in r.headers.get("content-disposition", "")
    txt = r.text
    assert txt.startswith("# Enterprise SOC 2 Type II Trust Services Criteria")
    assert "## Summary" in txt and "## Reports" in txt and "| Report | Service |" in txt
    assert "Reports audited: 6 (pass 2, warn 2, fail 2)" in txt
    for code in SEED_CODES:
        assert code in txt
    assert "## Findings" in txt and "opinion_not_unqualified" in txt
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
    assert "soc2-type2-tsc-bridge-cuec-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "soc2-type2-tsc-bridge-cuec-audit" in (ROOT / "docs/api/README.md").read_text()
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index(MARKER):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_2050_soc2_type2_reports_demo"):seed_src.index("\ndef main(argv=None):")]
    spec_lines = "\n".join(l for l in spec_src.splitlines()
                            if "contracts/soc2-type2-tsc-bridge-cuec-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = Path(__file__).read_text()
    for blob in (txt, seed_src, spec_lines, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
