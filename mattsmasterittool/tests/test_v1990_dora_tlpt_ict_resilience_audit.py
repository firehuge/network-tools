"""Tests for v19.90 Enterprise DORA (EU Reg. 2022/2554) / NYDFS Part 500 / FFIEC ICT Operational Resilience, TLPT / TIBER-EU & Critical ICT Third-Party Concentration-Risk Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1990_dora_ict_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/dora-tlpt-ict-resilience-audit"
TABLE = "k_dora_ict_resilience_services"
BANNED = "c" + "ov"
MARKER = "# ---------------- v19.90 enterprise DORA"
COLUMNS = (
    "id", "org_id", "service_code", "service_name", "function_tier", "business_unit", "regime", "daily_tx_volume_k",
    "incident_4h_notify_sla_ready", "tlpt_tiber_completed", "tlpt_open_critical_findings", "ctpp_exit_strategy_tested",
    "ctpp_concentration_risk_pct", "roi_register_complete_pct", "rto_rpo_drill_passed", "last_resilience_test_date",
    "owner_team", "notes", "created_at", "updated_at",
)
SUMMARY_KEYS = (
    "total_services", "total_daily_tx_volume_k", "pass_count", "warn_count", "fail_count", "tlpt_incomplete_count",
    "total_tlpt_open_critical_findings", "incident_4h_sla_missing_count", "exit_strategy_untested_count",
    "rto_rpo_failed_count", "high_concentration_services", "avg_ctpp_concentration_risk_pct",
    "avg_roi_register_complete_pct", "overall_status", "compliance_crosswalk",
)
CROSSWALK = [
    "EU-DORA-ART-11", "EU-DORA-ART-19", "EU-DORA-ART-26-TLPT", "EU-DORA-ART-28-ROI", "EU-DORA-ART-30-EXIT",
    "NYDFS-23NYCRR500", "FFIEC-BCM", "UK-PRA-SS1-21",
]
SEED_CODES = ["DOR-01", "DOR-02", "DOR-03", "DOR-04", "DOR-05", "DOR-06"]
TIERS = {"core_payments", "clearing_settlement", "identity_auth", "customer_banking", "regulatory_reporting"}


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
    kcontracts.ensure_dora_ict_resilience_services_table()
    c.execute("DELETE FROM k_dora_ict_resilience_services")


def _svc(c, code, name="Generic ICT Service", **kw):
    row = dict(
        org_id=1, service_code=code, service_name=name, function_tier="core_payments", business_unit="Payments",
        regime="eu_dora_2022_2554", daily_tx_volume_k=100, incident_4h_notify_sla_ready=1, tlpt_tiber_completed=1,
        tlpt_open_critical_findings=0, ctpp_exit_strategy_tested=1, ctpp_concentration_risk_pct=30.0,
        roi_register_complete_pct=99.0, rto_rpo_drill_passed=1, last_resilience_test_date=_ago(10),
        owner_team="Resilience", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_dora_ict_resilience_services(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(z for z in d["services"] if z["service_code"] == code)


def _codes(d):
    return [x["service_code"] for x in d["services"]]


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1990", ROOT / "scripts" / "seed_full_demo.py")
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
        mod.seed_1990_dora_ict_resilience_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_dora_ict_resilience_services ORDER BY service_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_dora_ict_resilience_services(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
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
    assert "c.executescript(DORA_ICT_RESILIENCE_SERVICES_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.DORA_ICT_RESILIENCE_SERVICES_SCHEMA)
    scratch.executescript(kcontracts.DORA_ICT_RESILIENCE_SERVICES_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_dora_ict_resilience_services)").fetchall()]
    scratch.execute("INSERT INTO k_dora_ict_resilience_services(org_id, service_code, service_name, function_tier, business_unit, regime) VALUES(1, 'U-1', 'Unique One', 'core_payments', 'Pay', 'eu_dora_2022_2554')")
    scratch.execute("INSERT INTO k_dora_ict_resilience_services(org_id, service_code, service_name, function_tier, business_unit, regime) VALUES(2, 'U-1', 'Other Org', 'core_payments', 'Pay', 'eu_dora_2022_2554')")
    try:
        scratch.execute("INSERT INTO k_dora_ict_resilience_services(org_id, service_code, service_name, function_tier, business_unit, regime) VALUES(1, 'U-1', 'Unique Two', 'core_payments', 'Pay', 'eu_dora_2022_2554')")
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
        kcontracts.ensure_dora_ict_resilience_services_table()
        c.execute("DROP TABLE IF EXISTS k_dora_ict_resilience_services")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_services"] == 0 and s["overall_status"] == "pass"
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k not in ("overall_status", "compliance_crosswalk"))
    assert s["compliance_crosswalk"] == CROSSWALK
    assert d["services"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_dora_ict_resilience_services)").fetchall()}
    assert cols == set(COLUMNS)
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "No findings." in r.text and "Services audited: 0" in r.text


def test_seeded_demo_idempotent_and_verdicts(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows(runs=3)
    with td:
        assert [r["service_code"] for r in rows] == SEED_CODES
        assert {r["function_tier"] for r in rows} == TIERS
        main_src = inspect.getsource(mod.main)
        assert "seed_1990_dora_ict_resilience_demo(s, org, A)" in main_src
        assert main_src.index("seed_1970_cscrm_hardware_lots_demo(s, org, A)") < main_src.index("seed_1990_dora_ict_resilience_demo(s, org, A)")
    d = _get(TestClient(fastapi_app))
    m = {x["service_code"]: x for x in d["services"]}
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_services"] == 6
    assert s["total_daily_tx_volume_k"] == sum(r["daily_tx_volume_k"] for r in rows)
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["DOR-01"]["status"] == "fail" and m["DOR-01"]["function_tier"] == "core_payments"
    assert m["DOR-02"]["status"] == "fail" and m["DOR-02"]["function_tier"] == "clearing_settlement"
    assert m["DOR-03"]["status"] == "warn" and m["DOR-04"]["status"] == "warn"
    assert m["DOR-05"]["status"] == "pass" and m["DOR-05"]["function_tier"] == "identity_auth"
    assert m["DOR-06"]["status"] == "pass"
    assert s["overall_status"] == "fail"
    assert "tlpt_critical_findings_open" in m["DOR-01"]["gaps"]
    assert "ctpp_concentration_critical" in m["DOR-01"]["gaps"]
    assert "ctpp_exit_strategy_untested" in m["DOR-01"]["gaps"]
    assert "incident_4h_notify_sla_missing" in m["DOR-02"]["gaps"]
    assert "rto_rpo_resilience_drill_failed" in m["DOR-02"]["gaps"]
    assert "roi_register_incomplete_critical" in m["DOR-02"]["gaps"]
    assert m["DOR-03"]["gaps"] == ["ctpp_concentration_elevated"]
    assert "roi_register_partial" in m["DOR-04"]["gaps"] and "resilience_test_aging" in m["DOR-04"]["gaps"]
    assert m["DOR-04"]["test_age_days"] == 240
    assert m["DOR-05"]["gaps"] == [] and m["DOR-06"]["gaps"] == []
    assert m["DOR-06"]["ctpp_concentration_risk_pct"] == 60.0 and m["DOR-06"]["roi_register_complete_pct"] == 95.0
    assert m["DOR-06"]["test_age_days"] == 180
    assert s["tlpt_incomplete_count"] == 0 and s["total_tlpt_open_critical_findings"] == 3
    assert s["incident_4h_sla_missing_count"] == 1
    assert s["exit_strategy_untested_count"] == 1
    assert s["rto_rpo_failed_count"] == 1
    assert s["high_concentration_services"] == 2
    exp_c = round(sum(r["ctpp_concentration_risk_pct"] for r in rows) / 6, 1)
    exp_r = round(sum(r["roi_register_complete_pct"] for r in rows) / 6, 1)
    assert s["avg_ctpp_concentration_risk_pct"] == exp_c and s["avg_roi_register_complete_pct"] == exp_r
    assert d["as_of_date"] == dt.date.today().isoformat()

    mod2 = _load_seed()
    with tempfile.TemporaryDirectory() as t2:
        db = os.path.join(t2, "demo.db")
        sqlite3.connect(db).close()
        sd = mod2.Seeder(db)
        mod2.seed_1990_dora_ict_resilience_demo(sd, 1, {})
        first = [tuple(r) for r in sd.db.execute("SELECT * FROM k_dora_ict_resilience_services ORDER BY service_code").fetchall()]
        mod2.seed_1990_dora_ict_resilience_demo(sd, 1, {})
        mod2.seed_1990_dora_ict_resilience_demo(sd, 1, {})
        again = [tuple(r) for r in sd.db.execute("SELECT * FROM k_dora_ict_resilience_services ORDER BY service_code").fetchall()]
        sd.db.close()
    assert len(first) == 6 and first == again


def test_all_seven_filters(monkeypatch):
    seen = _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    client = TestClient(fastapi_app)
    assert _codes(_get(client, function_tier="core_payments")) == ["DOR-01", "DOR-06"]
    assert _codes(_get(client, function_tier="CLEARING_SETTLEMENT")) == ["DOR-02"]
    assert _codes(_get(client, function_tier="customer_banking")) == ["DOR-03"]
    assert _codes(_get(client, function_tier="regulatory_reporting")) == ["DOR-04"]
    assert _codes(_get(client, function_tier="identity_auth")) == ["DOR-05"]
    assert _codes(_get(client, business_unit="Treasury Operations")) == ["DOR-06"]
    assert _codes(_get(client, business_unit="retail banking")) == ["DOR-03"]
    assert _codes(_get(client, regime="eu_dora_2022_2554")) == ["DOR-01", "DOR-05"]
    assert _codes(_get(client, regime="us_nydfs_500")) == ["DOR-02", "DOR-06"]
    assert _codes(_get(client, regime="ffiec_cat")) == ["DOR-03"]
    assert _codes(_get(client, regime="uk_pra_ss1_21")) == ["DOR-04"]
    assert _codes(_get(client, status="fail")) == ["DOR-01", "DOR-02"]
    assert _codes(_get(client, status="warn")) == ["DOR-03", "DOR-04"]
    assert _codes(_get(client, status="pass")) == ["DOR-05", "DOR-06"]
    for v in ("1", "true", "yes"):
        d = _get(client, tlpt_ready_only=v)
        assert _codes(d) == ["DOR-02", "DOR-03", "DOR-04", "DOR-05", "DOR-06"], v
        assert d["filters"]["tlpt_ready_only"] is True
    for v in ("1", "true", "yes"):
        d = _get(client, high_concentration_only=v)
        assert _codes(d) == ["DOR-01", "DOR-03"], v
        assert d["filters"]["high_concentration_only"] is True
    d = _get(client, function_tier="bogus", regime="bogus", status="bogus", tlpt_ready_only="0", high_concentration_only="no")
    assert d["summary"]["total_services"] == 6
    assert d["filters"]["function_tier"] is None and d["filters"]["tlpt_ready_only"] is None
    d = _get(client, status="pass", function_tier="core_payments")
    assert _codes(d) == ["DOR-06"]
    r = client.get(URL, params={"format": "md", "status": "pass"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/markdown")
    assert "DOR-05" in r.text and "DOR-06" in r.text and "DOR-01" not in r.text
    assert seen and seen[-1] == "compliance:read"


def test_exact_boundary_conditions(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _svc(c, "B-EXACT", ctpp_concentration_risk_pct=60.0, roi_register_complete_pct=95.0, last_resilience_test_date=_ago(180))
        _svc(c, "B-CONC601", ctpp_concentration_risk_pct=60.1)
        _svc(c, "B-CONC80", ctpp_concentration_risk_pct=80.0)
        _svc(c, "B-CONC801", ctpp_concentration_risk_pct=80.1)
        _svc(c, "B-ROI949", roi_register_complete_pct=94.9)
        _svc(c, "B-ROI85", roi_register_complete_pct=85.0)
        _svc(c, "B-ROI849", roi_register_complete_pct=84.9)
        _svc(c, "B-AGE181", last_resilience_test_date=_ago(181))
        _svc(c, "B-AGE365", last_resilience_test_date=_ago(365))
        _svc(c, "B-AGE366", last_resilience_test_date=_ago(366))
        _svc(c, "B-NODATE", last_resilience_test_date=None)
        _svc(c, "B-BADDATE", last_resilience_test_date="not-a-date")
    d = _get(TestClient(fastapi_app))
    x = _one(d, "B-EXACT")
    assert x["status"] == "pass" and x["gaps"] == [] and x["test_age_days"] == 180
    assert _one(d, "B-CONC601")["status"] == "warn" and _one(d, "B-CONC601")["gaps"] == ["ctpp_concentration_elevated"]
    assert _one(d, "B-CONC80")["status"] == "warn" and _one(d, "B-CONC80")["gaps"] == ["ctpp_concentration_elevated"]
    assert _one(d, "B-CONC801")["status"] == "fail" and "ctpp_concentration_critical" in _one(d, "B-CONC801")["gaps"]
    assert _one(d, "B-ROI949")["status"] == "warn" and _one(d, "B-ROI949")["gaps"] == ["roi_register_partial"]
    assert _one(d, "B-ROI85")["status"] == "warn" and _one(d, "B-ROI85")["gaps"] == ["roi_register_partial"]
    assert _one(d, "B-ROI849")["status"] == "fail" and "roi_register_incomplete_critical" in _one(d, "B-ROI849")["gaps"]
    assert _one(d, "B-AGE181")["status"] == "warn" and _one(d, "B-AGE181")["gaps"] == ["resilience_test_aging"]
    assert _one(d, "B-AGE365")["status"] == "warn" and _one(d, "B-AGE365")["test_age_days"] == 365
    assert _one(d, "B-AGE366")["status"] == "fail" and "resilience_test_overdue" in _one(d, "B-AGE366")["gaps"]
    assert _one(d, "B-NODATE")["status"] == "fail" and _one(d, "B-NODATE")["test_age_days"] is None
    assert "resilience_test_overdue" in _one(d, "B-NODATE")["gaps"]
    assert _one(d, "B-BADDATE")["status"] == "fail" and _one(d, "B-BADDATE")["test_age_days"] is None


def test_gap_flags_for_resilience_failures(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _svc(c, "G-OK")
        _svc(c, "G-SLA", incident_4h_notify_sla_ready=0)
        _svc(c, "G-TLPT", tlpt_tiber_completed=0)
        _svc(c, "G-OPEN", tlpt_open_critical_findings=2)
        _svc(c, "G-EXIT", ctpp_exit_strategy_tested=0)
        _svc(c, "G-DRILL", rto_rpo_drill_passed=0)
        _svc(c, "G-CONC", ctpp_concentration_risk_pct=91.0)
        _svc(c, "G-ROI", roi_register_complete_pct=50.0)
        _svc(c, "G-MIXED", tlpt_tiber_completed=0, ctpp_concentration_risk_pct=70.0, roi_register_complete_pct=90.0,
             last_resilience_test_date=_ago(200))
    d = _get(TestClient(fastapi_app))
    assert _one(d, "G-OK")["status"] == "pass" and _one(d, "G-OK")["gaps"] == []
    for code, gap in (("G-SLA", "incident_4h_notify_sla_missing"), ("G-TLPT", "tlpt_tiber_incomplete"),
                      ("G-OPEN", "tlpt_critical_findings_open"), ("G-EXIT", "ctpp_exit_strategy_untested"),
                      ("G-DRILL", "rto_rpo_resilience_drill_failed"), ("G-CONC", "ctpp_concentration_critical"),
                      ("G-ROI", "roi_register_incomplete_critical")):
        x = _one(d, code)
        assert x["status"] == "fail" and gap in x["gaps"], code
    mixed = _one(d, "G-MIXED")
    assert mixed["status"] == "fail"
    assert "tlpt_tiber_incomplete" in mixed["gaps"]
    assert "ctpp_concentration_elevated" in mixed["gaps"] and "roi_register_partial" in mixed["gaps"]
    assert "resilience_test_aging" in mixed["gaps"]
    s = d["summary"]
    assert s["tlpt_incomplete_count"] == 2 and s["total_tlpt_open_critical_findings"] == 2
    assert s["incident_4h_sla_missing_count"] == 1
    assert s["exit_strategy_untested_count"] == 1
    assert s["rto_rpo_failed_count"] == 1
    assert s["high_concentration_services"] == 2
    assert s["overall_status"] == "fail"
    client = TestClient(fastapi_app)
    assert "G-TLPT" not in _codes(_get(client, tlpt_ready_only="1"))
    assert "G-OPEN" not in _codes(_get(client, tlpt_ready_only="true"))
    assert "G-OK" in _codes(_get(client, tlpt_ready_only="yes"))


def test_warn_only_overall_status(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _svc(c, "W-01", ctpp_concentration_risk_pct=72.0)
        _svc(c, "W-02")
    d = _get(TestClient(fastapi_app))
    assert d["summary"]["overall_status"] == "warn"
    assert (d["summary"]["fail_count"], d["summary"]["warn_count"], d["summary"]["pass_count"]) == (0, 1, 1)


def test_multi_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _svc(c, "A-01", org_id=1)
        _svc(c, "A-02", org_id=1, tlpt_open_critical_findings=1)
        _svc(c, "B-01", org_id=2, incident_4h_notify_sla_ready=0)
        _svc(c, "B-02", org_id=2)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert _codes(d) == ["B-01", "B-02"]
    assert d["summary"]["total_services"] == 2 and d["summary"]["total_tlpt_open_critical_findings"] == 0
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert "B-01" in r.text and "A-01" not in r.text and "A-02" not in r.text
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _codes(d) == ["A-01", "A-02"]
    assert d["summary"]["total_tlpt_open_critical_findings"] == 1


def test_markdown_report(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "mmit-dora-tlpt-ict-resilience-audit.md" in r.headers.get("content-disposition", "")
    txt = r.text
    assert txt.startswith("# Enterprise DORA / NYDFS Part 500 / FFIEC ICT Operational Resilience")
    assert "## Summary" in txt and "## Services" in txt and "| Service | Name |" in txt
    assert "Services audited: 6 (pass 2, warn 2, fail 2)" in txt
    for code in SEED_CODES:
        assert code in txt
    assert "## Findings" in txt and "tlpt_critical_findings_open" in txt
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
    assert "dora-tlpt-ict-resilience-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "dora-tlpt-ict-resilience-audit" in (ROOT / "docs/api/README.md").read_text()
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index(MARKER):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1990_dora_ict_resilience_demo"):seed_src.index("\ndef main(argv=None):")]
    spec_lines = "\n".join(l for l in spec_src.splitlines()
                            if "contracts/dora-tlpt-ict-resilience-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = Path(__file__).read_text()
    for blob in (txt, seed_src, spec_lines, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
