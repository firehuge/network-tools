"""Tests for v19.10 Enterprise Security Awareness Training, Role-Based Training, IR Tabletop Exercise & Board Cybersecurity Governance Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1910_sec_awareness_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/sec-awareness-training-board-gov-audit"
TABLE = "k_sec_awareness_board_programs"
BANNED = "c" + "ov"
MARKER = "# ---------------- v19.10 enterprise security awareness training"
COLUMNS = (
    "id", "org_id", "program_code", "business_unit", "regulatory_tier", "status", "headcount",
    "annual_awareness_complete_pct", "newhire_30d_complete_pct", "role_based_dev_admin_pct",
    "overdue_learners_count", "ir_tabletop_last_date", "board_briefings_last_12m",
    "sec_materiality_playbook_tested", "ciso_board_charter_current", "notes",
)
SUMMARY_KEYS = (
    "total_programs", "total_headcount", "pass_count", "warn_count", "fail_count",
    "awareness_gap_count", "role_training_gap_count", "tabletop_gap_count", "board_gov_gap_count",
    "total_overdue_learners", "weighted_annual_awareness_pct", "weighted_newhire_30d_pct",
    "weighted_role_based_pct", "overall_readiness_status",
)
CROSSWALK = [
    "NIST-SP-800-53-AT-2", "NIST-SP-800-53-AT-3", "NIST-SP-800-53-IR-3", "NIST-SP-800-53-PM-1", "NIST-SP-800-53-PM-9",
    "NIST-SP-800-171-AT.L2-3.2.1", "NIST-SP-800-171-AT.L2-3.2.2", "NIST-SP-800-171-AT.L2-3.2.3",
    "CMMC-L2-AT.L2-3.2.1", "CMMC-L2-AT.L2-3.2.2", "CMMC-L2-AT.L2-3.2.3",
    "NIST-CSF-2.0-GV.OC", "NIST-CSF-2.0-GV.RM", "NIST-CSF-2.0-GV.OV", "NIST-CSF-2.0-PR.AT",
    "SEC-REG-SK-ITEM-106", "SEC-FORM-8K-ITEM-1.05",
    "SOC2-CC1.1", "SOC2-CC1.4", "SOC2-CC2.2",
    "ISO-27001-A.6.3", "ISO-27001-5.1", "ISO-27001-7.2", "ISO-27001-7.3",
]
SEED_CODES = ["SAT-01", "SAT-02", "SAT-03", "SAT-04", "SAT-05", "SAT-06"]
HEAD = {"SAT-01": 800, "SAT-02": 350, "SAT-03": 500, "SAT-04": 1100, "SAT-05": 640, "SAT-06": 420}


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
    kcontracts.ensure_sec_awareness_board_programs_table()
    c.execute("DELETE FROM k_sec_awareness_board_programs")


def _program(c, code, unit="Generic Business Unit", **kw):
    row = dict(
        org_id=1, program_code=code, business_unit=unit, regulatory_tier="enterprise", status="active",
        headcount=100, annual_awareness_complete_pct=98.0, newhire_30d_complete_pct=99.0,
        role_based_dev_admin_pct=95.0, overdue_learners_count=0, ir_tabletop_last_date=_ago(30),
        board_briefings_last_12m=4, sec_materiality_playbook_tested=1, ciso_board_charter_current=1, notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_sec_awareness_board_programs(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(z for z in d["programs"] if z["program_code"] == code)


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1910", ROOT / "scripts" / "seed_full_demo.py")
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
        mod.seed_1910_sec_awareness_board_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute(
        "SELECT * FROM k_sec_awareness_board_programs ORDER BY program_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_sec_awareness_board_programs(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td


def test_auth_scope_and_schema_in_migrate(monkeypatch):
    assert TestClient(fastapi_app).get(URL).status_code == 401
    seen = _auth(monkeypatch)
    _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(SEC_AWARENESS_BOARD_PROGRAMS_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.SEC_AWARENESS_BOARD_PROGRAMS_SCHEMA)
    scratch.executescript(kcontracts.SEC_AWARENESS_BOARD_PROGRAMS_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_sec_awareness_board_programs)").fetchall()]
    scratch.execute("INSERT INTO k_sec_awareness_board_programs(org_id, program_code, business_unit) VALUES(1, 'U-1', 'Unique One')")
    scratch.execute("INSERT INTO k_sec_awareness_board_programs(org_id, program_code, business_unit) VALUES(2, 'U-1', 'Other Org')")
    try:
        scratch.execute("INSERT INTO k_sec_awareness_board_programs(org_id, program_code, business_unit) VALUES(1, 'U-1', 'Unique Two')")
        dup = False
    except sqlite3.IntegrityError:
        dup = True
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    block = src[src.index(MARKER):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block and 'f"ALTER' not in block
    assert "{TABLE" not in block and "{table" not in block


def test_empty_org_zero_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_sec_awareness_board_programs_table()
        c.execute("DROP TABLE IF EXISTS k_sec_awareness_board_programs")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_programs"] == 0 and s["overall_readiness_status"] == "pass"
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k != "overall_readiness_status")
    assert d["programs"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_sec_awareness_board_programs)").fetchall()}
    assert cols == set(COLUMNS)
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "No findings." in r.text and "Programs audited: 0" in r.text


def test_seeded_demo_summary_weighted_and_verdicts(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        assert [r["program_code"] for r in rows] == SEED_CODES
        assert {r["regulatory_tier"] for r in rows} == {"public_sec_filer", "federal_cmmc_cui", "regulated_finserv", "enterprise"}
        main_src = inspect.getsource(mod.main)
        assert "seed_1910_sec_awareness_board_demo(s, org, A)" in main_src
        assert main_src.index("seed_1890_endpoint_edr_mdm_demo(s, org, A)") < main_src.index("seed_1910_sec_awareness_board_demo(s, org, A)")
    d = _get(TestClient(fastapi_app))
    m = {x["program_code"]: x for x in d["programs"]}
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_programs"] == 6
    assert s["total_headcount"] == sum(HEAD.values())
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["SAT-01"]["verdict"] == "fail" and m["SAT-02"]["verdict"] == "fail"
    assert m["SAT-03"]["verdict"] == "warn" and m["SAT-04"]["verdict"] == "warn"
    assert m["SAT-05"]["verdict"] == "pass" and m["SAT-06"]["verdict"] == "pass"
    assert s["overall_readiness_status"] == "fail"
    assert m["SAT-01"]["awareness_gap"] and m["SAT-01"]["role_training_gap"]
    assert m["SAT-01"]["tabletop_gap"] and m["SAT-01"]["board_gov_gap"]
    assert m["SAT-01"]["tabletop_age_days"] == 400
    assert m["SAT-02"]["board_gov_gap"] and not m["SAT-02"]["awareness_gap"]
    assert m["SAT-03"]["awareness_gap"] and not m["SAT-03"]["board_gov_gap"]
    assert m["SAT-04"]["tabletop_gap"] and m["SAT-04"]["tabletop_age_days"] == 300
    assert not m["SAT-06"]["tabletop_gap"] and m["SAT-06"]["tabletop_age_days"] == 270
    assert m["SAT-05"]["findings"] == [] and m["SAT-06"]["findings"] == []
    assert s["awareness_gap_count"] == 2
    assert s["role_training_gap_count"] == 1
    assert s["tabletop_gap_count"] == 2
    assert s["board_gov_gap_count"] == 2
    assert s["total_overdue_learners"] == 22
    total = sum(HEAD.values())
    by = {r["program_code"]: r for r in rows}
    for key, field in (("weighted_annual_awareness_pct", "annual_awareness_complete_pct"),
                       ("weighted_newhire_30d_pct", "newhire_30d_complete_pct"),
                       ("weighted_role_based_pct", "role_based_dev_admin_pct")):
        exp = round(sum(by[c][field] * HEAD[c] for c in SEED_CODES) / total, 1)
        assert s[key] == exp, key
    assert d["as_of_date"] == dt.date.today().isoformat()


def test_gap_tier_and_status_filters(monkeypatch):
    seen = _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    client = TestClient(fastapi_app)
    d = _get(client, regulatory_tier="public_sec_filer")
    assert [x["program_code"] for x in d["programs"]] == ["SAT-01", "SAT-05"]
    assert d["filters"]["regulatory_tier"] == "public_sec_filer"
    d = _get(client, regulatory_tier="FEDERAL_CMMC_CUI")
    assert [x["program_code"] for x in d["programs"]] == ["SAT-03"]
    d = _get(client, regulatory_tier="regulated_finserv")
    assert [x["program_code"] for x in d["programs"]] == ["SAT-02"]
    d = _get(client, regulatory_tier="enterprise")
    assert [x["program_code"] for x in d["programs"]] == ["SAT-04", "SAT-06"]
    d = _get(client, status="remediating")
    assert [x["program_code"] for x in d["programs"]] == ["SAT-01", "SAT-02"]
    d = _get(client, status="transitioning")
    assert [x["program_code"] for x in d["programs"]] == ["SAT-03"]
    d = _get(client, status="active")
    assert [x["program_code"] for x in d["programs"]] == ["SAT-04", "SAT-05", "SAT-06"]
    d = _get(client, awareness_gap="true")
    assert [x["program_code"] for x in d["programs"]] == ["SAT-01", "SAT-03"]
    d = _get(client, awareness_gap="0")
    assert len(d["programs"]) == 4
    d = _get(client, role_training_gap="yes")
    assert [x["program_code"] for x in d["programs"]] == ["SAT-01"]
    d = _get(client, role_training_gap="false")
    assert len(d["programs"]) == 5
    d = _get(client, tabletop_gap="1")
    assert [x["program_code"] for x in d["programs"]] == ["SAT-01", "SAT-04"]
    d = _get(client, tabletop_gap="no")
    assert len(d["programs"]) == 4
    d = _get(client, board_gov_gap="true")
    assert [x["program_code"] for x in d["programs"]] == ["SAT-01", "SAT-02"]
    d = _get(client, board_gov_gap="false")
    assert len(d["programs"]) == 4
    d = _get(client, regulatory_tier="bogus", status="bogus", awareness_gap="maybe")
    assert d["filters"] == {"regulatory_tier": None, "status": None, "awareness_gap": None,
                            "role_training_gap": None, "tabletop_gap": None, "board_gov_gap": None}
    assert d["summary"]["total_programs"] == 6
    assert seen and seen[-1] == "compliance:read"


def test_markdown_report(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "mmit-sec-awareness-training-board-gov-audit.md" in r.headers.get("content-disposition", "")
    txt = r.text
    assert txt.startswith("# Enterprise Security Awareness Training")
    assert "Programs audited: 6 (pass 2, warn 2, fail 2)" in txt
    assert "## Summary" in txt and "## Programs" in txt and "| Program | Business unit |" in txt
    for code in SEED_CODES:
        assert code in txt
    assert "## Findings" in txt and "sec_awareness_sec_materiality_playbook_not_tested" in txt
    assert "## Crosswalk" in txt
    for cid in CROSSWALK:
        assert cid in txt


def test_sec_materiality_playbook_and_ciso_charter_fail_rules(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _program(c, "P-OK")
        _program(c, "P-SEC-PUB", regulatory_tier="public_sec_filer", sec_materiality_playbook_tested=0)
        _program(c, "P-SEC-FIN", regulatory_tier="regulated_finserv", sec_materiality_playbook_tested=0)
        _program(c, "P-SEC-CUI", regulatory_tier="federal_cmmc_cui", sec_materiality_playbook_tested=0)
        _program(c, "P-SEC-ENT", regulatory_tier="enterprise", sec_materiality_playbook_tested=0)
        _program(c, "P-CHARTER", ciso_board_charter_current=0)
        _program(c, "P-BRIEF3", board_briefings_last_12m=3)
        _program(c, "P-BRIEF1", board_briefings_last_12m=1)
        _program(c, "P-ROLE80", role_based_dev_admin_pct=80.0)
        _program(c, "P-ROLE74", role_based_dev_admin_pct=74.9)
    d = _get(TestClient(fastapi_app))
    v = {x["program_code"]: x["verdict"] for x in d["programs"]}
    assert v["P-OK"] == "pass"
    assert v["P-SEC-PUB"] == "fail" and v["P-SEC-FIN"] == "fail"
    assert v["P-SEC-CUI"] == "pass" and v["P-SEC-ENT"] == "pass"
    assert _one(d, "P-SEC-PUB")["board_gov_gap"] is True
    assert _one(d, "P-SEC-ENT")["board_gov_gap"] is False
    assert v["P-CHARTER"] == "fail" and _one(d, "P-CHARTER")["board_gov_gap"] is True
    assert v["P-BRIEF3"] == "warn" and v["P-BRIEF1"] == "fail"
    assert v["P-ROLE80"] == "warn" and v["P-ROLE74"] == "fail"


def test_ir_tabletop_age_rules(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _program(c, "T-270", ir_tabletop_last_date=_ago(270))
        _program(c, "T-271", ir_tabletop_last_date=_ago(271))
        _program(c, "T-365", ir_tabletop_last_date=_ago(365))
        _program(c, "T-366", ir_tabletop_last_date=_ago(366))
        _program(c, "T-NONE", ir_tabletop_last_date="")
        _program(c, "T-ANN84", annual_awareness_complete_pct=84.9)
        _program(c, "T-ANN85", annual_awareness_complete_pct=85.0)
        _program(c, "T-NH89", newhire_30d_complete_pct=89.9)
        _program(c, "T-OVD15", overdue_learners_count=15)
        _program(c, "T-OVD16", overdue_learners_count=16)
    d = _get(TestClient(fastapi_app))
    v = {x["program_code"]: x["verdict"] for x in d["programs"]}
    assert v["T-270"] == "pass" and _one(d, "T-270")["tabletop_gap"] is False
    assert v["T-271"] == "warn" and _one(d, "T-271")["tabletop_age_days"] == 271
    assert v["T-365"] == "warn" and _one(d, "T-365")["tabletop_gap"] is True
    assert v["T-366"] == "fail" and _one(d, "T-366")["tabletop_age_days"] == 366
    assert v["T-NONE"] == "fail" and _one(d, "T-NONE")["tabletop_age_days"] is None
    assert v["T-ANN84"] == "fail" and v["T-ANN85"] == "warn"
    assert v["T-NH89"] == "fail"
    assert v["T-OVD15"] == "warn" and v["T-OVD16"] == "fail"


def test_idempotent_seeder_rerun():
    mod = _load_seed()
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "demo.db")
        sqlite3.connect(db).close()
        s = mod.Seeder(db)
        mod.seed_1910_sec_awareness_board_demo(s, 1, {})
        first = [tuple(r) for r in s.db.execute("SELECT * FROM k_sec_awareness_board_programs ORDER BY program_code").fetchall()]
        mod.seed_1910_sec_awareness_board_demo(s, 1, {})
        mod.seed_1910_sec_awareness_board_demo(s, 1, {})
        again = [tuple(r) for r in s.db.execute("SELECT * FROM k_sec_awareness_board_programs ORDER BY program_code").fetchall()]
        s.db.close()
    assert len(first) == 6 and first == again


def test_crosswalk_ids_and_spec_registration(monkeypatch):
    _auth(monkeypatch)
    d = _get(TestClient(fastapi_app))
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["crosswalk"] == CROSSWALK
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert apispec.PUBLIC[key]["kind"] == "object"
    assert key in apispec.SINGLE_OBJECTS
    assert key in apispec._EXTRA_TREES
    spec_src = (ROOT / "app/p4/apispec.py").read_text()
    assert spec_src.count("SINGLE_OBJECTS = ") == 1
    assert "sec-awareness-training-board-gov-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "sec-awareness-training-board-gov-audit" in (ROOT / "docs/api/README.md").read_text()
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index(MARKER):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1910_sec_awareness_board_demo"):seed_src.index("\ndef main(argv=None):")]
    spec_lines = "\n".join(l for l in spec_src.splitlines()
                            if "contracts/sec-awareness-training-board-gov-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = Path(__file__).read_text()
    for blob in (txt, seed_src, spec_lines, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
