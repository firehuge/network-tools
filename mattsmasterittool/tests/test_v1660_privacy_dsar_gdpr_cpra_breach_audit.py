"""Tests for v16.60 Data Privacy DSAR / GDPR / CPRA / HIPAA Breach-Notification SLA & Cross-Border Transfer (SCC/TIA) Compliance Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1660_privacy_dsar_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/privacy-dsar-gdpr-cpra-breach-audit"
TABLE = "k_privacy_dsar_breach_programs"
BANNED = "c" + "ov"
MARKER = "# ---------------- v16.60 data privacy DSAR"
COLUMNS = (
    "id", "org_id", "program_code", "program_name", "jurisdiction_scope", "overdue_dsar_count",
    "breach_72h_playbook_tested_date", "ropa_updated_date", "scc_tia_signed", "dpia_completed",
    "gpc_optout_honored", "open_regulator_inquiries", "dpo_owner", "notes", "created_at",
)
SUMMARY_KEYS = (
    "total_programs", "pass_count", "warn_count", "fail_count", "overdue_dsar_programs_count", "total_overdue_dsars",
    "regulator_inquiry_programs_count", "total_regulator_inquiries", "scc_tia_gap_count", "dpia_gap_count",
    "ropa_stale_count", "breach_drill_overdue_count", "gpc_gap_count", "avg_privacy_score",
)
CROSSWALK = [
    "GDPR-Art-15-17-30-33-46", "CPRA-CalCiv-1798-105", "HIPAA-45-CFR-164-404",
    "ISO-IEC-27701-PIMS", "NIST-Privacy-Framework-v1",
]
SEED_CODES = ["PRV-01", "PRV-02", "PRV-03", "PRV-04", "PRV-05", "PRV-06"]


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
    kcontracts.ensure_privacy_dsar_breach_programs_table()
    c.execute("DELETE FROM k_privacy_dsar_breach_programs")


def _program(c, code, name="Generic Privacy Program", **kw):
    row = dict(
        org_id=1, program_code=code, program_name=name, jurisdiction_scope="global_enterprise",
        overdue_dsar_count=0, breach_72h_playbook_tested_date=_ago(60), ropa_updated_date=_ago(30),
        scc_tia_signed=1, dpia_completed=1, gpc_optout_honored=1, open_regulator_inquiries=0,
        dpo_owner="Example DPO Owner", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_privacy_dsar_breach_programs(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["programs"] if p["program_code"] == code)


def _codes(d, code):
    return {f["code"]: f["severity"] for f in _one(d, code)["findings"]}


def _penalties(d, code):
    return {f["code"]: f["penalty"] for f in _one(d, code)["findings"]}


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1660", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows():
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    mod.seed_1660_privacy_dsar_breach_demo(s, 1, {})
    mod.seed_1660_privacy_dsar_breach_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute(
        "SELECT * FROM k_privacy_dsar_breach_programs ORDER BY program_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_privacy_dsar_breach_programs(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td


def test_table_created_in_migrate_idempotently_and_static_sql():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(PRIVACY_DSAR_BREACH_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.PRIVACY_DSAR_BREACH_SCHEMA)
    scratch.executescript(kcontracts.PRIVACY_DSAR_BREACH_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_privacy_dsar_breach_programs)").fetchall()]
    scratch.execute("INSERT INTO k_privacy_dsar_breach_programs(org_id, program_code, program_name) VALUES(1, 'U-1', 'Unique One')")
    scratch.execute("INSERT INTO k_privacy_dsar_breach_programs(org_id, program_code, program_name) VALUES(2, 'U-1', 'Other Org')")
    try:
        scratch.execute("INSERT INTO k_privacy_dsar_breach_programs(org_id, program_code, program_name) VALUES(1, 'U-1', 'Unique Two')")
        dup = False
    except sqlite3.IntegrityError:
        dup = True
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    block = src[src.index(MARKER):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block and 'f"ALTER' not in block
    assert "{TABLE" not in block and "{table" not in block


def test_empty_org(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_privacy_dsar_breach_programs_table()
        c.execute("DROP TABLE IF EXISTS k_privacy_dsar_breach_programs")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_programs"] == 0 and s["avg_privacy_score"] == 100.0
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k != "avg_privacy_score")
    assert d["programs"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_privacy_dsar_breach_programs)").fetchall()}
    assert cols == set(COLUMNS)
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "No findings." in r.text and "Privacy programs audited: 0" in r.text
    d = _get(TestClient(fastapi_app), status="bogus", jurisdiction_scope="bogus", scc_tia_signed="maybe")
    assert d["filters"] == {"jurisdiction_scope": None, "status": None, "scc_tia_signed": None,
                            "dpia_completed": None, "has_overdue_dsars": None, "q": None}
    assert d["summary"]["total_programs"] == 0


def test_seeded_demo_six_programs(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        assert [r["program_code"] for r in rows] == SEED_CODES
        assert len(rows) == 6
        assert all(not str(r["program_code"]).startswith("RS-") for r in rows)
        main_src = inspect.getsource(mod.main)
        assert "seed_1660_privacy_dsar_breach_demo(s, org, A)" in main_src
        assert main_src.index("seed_1630_physical_facility_pe_demo(s, org, A)") < main_src.index("seed_1660_privacy_dsar_breach_demo(s, org, A)")
    d = _get(TestClient(fastapi_app))
    m = {x["program_code"]: x for x in d["programs"]}
    s = d["summary"]
    assert s["total_programs"] == 6
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["PRV-01"]["status"] == "fail" and m["PRV-02"]["status"] == "fail"
    assert m["PRV-03"]["status"] == "warn" and m["PRV-04"]["status"] == "warn"
    assert m["PRV-05"]["status"] == "pass" and m["PRV-06"]["status"] == "pass"

    e1 = m["PRV-01"]
    assert e1["program_name"] == "Legacy Marketing & CRM Analytics" and e1["jurisdiction_scope"] == "eu_gdpr_uk"
    assert e1["overdue_dsar_count"] == 4 and e1["open_regulator_inquiries"] == 1
    assert e1["days_since_breach_drill"] == 490 and e1["days_since_ropa_update"] == 240
    assert e1["scc_tia_signed"] == 0 and e1["dpia_completed"] == 0 and e1["gpc_optout_honored"] == 0
    assert e1["score"] == 0
    assert _codes(d, "PRV-01") == {
        "privacy_open_regulator_inquiries": "critical",
        "privacy_overdue_dsar_past_30d": "critical",
        "privacy_scc_tia_missing": "critical",
        "privacy_dpia_incomplete": "high",
        "privacy_ropa_stale_180d": "high",
        "privacy_breach_72h_drill_overdue_365d": "high",
        "privacy_gpc_optout_unverified": "medium",
    }
    assert _penalties(d, "PRV-01") == {
        "privacy_open_regulator_inquiries": 35,
        "privacy_overdue_dsar_past_30d": 30,
        "privacy_scc_tia_missing": 25,
        "privacy_dpia_incomplete": 20,
        "privacy_ropa_stale_180d": 15,
        "privacy_breach_72h_drill_overdue_365d": 15,
        "privacy_gpc_optout_unverified": 10,
    }

    e2 = m["PRV-02"]
    assert e2["program_name"] == "Acquired Telehealth Patient Portal" and e2["jurisdiction_scope"] == "hipaa_phi"
    assert e2["overdue_dsar_count"] == 2 and e2["days_since_breach_drill"] == 200 and e2["days_since_ropa_update"] == 90
    assert e2["score"] == 50
    assert _codes(d, "PRV-02") == {
        "privacy_overdue_dsar_past_30d": "critical",
        "privacy_dpia_incomplete": "high",
    }

    e3 = m["PRV-03"]
    assert e3["program_name"] == "North America Consumer Web Store" and e3["jurisdiction_scope"] == "us_cpra_multi_state"
    assert e3["days_since_ropa_update"] == 210 and e3["gpc_optout_honored"] == 0 and e3["score"] == 75
    assert _codes(d, "PRV-03") == {
        "privacy_ropa_stale_180d": "high",
        "privacy_gpc_optout_unverified": "medium",
    }

    e4 = m["PRV-04"]
    assert e4["program_name"] == "Global HR & Payroll Operations" and e4["jurisdiction_scope"] == "global_enterprise"
    assert e4["days_since_breach_drill"] == 410 and e4["dpia_completed"] == 0 and e4["score"] == 65
    assert _codes(d, "PRV-04") == {
        "privacy_dpia_incomplete": "high",
        "privacy_breach_72h_drill_overdue_365d": "high",
    }

    for code, drill, ropa in (("PRV-05", 75, 30), ("PRV-06", 45, 20)):
        assert m[code]["score"] == 100 and m[code]["findings"] == []
        assert m[code]["days_since_breach_drill"] == drill and m[code]["days_since_ropa_update"] == ropa
    assert m["PRV-05"]["program_name"] == "Core SaaS Enterprise Telemetry" and m["PRV-05"]["jurisdiction_scope"] == "global_enterprise"
    assert m["PRV-06"]["program_name"] == "Federal Civilian PII Enclave" and m["PRV-06"]["jurisdiction_scope"] == "govcon_pii"

    assert s["overdue_dsar_programs_count"] == 2 and s["total_overdue_dsars"] == 6
    assert s["regulator_inquiry_programs_count"] == 1 and s["total_regulator_inquiries"] == 1
    assert s["scc_tia_gap_count"] == 1
    assert s["dpia_gap_count"] == 3
    assert s["ropa_stale_count"] == 2
    assert s["breach_drill_overdue_count"] == 2
    assert s["gpc_gap_count"] == 2
    assert s["avg_privacy_score"] == round((0 + 50 + 75 + 65 + 100 + 100) / 6, 1)


def test_filters(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    td.cleanup()
    client = TestClient(fastapi_app)

    def codes(**params):
        return sorted(x["program_code"] for x in _get(client, **params)["programs"])

    assert codes(jurisdiction_scope="eu_gdpr_uk") == ["PRV-01"]
    assert codes(jurisdiction_scope="hipaa_phi") == ["PRV-02"]
    assert codes(jurisdiction_scope="us_cpra_multi_state") == ["PRV-03"]
    assert codes(jurisdiction_scope="global_enterprise") == ["PRV-04", "PRV-05"]
    assert codes(jurisdiction_scope="govcon_pii") == ["PRV-06"]
    assert codes(jurisdiction_scope="lunar") == SEED_CODES
    assert codes(status="fail") == ["PRV-01", "PRV-02"]
    assert codes(status="warn") == ["PRV-03", "PRV-04"]
    assert codes(status="pass") == ["PRV-05", "PRV-06"]
    assert codes(scc_tia_signed="false") == ["PRV-01"]
    assert codes(scc_tia_signed="true") == ["PRV-02", "PRV-03", "PRV-04", "PRV-05", "PRV-06"]
    assert codes(dpia_completed="false") == ["PRV-01", "PRV-02", "PRV-04"]
    assert codes(dpia_completed="true") == ["PRV-03", "PRV-05", "PRV-06"]
    assert codes(has_overdue_dsars="true") == ["PRV-01", "PRV-02"]
    assert codes(has_overdue_dsars="false") == ["PRV-03", "PRV-04", "PRV-05", "PRV-06"]
    assert codes(q="telehealth") == ["PRV-02"]
    assert codes(q="FEDERAL") == ["PRV-06"]
    assert codes(q="consumer web store privacy manager") == ["PRV-03"]
    assert codes(q="prv-0") == SEED_CODES
    d = _get(client, status="fail", has_overdue_dsars="true")
    assert d["filters"]["status"] == "fail" and d["filters"]["has_overdue_dsars"] is True
    assert d["summary"]["total_programs"] == 2


def test_markdown_rendering(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    td.cleanup()
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "attachment" in r.headers.get("content-disposition", "")
    body = r.text
    assert body.startswith("# Data Privacy DSAR / GDPR / CPRA / HIPAA Breach-Notification SLA & Cross-Border Transfer (SCC/TIA) Compliance Audit")
    for code in SEED_CODES:
        assert "| " + code + " |" in body
    assert "privacy_open_regulator_inquiries" in body
    assert "privacy_overdue_dsar_past_30d" in body
    assert "privacy_scc_tia_missing" in body
    assert "Privacy programs audited: 6 (pass 2, warn 2, fail 2)" in body
    for cid in CROSSWALK:
        assert "- " + cid in body
    r = TestClient(fastapi_app).get(URL, params={"format": "markdown", "status": "pass"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert "| PRV-05 |" in body and "| PRV-06 |" in body
    for code in ("PRV-01", "PRV-02", "PRV-03", "PRV-04"):
        assert "| " + code + " |" not in body
    assert "Privacy programs audited: 2 (pass 2, warn 0, fail 0)" in body
    assert "No findings." in body


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def test_scoring_rules_and_boundaries(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _program(c, "R-INQ", open_regulator_inquiries=2)
        _program(c, "R-DSAR", overdue_dsar_count=1)
        _program(c, "R-SCC", scc_tia_signed=0)
        _program(c, "R-DPIA", dpia_completed=0)
        _program(c, "R-ROPA180", ropa_updated_date=_ago(180))
        _program(c, "R-ROPA181", ropa_updated_date=_ago(181))
        _program(c, "R-ROPA-MISS", ropa_updated_date=None)
        _program(c, "R-ROPA-BAD", ropa_updated_date="not-a-date")
        _program(c, "R-DRILL365", breach_72h_playbook_tested_date=_ago(365))
        _program(c, "R-DRILL366", breach_72h_playbook_tested_date=_ago(366))
        _program(c, "R-DRILL-MISS", breach_72h_playbook_tested_date=None)
        _program(c, "R-GPC", gpc_optout_honored=0)
        _program(c, "R-LOW", dpia_completed=0, ropa_updated_date=_ago(200), breach_72h_playbook_tested_date=_ago(400), gpc_optout_honored=0)
        _program(c, "R-CLEAN")
    d = _get(TestClient(fastapi_app))
    m = {x["program_code"]: x for x in d["programs"]}

    assert m["R-INQ"]["score"] == 65 and m["R-INQ"]["status"] == "fail"
    assert _codes(d, "R-INQ") == {"privacy_open_regulator_inquiries": "critical"}
    assert m["R-DSAR"]["score"] == 70 and m["R-DSAR"]["status"] == "fail"
    assert _codes(d, "R-DSAR") == {"privacy_overdue_dsar_past_30d": "critical"}
    assert m["R-SCC"]["score"] == 75 and m["R-SCC"]["status"] == "fail"
    assert _codes(d, "R-SCC") == {"privacy_scc_tia_missing": "critical"}

    assert m["R-DPIA"]["score"] == 80 and m["R-DPIA"]["status"] == "warn"
    assert _codes(d, "R-DPIA") == {"privacy_dpia_incomplete": "high"}

    for code in ("R-ROPA180", "R-DRILL365", "R-CLEAN"):
        assert m[code]["score"] == 100 and m[code]["status"] == "pass" and m[code]["findings"] == []
    assert m["R-ROPA180"]["days_since_ropa_update"] == 180 and m["R-ROPA180"]["ropa_stale"] is False
    assert m["R-DRILL365"]["days_since_breach_drill"] == 365 and m["R-DRILL365"]["breach_drill_overdue"] is False

    for code in ("R-ROPA181", "R-ROPA-MISS", "R-ROPA-BAD"):
        assert m[code]["score"] == 85 and m[code]["status"] == "warn"
        assert _codes(d, code) == {"privacy_ropa_stale_180d": "high"}
    assert m["R-ROPA181"]["days_since_ropa_update"] == 181
    assert m["R-ROPA-MISS"]["days_since_ropa_update"] is None and m["R-ROPA-BAD"]["days_since_ropa_update"] is None

    for code in ("R-DRILL366", "R-DRILL-MISS"):
        assert m[code]["score"] == 85 and m[code]["status"] == "warn"
        assert _codes(d, code) == {"privacy_breach_72h_drill_overdue_365d": "high"}
    assert m["R-DRILL366"]["days_since_breach_drill"] == 366 and m["R-DRILL-MISS"]["days_since_breach_drill"] is None

    assert m["R-GPC"]["score"] == 90 and m["R-GPC"]["status"] == "warn"
    assert _codes(d, "R-GPC") == {"privacy_gpc_optout_unverified": "medium"}

    assert m["R-LOW"]["score"] == 40 and m["R-LOW"]["status"] == "fail"
    assert m["R-LOW"]["critical_findings"] == 0 and m["R-LOW"]["high_findings"] == 3 and m["R-LOW"]["medium_findings"] == 1


def test_finding_details_days_and_summary_follow_filters(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _program(c, "D-ALL", jurisdiction_scope="eu_gdpr_uk", open_regulator_inquiries=1, overdue_dsar_count=3,
                 scc_tia_signed=0, dpia_completed=0, ropa_updated_date=None, breach_72h_playbook_tested_date=_ago(400),
                 gpc_optout_honored=0)
        _program(c, "D-OK", jurisdiction_scope="govcon_pii")
    client = TestClient(fastapi_app)
    d = _get(client)
    details = {f["code"]: f["detail"] for f in _one(d, "D-ALL")["findings"]}
    assert "unresolved supervisory-authority, AG, or OCR privacy inquiry" in details["privacy_open_regulator_inquiries"]
    assert "overdue past 30-day statutory SLA" in details["privacy_overdue_dsar_past_30d"]
    assert "EU SCCs / Transfer Impact Assessments missing" in details["privacy_scc_tia_missing"]
    assert "Data Protection Impact Assessment incomplete" in details["privacy_dpia_incomplete"]
    assert "update date missing" in details["privacy_ropa_stale_180d"]
    assert "last drill 400 days ago" in details["privacy_breach_72h_drill_overdue_365d"]
    assert "Global Privacy Control / CPRA opt-out signal not verified" in details["privacy_gpc_optout_unverified"]
    x = _one(d, "D-ALL")
    assert x["score"] == 0 and x["status"] == "fail"
    assert x["days_since_ropa_update"] is None and x["days_since_breach_drill"] == 400
    assert [f["crosswalk_id"] for f in x["findings"]].count("GDPR-Art-15-17-30-33-46") == 3
    d = _get(client, jurisdiction_scope="govcon-pii")
    assert [p["program_code"] for p in d["programs"]] == ["D-OK"]
    assert d["filters"]["jurisdiction_scope"] == "govcon_pii"
    s = d["summary"]
    assert s["total_programs"] == 1 and s["pass_count"] == 1 and s["avg_privacy_score"] == 100.0
    assert s["total_overdue_dsars"] == 0 and s["regulator_inquiry_programs_count"] == 0


def test_crosswalk_ids_and_registered_in_apispec_and_sources_scrubbed(monkeypatch):
    _auth(monkeypatch)
    d = _get(TestClient(fastapi_app))
    assert d["crosswalk_ids"] == CROSSWALK
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert apispec.PUBLIC[key]["kind"] == "object"
    assert key in apispec.SINGLE_OBJECTS
    assert key in apispec._EXTRA_TREES
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index(MARKER):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1660_privacy_dsar_breach_demo"):seed_src.index("def main(argv=None):")]
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines()
                         if "contracts/privacy-dsar-gdpr-cpra-breach-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = (ROOT / "tests/test_v1660_privacy_dsar_gdpr_cpra_breach_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
    assert "privacy-dsar-gdpr-cpra-breach-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "privacy-dsar-gdpr-cpra-breach-audit" in (ROOT / "docs/api/README.md").read_text()
