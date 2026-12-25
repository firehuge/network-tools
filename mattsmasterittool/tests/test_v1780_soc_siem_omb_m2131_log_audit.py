"""Tests for v17.80 Enterprise SOC MTTD/MTTR, SIEM Log-Retention (OMB M-21-31 EL1-EL3), SOAR Playbook Automation & Threat-Hunting Cadence Governance Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1780_soc_siem_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/soc-siem-omb-m2131-log-audit"
TABLE = "k_soc_siem_m2131_programs"
BANNED = "c" + "ov"
MARKER = "# ---------------- v17.80 enterprise SOC MTTD/MTTR"
COLUMNS = (
    "id", "org_id", "program_code", "program_name", "soc_owner", "siem_platform",
    "m2131_target_tier", "m2131_achieved_tier", "active_retention_months", "cold_retention_months",
    "tamper_evident_signing", "soc_24x7_staffed", "mttd_target_minutes", "mttd_actual_minutes",
    "mttr_target_minutes", "mttr_actual_minutes", "soar_automated_pct", "false_positive_rate_pct",
    "last_threat_hunt_date", "open_crit_unacknowledged", "status", "notes", "created_at", "updated_at",
)
SUMMARY_KEYS = (
    "total_programs", "pass_count", "warn_count", "fail_count", "tier_gap_count",
    "active_retention_gap_count", "cold_retention_gap_count", "signing_gap_count",
    "mttd_breach_count", "mttr_breach_count", "hunt_overdue_count", "open_crit_unacknowledged_total",
    "avg_mttd_minutes", "avg_mttr_minutes", "avg_soar_automated_pct", "compliance_score_pct", "crosswalk_ids",
)
CROSSWALK = [
    "OMB-M-21-31-EL1-EL3", "NIST-SP-800-92-LogMgmt", "NIST-SP-800-61r3-IncidentResponse",
    "NIST-CSF-2-0-DE-AE", "NIST-CSF-2-0-RS-AN", "ISO-27001-A-8-15-A-8-16", "SOC-2-CC7-2-CC7-4",
]
SEED_CODES = ["SOC-01", "SOC-02", "SOC-03", "SOC-04", "SOC-05", "SOC-06"]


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
    kcontracts.ensure_soc_siem_m2131_programs_table()
    c.execute("DELETE FROM k_soc_siem_m2131_programs")


def _program(c, code, name="Generic Enterprise SOC", **kw):
    row = dict(
        org_id=1, program_code=code, program_name=name, soc_owner="Example SOC Owner",
        siem_platform="Splunk Enterprise Security", m2131_target_tier="EL2", m2131_achieved_tier="EL2",
        active_retention_months=12, cold_retention_months=18, tamper_evident_signing=1, soc_24x7_staffed=1,
        mttd_target_minutes=20, mttd_actual_minutes=15, mttr_target_minutes=60, mttr_actual_minutes=50,
        soar_automated_pct=60.0, false_positive_rate_pct=10.0, last_threat_hunt_date=_ago(30),
        open_crit_unacknowledged=0, status="active", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_soc_siem_m2131_programs(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["programs"] if p["program_code"] == code)


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1780", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows():
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    mod.seed_1780_soc_siem_m2131_demo(s, 1, {})
    mod.seed_1780_soc_siem_m2131_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute(
        "SELECT * FROM k_soc_siem_m2131_programs ORDER BY program_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_soc_siem_m2131_programs(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td


def test_schema_created_in_migrate_idempotently_and_static_sql():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(SOC_SIEM_M2131_PROGRAMS_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.SOC_SIEM_M2131_PROGRAMS_SCHEMA)
    scratch.executescript(kcontracts.SOC_SIEM_M2131_PROGRAMS_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_soc_siem_m2131_programs)").fetchall()]
    scratch.execute("INSERT INTO k_soc_siem_m2131_programs(org_id, program_code, program_name) VALUES(1, 'U-1', 'Unique One')")
    scratch.execute("INSERT INTO k_soc_siem_m2131_programs(org_id, program_code, program_name) VALUES(2, 'U-1', 'Other Org')")
    try:
        scratch.execute("INSERT INTO k_soc_siem_m2131_programs(org_id, program_code, program_name) VALUES(1, 'U-1', 'Unique Two')")
        dup = False
    except sqlite3.IntegrityError:
        dup = True
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    block = src[src.index(MARKER):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block and 'f"ALTER' not in block
    assert "{TABLE" not in block and "{table" not in block


def test_seeded_demo_six_programs_two_fail_two_warn_two_pass(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        assert [r["program_code"] for r in rows] == SEED_CODES
        assert len(rows) == 6
        assert all(not str(r["program_code"]).startswith("RS-") for r in rows)
        main_src = inspect.getsource(mod.main)
        assert "seed_1780_soc_siem_m2131_demo(s, org, A)" in main_src
        assert main_src.index("seed_1720_pki_kms_hsm_pqc_demo(s, org, A)") < main_src.index("seed_1780_soc_siem_m2131_demo(s, org, A)")
    d = _get(TestClient(fastapi_app))
    m = {x["program_code"]: x for x in d["programs"]}
    s = d["summary"]
    assert s["total_programs"] == 6
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["SOC-01"]["verdict"] == "fail" and m["SOC-02"]["verdict"] == "fail"
    assert m["SOC-03"]["verdict"] == "warn" and m["SOC-04"]["verdict"] == "warn"
    assert m["SOC-05"]["verdict"] == "pass" and m["SOC-06"]["verdict"] == "pass"
    assert m["SOC-01"]["tier_gap"] and m["SOC-01"]["open_crit_unacknowledged"] == 3
    assert m["SOC-02"]["mttd_severe_breach"] and m["SOC-02"]["mttr_severe_breach"]
    assert m["SOC-03"]["mttd_breach"] and not m["SOC-03"]["mttd_severe_breach"]
    assert m["SOC-04"]["hunt_overdue"] and m["SOC-04"]["days_since_threat_hunt"] == 120
    assert m["SOC-05"]["findings"] == [] and m["SOC-06"]["findings"] == []


def test_summary_kpis_and_crosswalk_ids(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    d = _get(TestClient(fastapi_app))
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["tier_gap_count"] == 1
    assert s["active_retention_gap_count"] == 1
    assert s["cold_retention_gap_count"] == 1
    assert s["signing_gap_count"] == 1
    assert s["mttd_breach_count"] == 3
    assert s["mttr_breach_count"] == 2
    assert s["hunt_overdue_count"] == 2
    assert s["open_crit_unacknowledged_total"] == 3
    assert s["avg_mttd_minutes"] == round((95 + 48 + 19 + 18 + 11 + 16) / 6, 1)
    assert s["avg_mttr_minutes"] == round((260 + 110 + 55 + 80 + 42 + 40) / 6, 1)
    assert s["avg_soar_automated_pct"] == round((15 + 55 + 62 + 32 + 78 + 66) / 6, 1)
    assert s["compliance_score_pct"] == 50.0
    assert s["crosswalk_ids"] == CROSSWALK
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()


def test_query_filters(monkeypatch):
    seen = _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    client = TestClient(fastapi_app)
    d = _get(client, tier="EL3")
    assert [x["program_code"] for x in d["programs"]] == ["SOC-03", "SOC-05"]
    assert d["filters"]["tier"] == "EL3"
    d = _get(client, tier="el2")
    assert [x["program_code"] for x in d["programs"]] == ["SOC-01", "SOC-02", "SOC-04", "SOC-06"]
    d = _get(client, status="remediation")
    assert [x["program_code"] for x in d["programs"]] == ["SOC-01", "SOC-02"]
    d = _get(client, status="active")
    assert [x["program_code"] for x in d["programs"]] == ["SOC-03", "SOC-04", "SOC-05", "SOC-06"]
    d = _get(client, status="archived")
    assert d["programs"] == [] and d["summary"]["total_programs"] == 0
    d = _get(client, active_retention_gap="true")
    assert [x["program_code"] for x in d["programs"]] == ["SOC-01"]
    d = _get(client, active_retention_gap="false")
    assert len(d["programs"]) == 5
    d = _get(client, mttd_breach="true")
    assert [x["program_code"] for x in d["programs"]] == ["SOC-01", "SOC-02", "SOC-03"]
    d = _get(client, mttr_breach="true")
    assert [x["program_code"] for x in d["programs"]] == ["SOC-01", "SOC-02"]
    d = _get(client, hunt_overdue="true")
    assert [x["program_code"] for x in d["programs"]] == ["SOC-01", "SOC-04"]
    d = _get(client, hunt_overdue="false")
    assert len(d["programs"]) == 4
    d = _get(client, tier="bogus", status="bogus", mttd_breach="maybe")
    assert d["filters"] == {"tier": None, "status": None, "active_retention_gap": None,
                            "mttd_breach": None, "mttr_breach": None, "hunt_overdue": None}
    assert d["summary"]["total_programs"] == 6
    assert seen and seen[-1] == "compliance:read"


def test_verdict_rules_boundaries(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _program(c, "P-OK")
        _program(c, "P-COLD", cold_retention_months=17)
        _program(c, "P-SIGN", tamper_evident_signing=0)
        _program(c, "P-STAFF", soc_24x7_staffed=0)
        _program(c, "P-CRIT", open_crit_unacknowledged=1)
        _program(c, "P-TIER", m2131_target_tier="EL3", m2131_achieved_tier="EL2")
        _program(c, "P-MTTD-EDGE", mttd_actual_minutes=30)
        _program(c, "P-MTTD-SEV", mttd_actual_minutes=31)
        _program(c, "P-MTTR-OVER", mttr_actual_minutes=61)
        _program(c, "P-SOAR", soar_automated_pct=39.9)
        _program(c, "P-FP", false_positive_rate_pct=25.1)
        _program(c, "P-HUNT90", last_threat_hunt_date=_ago(90))
        _program(c, "P-HUNT91", last_threat_hunt_date=_ago(91))
        _program(c, "P-HUNT-NONE", last_threat_hunt_date=None)
        _program(c, "P-ABOVE", m2131_achieved_tier="EL3")
    d = _get(TestClient(fastapi_app))
    v = {x["program_code"]: x["verdict"] for x in d["programs"]}
    assert v["P-OK"] == "pass" and v["P-ABOVE"] == "pass" and v["P-HUNT90"] == "pass"
    for code in ("P-COLD", "P-SIGN", "P-STAFF", "P-CRIT", "P-TIER", "P-MTTD-SEV"):
        assert v[code] == "fail", code
    for code in ("P-MTTD-EDGE", "P-MTTR-OVER", "P-SOAR", "P-FP", "P-HUNT91", "P-HUNT-NONE"):
        assert v[code] == "warn", code
    assert _one(d, "P-HUNT-NONE")["days_since_threat_hunt"] is None


def test_markdown_report(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "mmit-soc-siem-omb-m2131-log-audit.md" in r.headers.get("content-disposition", "")
    txt = r.text
    assert txt.startswith("# Enterprise SOC MTTD/MTTR")
    assert "Programs audited: 6 (pass 2, warn 2, fail 2)" in txt
    for code in SEED_CODES:
        assert code in txt
    assert "## Findings" in txt and "soc_m2131_tier_below_target" in txt
    for cid in CROSSWALK:
        assert cid in txt


def test_empty_org_zero_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_soc_siem_m2131_programs_table()
        c.execute("DROP TABLE IF EXISTS k_soc_siem_m2131_programs")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_programs"] == 0 and s["compliance_score_pct"] == 100.0
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k not in ("compliance_score_pct", "crosswalk_ids"))
    assert d["programs"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_soc_siem_m2131_programs)").fetchall()}
    assert cols == set(COLUMNS)
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "No findings." in r.text and "Programs audited: 0" in r.text


def test_openapi_spec_and_single_objects_registration(monkeypatch):
    _auth(monkeypatch)
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert apispec.PUBLIC[key]["kind"] == "object"
    assert key in apispec.SINGLE_OBJECTS
    assert key in apispec._EXTRA_TREES
    assert "soc-siem-omb-m2131-log-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "soc-siem-omb-m2131-log-audit" in (ROOT / "docs/api/README.md").read_text()


def test_new_sources_scrubbed(monkeypatch):
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index(MARKER):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1780_soc_siem_m2131_demo"):seed_src.index("\ndef main(argv=None):")]
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines()
                         if "contracts/soc-siem-omb-m2131-log-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = (ROOT / "tests/test_v1780_soc_siem_omb_m2131_log_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
