"""Tests for v15.20 ISO 22301:2019 Business Continuity Management (BCMS), BIA & Failover RTO/RPO Exercise Readiness Auditor."""
import datetime as dt
import importlib.util
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1520_iso22301_bcms_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/iso22301-bcms-bia-dr-audit"
TABLE = "k_iso22301_bcms_services"
BANNED = "c" + "ov"
COLUMNS = (
    "id", "org_id", "service_code", "service_name", "tier", "bia_last_approved_date",
    "target_rto_hours", "actual_rto_hours", "target_rpo_hours", "actual_rpo_hours",
    "last_dr_exercise_date", "immutable_backup_verified", "alternate_site_ready",
    "crisis_comms_tested", "open_capa_count", "owner_name", "notes", "created_at",
)
SUMMARY_KEYS = (
    "total_services", "pass_count", "warn_count", "fail_count", "rto_breach_count",
    "rpo_breach_count", "immutable_backup_gap_count", "overdue_exercise_count",
    "overdue_bia_count", "alternate_site_gap_count", "crisis_comms_gap_count",
    "open_capa_total", "avg_readiness_score",
)
CROSSWALK = [
    "ISO-22301-2019-BCMS",
    "ISO-22301-Clause-8.2.2-BIA",
    "ISO-22301-Clause-8.5-Exercise",
    "NIST-SP-800-34-CP",
    "FFIEC-BCM-RTO-RPO",
]
SEED_CODES = ["BCM-01", "BCM-02", "BCM-03", "BCM-04", "BCM-05", "BCM-06"]


def _auth(monkeypatch):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": 1, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _shift(n):
    return (dt.date.today() + dt.timedelta(days=n)).isoformat()


def _reset(c):
    kcontracts.ensure_iso22301_bcms_table()
    c.execute("DELETE FROM k_iso22301_bcms_services")


def _svc(c, code, name="Generic Business Service", **kw):
    row = dict(
        org_id=1, service_code=code, service_name=name, tier="tier1_critical",
        bia_last_approved_date=_shift(-30),
        target_rto_hours=4, actual_rto_hours=2, target_rpo_hours=1, actual_rpo_hours=1,
        last_dr_exercise_date=_shift(-40),
        immutable_backup_verified=1, alternate_site_ready=1, crisis_comms_tested=1,
        open_capa_count=0, owner_name="Example Continuity Owner", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute(
        "INSERT INTO k_iso22301_bcms_services(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
        tuple(row[k] for k in cols),
    )


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["services"] if p["service_code"] == code)


def _codes(d, code):
    return {f["code"]: f["severity"] for f in _one(d, code)["findings"]}


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1520", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows():
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    mod.seed_1520_iso22301_bcms_demo(s, 1, {})
    mod.seed_1520_iso22301_bcms_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_iso22301_bcms_services ORDER BY service_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute(
                "INSERT INTO k_iso22301_bcms_services(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                tuple(r[k] for k in cols),
            )
    return mod, rows, td


def test_migration_creates_table_and_schema_is_static():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(ISO22301_BCMS_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.ISO22301_BCMS_SCHEMA)
    scratch.executescript(kcontracts.ISO22301_BCMS_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_iso22301_bcms_services)").fetchall()]
    scratch.execute("INSERT INTO k_iso22301_bcms_services(org_id, service_code, service_name) VALUES(1, 'BCM-X', 'A')")
    scratch.execute("INSERT INTO k_iso22301_bcms_services(org_id, service_code, service_name) VALUES(2, 'BCM-X', 'B')")
    dup = False
    try:
        scratch.execute("INSERT INTO k_iso22301_bcms_services(org_id, service_code, service_name) VALUES(1, 'BCM-X', 'C')")
    except sqlite3.IntegrityError:
        dup = True
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    block = src[src.index("ISO22301_BCMS_SCHEMA = "):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block
    assert "{TABLE" not in block


def test_empty_org(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_iso22301_bcms_services")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_services"] == 0 and s["avg_readiness_score"] == 100.0
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k != "avg_readiness_score")
    assert d["services"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_iso22301_bcms_services)").fetchall()}
    assert cols == set(COLUMNS)


def test_seeded_demo_six_services(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    assert [r["service_code"] for r in rows] == SEED_CODES
    assert all(not str(r["service_code"]).startswith("RS-") for r in rows)
    d = _get(TestClient(fastapi_app))
    m = {x["service_code"]: x for x in d["services"]}
    assert d["summary"]["total_services"] == 6
    assert m["BCM-01"]["status"] == "fail" and m["BCM-02"]["status"] == "fail"
    assert m["BCM-03"]["status"] == "warn" and m["BCM-04"]["status"] == "warn"
    assert m["BCM-05"]["status"] == "pass" and m["BCM-06"]["status"] == "pass"
    s = d["summary"]
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["BCM-01"]["service_name"] == "Core Payment Settlement Engine"
    assert m["BCM-01"]["tier"] == "tier0_mission"
    assert m["BCM-01"]["rto_breach"] is True and m["BCM-01"]["rpo_breach"] is True
    assert m["BCM-01"]["days_since_dr_exercise"] == 420 and m["BCM-01"]["days_since_bia"] == 410
    assert m["BCM-01"]["score"] == 0
    assert _codes(d, "BCM-01") == {
        "iso22301_failover_rto_exceeds_bia_target": "critical",
        "iso22301_restoration_rpo_exceeds_bia_target": "critical",
        "iso22301_immutable_backup_unverified": "critical",
        "iso22301_clause_8_5_failover_exercise_overdue": "critical",
        "iso22301_clause_8_2_2_annual_bia_overdue": "high",
        "iso22301_alternate_site_unverified": "high",
        "iso22301_crisis_comms_untested": "medium",
        "iso22301_clause_10_2_open_capa": "high",
    }
    assert m["BCM-02"]["service_name"] == "Mission Logistics Dispatch Portal"
    assert m["BCM-02"]["tier"] == "tier1_critical"
    assert m["BCM-02"]["rto_breach"] is False and m["BCM-02"]["rpo_breach"] is True
    assert m["BCM-02"]["score"] == 30
    assert _codes(d, "BCM-02") == {
        "iso22301_restoration_rpo_exceeds_bia_target": "critical",
        "iso22301_immutable_backup_unverified": "critical",
        "iso22301_clause_10_2_open_capa": "high",
    }
    assert m["BCM-03"]["service_name"] == "Enterprise ERP & Payroll Suite"
    assert m["BCM-03"]["days_since_bia"] == 400 and m["BCM-03"]["score"] == 70
    assert _codes(d, "BCM-03") == {
        "iso22301_clause_8_2_2_annual_bia_overdue": "high",
        "iso22301_crisis_comms_untested": "medium",
    }
    assert m["BCM-04"]["service_name"] == "Partner Supplier Portal"
    assert m["BCM-04"]["tier"] == "tier2_essential" and m["BCM-04"]["score"] == 70
    assert _codes(d, "BCM-04") == {
        "iso22301_alternate_site_unverified": "high",
        "iso22301_clause_10_2_open_capa": "high",
    }
    assert m["BCM-05"]["service_name"] == "Federal Identity & SSO Core"
    assert m["BCM-05"]["score"] == 100 and m["BCM-05"]["findings"] == []
    assert m["BCM-05"]["days_since_dr_exercise"] == 45 and m["BCM-05"]["days_since_bia"] == 60
    assert m["BCM-06"]["service_name"] == "Customer Telemetry & Billing Hub"
    assert m["BCM-06"]["score"] == 100 and m["BCM-06"]["findings"] == []
    assert s["rto_breach_count"] == 1 and s["rpo_breach_count"] == 2
    assert s["immutable_backup_gap_count"] == 2
    assert s["overdue_exercise_count"] == 1 and s["overdue_bia_count"] == 2
    assert s["alternate_site_gap_count"] == 2 and s["crisis_comms_gap_count"] == 2
    assert s["open_capa_total"] == 4
    assert s["avg_readiness_score"] == round((0 + 30 + 70 + 70 + 100 + 100) / 6, 1)
    main_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    main_src = main_src[main_src.index("def main(argv=None):"):]
    assert "seed_1520_iso22301_bcms_demo(s, org, A)" in main_src
    assert main_src.index("seed_1450_swift_cscf_payment_demo(s, org, A)") < main_src.index("seed_1520_iso22301_bcms_demo(s, org, A)")
    td.cleanup()


def test_scoring_rules(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _svc(c, "S-OK")
        _svc(c, "S-RTO", actual_rto_hours=5, target_rto_hours=4)
        _svc(c, "S-RTO-EQ", actual_rto_hours=4, target_rto_hours=4)
        _svc(c, "S-RPO", actual_rpo_hours=3, target_rpo_hours=1)
        _svc(c, "S-IMM", immutable_backup_verified=0)
        _svc(c, "S-EX-MISS", last_dr_exercise_date=None)
        _svc(c, "S-EX-366", last_dr_exercise_date=_shift(-366), tier="tier1_critical")
        _svc(c, "S-EX-365", last_dr_exercise_date=_shift(-365), tier="tier0_mission")
        _svc(c, "S-EX-T2-400", last_dr_exercise_date=_shift(-400), tier="tier2_essential")
        _svc(c, "S-EX-T2-541", last_dr_exercise_date=_shift(-541), tier="tier2_essential")
        _svc(c, "S-EX-T3-540", last_dr_exercise_date=_shift(-540), tier="tier3_standard")
        _svc(c, "S-BIA-MISS", bia_last_approved_date=None)
        _svc(c, "S-BIA-366", bia_last_approved_date=_shift(-366))
        _svc(c, "S-BIA-365", bia_last_approved_date=_shift(-365))
        _svc(c, "S-ALT", alternate_site_ready=0)
        _svc(c, "S-COMMS", crisis_comms_tested=0)
        _svc(c, "S-CAPA", open_capa_count=2)
    d = _get(TestClient(fastapi_app))
    ok = _one(d, "S-OK")
    assert ok["score"] == 100 and ok["status"] == "pass" and ok["findings"] == []
    assert ok["rto_breach"] is False and ok["rpo_breach"] is False
    x = _one(d, "S-RTO")
    assert _codes(d, "S-RTO") == {"iso22301_failover_rto_exceeds_bia_target": "critical"}
    assert x["score"] == 70 and x["status"] == "fail" and x["rto_breach"] is True
    assert "measured failover RTO exceeds BIA target" in x["findings"][0]["detail"]
    assert _codes(d, "S-RTO-EQ") == {} and _one(d, "S-RTO-EQ")["status"] == "pass"
    x = _one(d, "S-RPO")
    assert _codes(d, "S-RPO") == {"iso22301_restoration_rpo_exceeds_bia_target": "critical"}
    assert x["score"] == 70 and x["status"] == "fail" and x["rpo_breach"] is True
    assert "measured restoration RPO exceeds BIA target" in x["findings"][0]["detail"]
    x = _one(d, "S-IMM")
    assert _codes(d, "S-IMM") == {"iso22301_immutable_backup_unverified": "critical"}
    assert x["score"] == 75 and x["status"] == "fail"
    x = _one(d, "S-EX-MISS")
    assert _codes(d, "S-EX-MISS") == {"iso22301_clause_8_5_failover_exercise_overdue": "critical"}
    assert x["days_since_dr_exercise"] is None and x["score"] == 75 and x["status"] == "fail"
    x = _one(d, "S-EX-366")
    assert _codes(d, "S-EX-366") == {"iso22301_clause_8_5_failover_exercise_overdue": "critical"}
    assert x["days_since_dr_exercise"] == 366 and x["score"] == 75
    assert "Clause 8.5 failover exercise overdue" in x["findings"][0]["detail"]
    assert _codes(d, "S-EX-365") == {} and _one(d, "S-EX-365")["days_since_dr_exercise"] == 365
    assert _codes(d, "S-EX-T2-400") == {} and _one(d, "S-EX-T2-400")["exercise_limit_days"] == 540
    x = _one(d, "S-EX-T2-541")
    assert _codes(d, "S-EX-T2-541") == {"iso22301_clause_8_5_failover_exercise_overdue": "critical"}
    assert x["days_since_dr_exercise"] == 541 and x["status"] == "fail"
    assert _codes(d, "S-EX-T3-540") == {} and _one(d, "S-EX-T3-540")["days_since_dr_exercise"] == 540
    x = _one(d, "S-BIA-MISS")
    assert _codes(d, "S-BIA-MISS") == {"iso22301_clause_8_2_2_annual_bia_overdue": "high"}
    assert x["days_since_bia"] is None and x["score"] == 80 and x["status"] == "warn"
    x = _one(d, "S-BIA-366")
    assert _codes(d, "S-BIA-366") == {"iso22301_clause_8_2_2_annual_bia_overdue": "high"}
    assert x["days_since_bia"] == 366 and x["score"] == 80 and x["status"] == "warn"
    assert "annual BIA overdue > 365 days" in x["findings"][0]["detail"]
    assert _codes(d, "S-BIA-365") == {} and _one(d, "S-BIA-365")["days_since_bia"] == 365
    x = _one(d, "S-ALT")
    assert _codes(d, "S-ALT") == {"iso22301_alternate_site_unverified": "high"}
    assert x["score"] == 85 and x["status"] == "warn"
    x = _one(d, "S-COMMS")
    assert _codes(d, "S-COMMS") == {"iso22301_crisis_comms_untested": "medium"}
    assert x["score"] == 90 and x["status"] == "warn"
    x = _one(d, "S-CAPA")
    assert _codes(d, "S-CAPA") == {"iso22301_clause_10_2_open_capa": "high"}
    assert x["score"] == 85 and x["status"] == "warn" and x["open_capa_count"] == 2
    for p in d["services"]:
        assert p["score"] == max(0, 100 - sum(f["penalty"] for f in p["findings"]))
        assert 0 <= p["score"] <= 100
        for f in p["findings"]:
            assert f["crosswalk_id"] in CROSSWALK


def test_score_below_60_without_critical_fails(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _svc(c, "S-LOW", bia_last_approved_date=_shift(-400), alternate_site_ready=0, open_capa_count=1, crisis_comms_tested=0)
    x = _one(_get(TestClient(fastapi_app)), "S-LOW")
    assert x["critical_findings"] == 0 and x["score"] == 40 and x["status"] == "fail"


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    _seed_demo_rows()[2].cleanup()
    client = TestClient(fastapi_app)
    d = _get(client, tier="TIER0_MISSION")
    assert d["filters"]["tier"] == "tier0_mission"
    assert sorted(x["service_code"] for x in d["services"]) == ["BCM-01", "BCM-05"]
    for tier, codes in (
        ("tier1_critical", ["BCM-02", "BCM-03", "BCM-06"]),
        ("tier2_essential", ["BCM-04"]),
    ):
        d = _get(client, tier=tier)
        assert sorted(x["service_code"] for x in d["services"]) == codes
    d = _get(client, tier="tier3_standard")
    assert d["services"] == [] and d["summary"]["total_services"] == 0
    for st, codes in (("FAIL", ["BCM-01", "BCM-02"]), ("warn", ["BCM-03", "BCM-04"]), ("pass", ["BCM-05", "BCM-06"])):
        d = _get(client, status=st)
        assert sorted(x["service_code"] for x in d["services"]) == codes
    d = _get(client, immutable_backup_verified="true")
    assert d["filters"]["immutable_backup_verified"] is True
    assert sorted(x["service_code"] for x in d["services"]) == ["BCM-03", "BCM-04", "BCM-05", "BCM-06"]
    d = _get(client, immutable_backup_verified="false")
    assert sorted(x["service_code"] for x in d["services"]) == ["BCM-01", "BCM-02"]
    d = _get(client, alternate_site_ready="true")
    assert d["filters"]["alternate_site_ready"] is True
    assert sorted(x["service_code"] for x in d["services"]) == ["BCM-02", "BCM-03", "BCM-05", "BCM-06"]
    d = _get(client, alternate_site_ready="false")
    assert sorted(x["service_code"] for x in d["services"]) == ["BCM-01", "BCM-04"]
    d = _get(client, has_rto_rpo_breach="true")
    assert d["filters"]["has_rto_rpo_breach"] is True
    assert sorted(x["service_code"] for x in d["services"]) == ["BCM-01", "BCM-02"]
    d = _get(client, has_rto_rpo_breach="false")
    assert sorted(x["service_code"] for x in d["services"]) == ["BCM-03", "BCM-04", "BCM-05", "BCM-06"]
    d = _get(client, q="settlement")
    assert [x["service_code"] for x in d["services"]] == ["BCM-01"]
    d = _get(client, q="LOGISTICS DISPATCH CONTINUITY")
    assert [x["service_code"] for x in d["services"]] == ["BCM-02"]
    d = _get(client, q="bcm-0")
    assert d["summary"]["total_services"] == 6
    d = _get(client, q="identity")
    assert [x["service_code"] for x in d["services"]] == ["BCM-05"]
    d = _get(client, tier="bogus", status="bogus", has_rto_rpo_breach="maybe")
    assert d["summary"]["total_services"] == 6
    d = _get(client, tier="tier1_critical", status="pass")
    assert [x["service_code"] for x in d["services"]] == ["BCM-06"]
    assert d["summary"]["pass_count"] == 1


def test_markdown_rendering(monkeypatch):
    _auth(monkeypatch)
    _seed_demo_rows()[2].cleanup()
    client = TestClient(fastapi_app)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    assert "iso22301-bcms-bia-dr-audit.md" in r.headers.get("content-disposition", "")
    body = r.text
    assert body.startswith("# ISO 22301:2019")
    for code in SEED_CODES:
        assert code in body
    for cid in CROSSWALK:
        assert cid in body
    assert "BCM-01 iso22301_failover_rto_exceeds_bia_target" in body
    assert "measured restoration RPO exceeds BIA target" in body
    assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "status": "pass"})
    assert "BCM-05" in r.text and "BCM-01" not in r.text


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def test_table_recreation_after_drop(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _svc(c, "S-01")
        c.execute("DROP TABLE k_iso22301_bcms_services")
    d = _get(TestClient(fastapi_app))
    assert d["summary"]["total_services"] == 0
    kcontracts.ensure_iso22301_bcms_table()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_iso22301_bcms_services)").fetchall()}
    assert cols == set(COLUMNS)


def test_crosswalk_ids_and_registered_in_apispec_and_sources_scrubbed(monkeypatch):
    _auth(monkeypatch)
    d = _get(TestClient(fastapi_app))
    assert d["crosswalk_ids"] == CROSSWALK
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert key in apispec.SINGLE_OBJECTS
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index("ISO22301_BCMS_SCHEMA = "):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1520_iso22301_bcms_demo"):seed_src.index("def main(argv=None):")]
    spec_src = "\n".join(
        l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines()
        if "contracts/iso22301-bcms-bia-dr-audit" in l and not l.startswith("SINGLE_OBJECTS")
    )
    test_src = (ROOT / "tests/test_v1520_iso22301_bcms_bia_dr_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
    assert "iso22301-bcms-bia-dr-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "iso22301-bcms-bia-dr-audit" in (ROOT / "docs/api/README.md").read_text()
