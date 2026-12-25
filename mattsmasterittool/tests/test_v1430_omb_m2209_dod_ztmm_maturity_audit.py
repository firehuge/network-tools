"""Tests for v14.30 OMB M-22-09 / DoD Zero Trust Strategy 2027 & CISA ZTMM v2.0 Pillar Maturity & Evidence Auditor."""
import datetime as dt
import importlib.util
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1430_ztmm_m2209_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/omb-m2209-dod-ztmm-maturity-audit"
TABLE = "k_ztmm_dod_m2209_programs"
BANNED = "c" + "ov"
COLUMNS = (
    "id", "org_id", "program_code", "program_name", "authority_profile",
    "ztmm_identity_stage", "ztmm_devices_stage", "ztmm_networks_stage", "ztmm_apps_stage", "ztmm_data_stage",
    "phishing_resistant_mfa_pct", "encrypted_dns_tls13_enforced", "omb_m2131_el_tier", "dod_fy27_target_pct",
    "edr_endpoint_pct", "last_zt_assessment_date", "owner_name", "notes", "created_at",
)
SUMMARY_KEYS = (
    "total_programs", "pass_count", "warn_count", "fail_count", "traditional_pillar_programs", "mfa_gap_count",
    "el3_shortfall_count", "dns_tls_gap_count", "edr_gap_count", "dod_fy27_gap_count", "overdue_assessment_count",
    "avg_readiness_score",
)
CROSSWALK = [
    "OMB-M-22-09-ZTA", "OMB-M-21-31-EL3", "CISA-ZTMM-v2.0", "DoD-ZT-Strategy-FY2027", "NIST-SP-800-207",
]
SEED_CODES = ["ZTA-01", "ZTA-02", "ZTA-03", "ZTA-04", "ZTA-05", "ZTA-06"]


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
    kcontracts.ensure_ztmm_dod_m2209_table()
    c.execute("DELETE FROM k_ztmm_dod_m2209_programs")


def _prog(c, code, name="Generic Zero Trust Program", **kw):
    row = dict(
        org_id=1, program_code=code, program_name=name, authority_profile="enterprise",
        ztmm_identity_stage="advanced", ztmm_devices_stage="advanced", ztmm_networks_stage="advanced",
        ztmm_apps_stage="optimal", ztmm_data_stage="advanced",
        phishing_resistant_mfa_pct=98, encrypted_dns_tls13_enforced=1, omb_m2131_el_tier="EL3",
        dod_fy27_target_pct=90, edr_endpoint_pct=99, last_zt_assessment_date=_shift(-30),
        owner_name="Example Zero Trust Owner", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_ztmm_dod_m2209_programs(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["programs"] if p["program_code"] == code)


def _codes(d, code):
    return {f["code"]: f["severity"] for f in _one(d, code)["findings"]}


def _codes_of(client):
    return sorted(x["program_code"] for x in _get(client)["programs"])


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1430", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows():
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    mod.seed_1430_omb_m2209_ztmm_demo(s, 1, {})
    mod.seed_1430_omb_m2209_ztmm_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_ztmm_dod_m2209_programs ORDER BY program_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_ztmm_dod_m2209_programs(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td


def test_migration_creates_table_and_schema_is_static():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(ZTMM_M2209_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.ZTMM_M2209_SCHEMA)
    scratch.executescript(kcontracts.ZTMM_M2209_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_ztmm_dod_m2209_programs)").fetchall()]
    scratch.execute("INSERT INTO k_ztmm_dod_m2209_programs(org_id, program_code, program_name) VALUES(1, 'ZTA-X', 'A')")
    scratch.execute("INSERT INTO k_ztmm_dod_m2209_programs(org_id, program_code, program_name) VALUES(2, 'ZTA-X', 'B')")
    dup = False
    try:
        scratch.execute("INSERT INTO k_ztmm_dod_m2209_programs(org_id, program_code, program_name) VALUES(1, 'ZTA-X', 'C')")
    except sqlite3.IntegrityError:
        dup = True
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    block = src[src.index("ZTMM_M2209_SCHEMA = "):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block
    assert "{TABLE" not in block


def test_empty_org(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_ztmm_dod_m2209_programs")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_programs"] == 0 and s["avg_readiness_score"] == 100.0
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k != "avg_readiness_score")
    assert d["programs"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_ztmm_dod_m2209_programs)").fetchall()}
    assert cols == set(COLUMNS)


def test_seeded_demo_six_programs(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    assert [r["program_code"] for r in rows] == SEED_CODES
    assert all(not str(r["program_code"]).startswith("RS-") for r in rows)
    d = _get(TestClient(fastapi_app))
    m = {x["program_code"]: x for x in d["programs"]}
    assert d["summary"]["total_programs"] == 6
    assert m["ZTA-01"]["status"] == "fail" and m["ZTA-02"]["status"] == "fail"
    assert m["ZTA-03"]["status"] == "warn" and m["ZTA-04"]["status"] == "warn"
    assert m["ZTA-05"]["status"] == "pass" and m["ZTA-06"]["status"] == "pass"
    s = d["summary"]
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)

    x = m["ZTA-01"]
    assert x["program_name"] == "Legacy Logistics ERP Enclave" and x["authority_profile"] == "dod_mission"
    assert x["ztmm_networks_stage"] == "traditional" and x["ztmm_data_stage"] == "traditional"
    assert x["traditional_pillar_count"] == 2 and x["optimal_pillar_count"] == 0
    assert x["phishing_resistant_mfa_pct"] == 62 and x["omb_m2131_el_tier"] == "EL1"
    assert x["encrypted_dns_tls13_enforced"] == 0 and x["edr_endpoint_pct"] == 81
    assert x["dod_fy27_target_pct"] == 48 and x["days_since_assessment"] == 430
    assert x["score"] == 0
    assert _codes(d, "ZTA-01") == {
        "ztmm_pillar_traditional": "critical",
        "omb_m2209_phishing_resistant_mfa_below_80": "critical",
        "omb_m2131_event_logging_below_el2": "critical",
        "omb_m2209_encrypted_dns_tls13_not_enforced": "high",
        "omb_m2209_edr_deployment_below_95": "high",
        "dod_zt_fy2027_target_below_80": "high",
        "annual_zt_maturity_assessment_overdue": "high",
    }

    x = m["ZTA-02"]
    assert x["program_name"] == "Federal Grants Portal" and x["authority_profile"] == "federal_civilian"
    assert x["ztmm_identity_stage"] == "initial" and x["ztmm_devices_stage"] == "traditional"
    assert x["traditional_pillar_count"] == 1 and x["days_since_assessment"] == 210
    assert x["score"] == 0
    assert _codes(d, "ZTA-02") == {
        "ztmm_pillar_traditional": "critical",
        "omb_m2209_phishing_resistant_mfa_below_80": "critical",
        "omb_m2131_event_logging_below_el2": "critical",
        "omb_m2209_encrypted_dns_tls13_not_enforced": "high",
        "omb_m2209_edr_deployment_below_95": "high",
        "zt_target_capability_below_70": "high",
    }

    x = m["ZTA-03"]
    assert x["program_name"] == "Tactical Avionics Supply Enclave" and x["authority_profile"] == "dib_contractor"
    assert x["traditional_pillar_count"] == 0 and x["dod_fy27_target_pct"] == 72
    assert x["score"] == 70 and x["days_since_assessment"] == 120
    assert _codes(d, "ZTA-03") == {
        "omb_m2131_event_logging_el2_short_of_el3": "medium",
        "dod_zt_fy2027_target_below_80": "high",
    }

    x = m["ZTA-04"]
    assert x["program_name"] == "Global Finance Cloud Core" and x["authority_profile"] == "enterprise"
    assert x["phishing_resistant_mfa_pct"] == 91 and x["score"] == 80 and x["days_since_assessment"] == 95
    assert _codes(d, "ZTA-04") == {
        "omb_m2209_phishing_resistant_mfa_below_95": "medium",
        "omb_m2131_event_logging_el2_short_of_el3": "medium",
    }

    x = m["ZTA-05"]
    assert x["program_name"] == "Defense Mission Cloud Enclave" and x["authority_profile"] == "dod_mission"
    assert x["score"] == 100 and x["findings"] == [] and x["days_since_assessment"] == 45
    assert x["optimal_pillar_count"] == 2 and x["traditional_pillar_count"] == 0
    x = m["ZTA-06"]
    assert x["program_name"] == "Civilian Citizen Identity Platform" and x["authority_profile"] == "federal_civilian"
    assert x["score"] == 100 and x["findings"] == [] and x["days_since_assessment"] == 30
    assert x["optimal_pillar_count"] == 5

    assert s["traditional_pillar_programs"] == 2
    assert s["mfa_gap_count"] == 3
    assert s["el3_shortfall_count"] == 4
    assert s["dns_tls_gap_count"] == 2
    assert s["edr_gap_count"] == 2
    assert s["dod_fy27_gap_count"] == 3
    assert s["overdue_assessment_count"] == 1
    assert s["avg_readiness_score"] == round((0 + 0 + 70 + 80 + 100 + 100) / 6, 1)
    main_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    main_src = main_src[main_src.index("def main(argv=None):"):]
    assert "seed_1430_omb_m2209_ztmm_demo(s, org, A)" in main_src
    assert main_src.index("seed_1410_sec_8k_10k_cyber_demo(s, org, A)") < main_src.index("seed_1430_omb_m2209_ztmm_demo(s, org, A)")
    td.cleanup()


def test_scoring_omb_m2209_m2131_ztmm_dod_fy27_rules(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _prog(c, "P-OK")
        _prog(c, "P-TRAD-ONE", ztmm_apps_stage="traditional")
        _prog(c, "P-TRAD-TWO", ztmm_networks_stage="TRADITIONAL", ztmm_data_stage="traditional")
        _prog(c, "P-MFA-79", phishing_resistant_mfa_pct=79)
        _prog(c, "P-MFA-80", phishing_resistant_mfa_pct=80)
        _prog(c, "P-MFA-94", phishing_resistant_mfa_pct=94)
        _prog(c, "P-MFA-95", phishing_resistant_mfa_pct=95)
        _prog(c, "P-EL0", omb_m2131_el_tier="EL0")
        _prog(c, "P-EL1", omb_m2131_el_tier="el1")
        _prog(c, "P-EL2", omb_m2131_el_tier="EL2")
        _prog(c, "P-DNS", encrypted_dns_tls13_enforced=0)
        _prog(c, "P-EDR-94", edr_endpoint_pct=94)
        _prog(c, "P-EDR-95", edr_endpoint_pct=95)
        _prog(c, "P-DOD-79", authority_profile="dod_mission", dod_fy27_target_pct=79)
        _prog(c, "P-DIB-80", authority_profile="dib_contractor", dod_fy27_target_pct=80)
        _prog(c, "P-DIB-75", authority_profile="dib_contractor", dod_fy27_target_pct=75)
        _prog(c, "P-ENT-69", authority_profile="enterprise", dod_fy27_target_pct=69)
        _prog(c, "P-FED-70", authority_profile="federal_civilian", dod_fy27_target_pct=70)
        _prog(c, "P-FED-75", authority_profile="federal_civilian", dod_fy27_target_pct=75)
        _prog(c, "P-ASSESS-MISS", last_zt_assessment_date=None)
        _prog(c, "P-ASSESS-366", last_zt_assessment_date=_shift(-366))
        _prog(c, "P-ASSESS-365", last_zt_assessment_date=_shift(-365))
    d = _get(TestClient(fastapi_app))
    ok = _one(d, "P-OK")
    assert ok["score"] == 100 and ok["status"] == "pass" and ok["findings"] == []
    assert ok["optimal_pillar_count"] == 1 and ok["days_since_assessment"] == 30

    x = _one(d, "P-TRAD-ONE")
    assert _codes(d, "P-TRAD-ONE") == {"ztmm_pillar_traditional": "critical"}
    assert x["score"] == 75 and x["status"] == "fail" and x["traditional_pillar_count"] == 1
    assert x["findings"][0]["crosswalk_id"] == "CISA-ZTMM-v2.0"
    x = _one(d, "P-TRAD-TWO")
    assert _codes(d, "P-TRAD-TWO") == {"ztmm_pillar_traditional": "critical"}
    assert x["traditional_pillar_count"] == 2 and x["score"] == 75

    x = _one(d, "P-MFA-79")
    assert _codes(d, "P-MFA-79") == {"omb_m2209_phishing_resistant_mfa_below_80": "critical"}
    assert x["score"] == 75 and x["status"] == "fail"
    x = _one(d, "P-MFA-80")
    assert _codes(d, "P-MFA-80") == {"omb_m2209_phishing_resistant_mfa_below_95": "medium"}
    assert x["score"] == 90 and x["status"] == "warn"
    assert _codes(d, "P-MFA-94") == {"omb_m2209_phishing_resistant_mfa_below_95": "medium"}
    assert _codes(d, "P-MFA-95") == {} and _one(d, "P-MFA-95")["status"] == "pass"

    for code in ("P-EL0", "P-EL1"):
        x = _one(d, code)
        assert _codes(d, code) == {"omb_m2131_event_logging_below_el2": "critical"}
        assert x["score"] == 75 and x["status"] == "fail"
    assert _one(d, "P-EL1")["omb_m2131_el_tier"] == "EL1"
    x = _one(d, "P-EL2")
    assert _codes(d, "P-EL2") == {"omb_m2131_event_logging_el2_short_of_el3": "medium"}
    assert x["score"] == 90 and x["status"] == "warn" and x["el3_shortfall"] is True

    x = _one(d, "P-DNS")
    assert _codes(d, "P-DNS") == {"omb_m2209_encrypted_dns_tls13_not_enforced": "high"}
    assert x["score"] == 85 and x["status"] == "warn"
    x = _one(d, "P-EDR-94")
    assert _codes(d, "P-EDR-94") == {"omb_m2209_edr_deployment_below_95": "high"}
    assert x["score"] == 85 and x["status"] == "warn"
    assert _codes(d, "P-EDR-95") == {}

    x = _one(d, "P-DOD-79")
    assert _codes(d, "P-DOD-79") == {"dod_zt_fy2027_target_below_80": "high"}
    assert x["score"] == 80 and x["status"] == "warn"
    assert x["findings"][0]["crosswalk_id"] == "DoD-ZT-Strategy-FY2027"
    assert _codes(d, "P-DIB-80") == {}
    assert _codes(d, "P-DIB-75") == {"dod_zt_fy2027_target_below_80": "high"}
    x = _one(d, "P-ENT-69")
    assert _codes(d, "P-ENT-69") == {"zt_target_capability_below_70": "high"}
    assert x["score"] == 85 and x["status"] == "warn"
    assert _codes(d, "P-FED-70") == {}
    assert _codes(d, "P-FED-75") == {}

    assert _codes(d, "P-ASSESS-MISS") == {"annual_zt_maturity_assessment_overdue": "high"}
    assert _one(d, "P-ASSESS-MISS")["days_since_assessment"] is None
    x = _one(d, "P-ASSESS-366")
    assert _codes(d, "P-ASSESS-366") == {"annual_zt_maturity_assessment_overdue": "high"}
    assert x["score"] == 85 and x["status"] == "warn" and x["days_since_assessment"] == 366
    assert _codes(d, "P-ASSESS-365") == {} and _one(d, "P-ASSESS-365")["days_since_assessment"] == 365

    for p in d["programs"]:
        assert p["score"] == max(0, 100 - sum(f["penalty"] for f in p["findings"]))
        assert 0 <= p["score"] <= 100
        for f in p["findings"]:
            assert f["crosswalk_id"] in CROSSWALK


def test_score_below_60_without_critical_fails(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _prog(c, "P-LOW", encrypted_dns_tls13_enforced=0, edr_endpoint_pct=50, last_zt_assessment_date=None)
    x = _one(_get(TestClient(fastapi_app)), "P-LOW")
    assert x["critical_findings"] == 0 and x["score"] == 55 and x["status"] == "fail"


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    _seed_demo_rows()[2].cleanup()
    client = TestClient(fastapi_app)
    d = _get(client, authority_profile="DOD-MISSION")
    assert d["filters"]["authority_profile"] == "dod_mission"
    assert sorted(x["program_code"] for x in d["programs"]) == ["ZTA-01", "ZTA-05"]
    d = _get(client, authority_profile="federal civilian")
    assert sorted(x["program_code"] for x in d["programs"]) == ["ZTA-02", "ZTA-06"]
    d = _get(client, authority_profile="dib_contractor")
    assert [x["program_code"] for x in d["programs"]] == ["ZTA-03"]
    d = _get(client, authority_profile="enterprise")
    assert [x["program_code"] for x in d["programs"]] == ["ZTA-04"]
    for st, codes in (("FAIL", ["ZTA-01", "ZTA-02"]), ("warn", ["ZTA-03", "ZTA-04"]), ("pass", ["ZTA-05", "ZTA-06"])):
        d = _get(client, status=st)
        assert sorted(x["program_code"] for x in d["programs"]) == codes
    d = _get(client, omb_m2131_el_tier="el1")
    assert d["filters"]["omb_m2131_el_tier"] == "EL1"
    assert sorted(x["program_code"] for x in d["programs"]) == ["ZTA-01", "ZTA-02"]
    d = _get(client, omb_m2131_el_tier="EL2")
    assert sorted(x["program_code"] for x in d["programs"]) == ["ZTA-03", "ZTA-04"]
    d = _get(client, omb_m2131_el_tier="EL3")
    assert sorted(x["program_code"] for x in d["programs"]) == ["ZTA-05", "ZTA-06"]
    d = _get(client, omb_m2131_el_tier="EL0")
    assert d["programs"] == [] and d["summary"]["total_programs"] == 0
    d = _get(client, encrypted_dns_tls13_enforced="true")
    assert d["filters"]["encrypted_dns_tls13_enforced"] is True
    assert sorted(x["program_code"] for x in d["programs"]) == ["ZTA-03", "ZTA-04", "ZTA-05", "ZTA-06"]
    d = _get(client, encrypted_dns_tls13_enforced="false")
    assert sorted(x["program_code"] for x in d["programs"]) == ["ZTA-01", "ZTA-02"]
    d = _get(client, has_traditional_pillar="true")
    assert d["filters"]["has_traditional_pillar"] is True
    assert sorted(x["program_code"] for x in d["programs"]) == ["ZTA-01", "ZTA-02"]
    d = _get(client, has_traditional_pillar="false")
    assert sorted(x["program_code"] for x in d["programs"]) == ["ZTA-03", "ZTA-04", "ZTA-05", "ZTA-06"]
    d = _get(client, q="grants")
    assert [x["program_code"] for x in d["programs"]] == ["ZTA-02"]
    d = _get(client, q="AVIONICS SUPPLY CHAIN")
    assert [x["program_code"] for x in d["programs"]] == ["ZTA-03"]
    d = _get(client, q="zta-0")
    assert d["summary"]["total_programs"] == 6
    d = _get(client, q="citizen identity")
    assert [x["program_code"] for x in d["programs"]] == ["ZTA-06"]
    d = _get(client, authority_profile="bogus", status="bogus", omb_m2131_el_tier="EL9", has_traditional_pillar="maybe")
    assert d["summary"]["total_programs"] == 6
    d = _get(client, authority_profile="dod_mission", status="pass")
    assert [x["program_code"] for x in d["programs"]] == ["ZTA-05"]
    assert d["summary"]["pass_count"] == 1


def test_markdown_rendering(monkeypatch):
    _auth(monkeypatch)
    _seed_demo_rows()[2].cleanup()
    client = TestClient(fastapi_app)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    assert "omb-m2209-dod-ztmm-maturity-audit.md" in r.headers.get("content-disposition", "")
    body = r.text
    for code in SEED_CODES:
        assert code in body
    assert "Legacy Logistics ERP Enclave" in body
    assert "ztmm_pillar_traditional" in body
    assert "omb_m2209_phishing_resistant_mfa_below_80" in body
    assert "omb_m2131_event_logging_below_el2" in body
    assert "dod_zt_fy2027_target_below_80" in body
    for cid in CROSSWALK:
        assert cid in body
    assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "markdown", "status": "pass"})
    assert "ZTA-05" in r.text and "ZTA-01" not in r.text


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def test_table_recreation_after_drop(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _prog(c, "P-01")
        c.execute("DROP TABLE k_ztmm_dod_m2209_programs")
    d = _get(TestClient(fastapi_app))
    assert d["summary"]["total_programs"] == 0
    kcontracts.ensure_ztmm_dod_m2209_table()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_ztmm_dod_m2209_programs)").fetchall()}
    assert cols == set(COLUMNS)


def test_crosswalk_ids_and_registered_in_apispec_and_sources_scrubbed(monkeypatch):
    _auth(monkeypatch)
    d = _get(TestClient(fastapi_app))
    assert d["crosswalk_ids"] == CROSSWALK
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert key in apispec.SINGLE_OBJECTS
    assert key in apispec._EXTRA_TREES
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index("ZTMM_M2209_SCHEMA = "):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1430_omb_m2209_ztmm_demo"):seed_src.index("def main(argv=None):")]
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines() if "contracts/omb-m2209-dod-ztmm-maturity-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = (ROOT / "tests/test_v1430_omb_m2209_dod_ztmm_maturity_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
    assert "omb-m2209-dod-ztmm-maturity-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "omb-m2209-dod-ztmm-maturity-audit" in (ROOT / "docs/api/README.md").read_text()
