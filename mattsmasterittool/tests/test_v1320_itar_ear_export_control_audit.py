"""Tests for v13.20 ITAR (22 CFR Parts 120-130), EAR (15 CFR Parts 730-774), TAA / License & Deemed-Export Compliance Auditor."""
import datetime as dt
import importlib.util
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1320_itar_ear_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/itar-ear-export-control-audit"
TABLE = "k_itar_ear_export_programs"
BANNED = "c" + "ov"
COLUMNS = (
    "id", "org_id", "program_code", "program_name", "regime", "classification_code",
    "ddtc_registration_expiry", "license_or_taa_id", "license_expiry_date", "tcp_last_review_date",
    "us_person_enclave_enforced", "foreign_national_deemed_export_unauth", "empowered_official_assigned",
    "annual_training_pct", "open_vsd_count", "owner_name", "notes", "created_at",
)
SUMMARY_KEYS = (
    "total_programs", "pass_count", "warn_count", "fail_count", "itar_programs_count", "ear_programs_count",
    "enclave_gap_count", "deemed_export_violation_total", "expired_ddtc_count", "expired_license_count",
    "overdue_tcp_count", "open_vsd_total", "avg_readiness_score",
)
CROSSWALK = [
    "ITAR-22CFR122-DDTC-Reg", "ITAR-22CFR120.67-EO", "ITAR-22CFR124-TAA-MLA",
    "EAR-15CFR734.13-Deemed-Export", "NIST-800-171-3.1-Access",
]
SEED_CODES = ["EXP-01", "EXP-02", "EXP-03", "EXP-04", "EXP-05", "EXP-06"]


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
    kcontracts.ensure_itar_ear_export_table()
    c.execute("DELETE FROM k_itar_ear_export_programs")


def _prog(c, code, name="Generic Export Program", **kw):
    row = dict(
        org_id=1, program_code=code, program_name=name, regime="itar_usml", classification_code="USML-Cat-XI",
        ddtc_registration_expiry=_shift(200), license_or_taa_id="TAA-2026-0001", license_expiry_date=_shift(200),
        tcp_last_review_date=_shift(-60), us_person_enclave_enforced=1, foreign_national_deemed_export_unauth=0,
        empowered_official_assigned=1, annual_training_pct=100, open_vsd_count=0,
        owner_name="Example Export Owner", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_itar_ear_export_programs(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["programs"] if p["program_code"] == code)


def _codes(d, code):
    return {f["code"]: f["severity"] for f in _one(d, code)["findings"]}


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1320", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows():
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    mod.seed_1320_itar_ear_export_demo(s, 1, {})
    mod.seed_1320_itar_ear_export_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_itar_ear_export_programs ORDER BY program_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_itar_ear_export_programs(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td


def test_migration_creates_table_and_schema_is_static():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(ITAR_EAR_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.ITAR_EAR_SCHEMA)
    scratch.executescript(kcontracts.ITAR_EAR_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_itar_ear_export_programs)").fetchall()]
    scratch.execute("INSERT INTO k_itar_ear_export_programs(org_id, program_code, program_name) VALUES(1, 'EXP-X', 'A')")
    scratch.execute("INSERT INTO k_itar_ear_export_programs(org_id, program_code, program_name) VALUES(2, 'EXP-X', 'B')")
    dup = False
    try:
        scratch.execute("INSERT INTO k_itar_ear_export_programs(org_id, program_code, program_name) VALUES(1, 'EXP-X', 'C')")
    except sqlite3.IntegrityError:
        dup = True
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    block = src[src.index("ITAR_EAR_SCHEMA = "):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block
    assert "{TABLE" not in block


def test_empty_org(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_itar_ear_export_programs")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_programs"] == 0 and s["avg_readiness_score"] == 100.0
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k not in ("avg_readiness_score",))
    assert d["programs"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_itar_ear_export_programs)").fetchall()}
    assert cols == set(COLUMNS)


def test_seeded_demo_six_programs(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    assert [r["program_code"] for r in rows] == SEED_CODES
    assert all(not str(r["program_code"]).startswith("RS-") for r in rows)
    d = _get(TestClient(fastapi_app))
    m = {x["program_code"]: x for x in d["programs"]}
    assert d["summary"]["total_programs"] == 6
    assert m["EXP-01"]["status"] == "fail" and m["EXP-02"]["status"] == "fail"
    assert m["EXP-03"]["status"] == "warn" and m["EXP-04"]["status"] == "warn"
    assert m["EXP-05"]["status"] == "pass" and m["EXP-06"]["status"] == "pass"
    s = d["summary"]
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["EXP-01"]["program_name"] == "Aegis-Sim Avionics Telemetry Bus"
    assert m["EXP-01"]["foreign_national_deemed_export_unauth"] == 2 and m["EXP-01"]["us_person_enclave_enforced"] == 0
    assert m["EXP-01"]["days_to_ddtc_expiry"] == -20 and m["EXP-01"]["open_vsd_count"] == 1
    assert m["EXP-02"]["license_or_taa_id"] == "TAA-2025-0188" and m["EXP-02"]["days_to_license_expiry"] == -30
    assert m["EXP-02"]["empowered_official_assigned"] == 0 and m["EXP-02"]["days_since_tcp_review"] == 420
    assert m["EXP-02"]["annual_training_pct"] == 78
    assert m["EXP-03"]["days_to_license_expiry"] == 28 and m["EXP-03"]["days_since_tcp_review"] == 390
    assert m["EXP-04"]["open_vsd_count"] == 1 and m["EXP-04"]["annual_training_pct"] == 96
    assert m["EXP-05"]["score"] == 100 and m["EXP-05"]["days_to_ddtc_expiry"] == 240 and m["EXP-05"]["days_to_license_expiry"] == 300
    assert m["EXP-06"]["score"] == 100 and m["EXP-06"]["days_to_license_expiry"] == 270 and m["EXP-06"]["days_since_tcp_review"] == 45
    assert s["itar_programs_count"] == 4 and s["ear_programs_count"] == 3
    assert s["enclave_gap_count"] == 1 and s["deemed_export_violation_total"] == 2
    assert s["expired_ddtc_count"] == 1 and s["expired_license_count"] == 1
    assert s["overdue_tcp_count"] == 2 and s["open_vsd_total"] == 2
    assert s["avg_readiness_score"] == round(sum(x["score"] for x in d["programs"]) / 6, 1)
    main_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    main_src = main_src[main_src.index("def main(argv=None):"):]
    assert "seed_1320_itar_ear_export_demo(s, org, A)" in main_src
    assert main_src.index("seed_1280_ferpa_coppa_edtech_demo(s, org, A)") < main_src.index("seed_1320_itar_ear_export_demo(s, org, A)")
    td.cleanup()


def test_scoring_rules(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _prog(c, "P-OK")
        _prog(c, "P-DEEMED", foreign_national_deemed_export_unauth=1)
        _prog(c, "P-ENCL", us_person_enclave_enforced=0)
        _prog(c, "P-EAR-ENCL", regime="ear_eccn", classification_code="ECCN-5A002", us_person_enclave_enforced=0,
              ddtc_registration_expiry=None, empowered_official_assigned=0)
        _prog(c, "P-DDTC-MISS", ddtc_registration_expiry=None)
        _prog(c, "P-DDTC-EXP", regime="dual_itar_ear", ddtc_registration_expiry=_shift(-1))
        _prog(c, "P-DDTC-SOON", ddtc_registration_expiry=_shift(45))
        _prog(c, "P-DDTC-OK", ddtc_registration_expiry=_shift(46))
        _prog(c, "P-LIC-EXP", license_expiry_date=_shift(-1))
        _prog(c, "P-LIC-SOON", license_expiry_date=_shift(0))
        _prog(c, "P-LIC-OK", license_expiry_date=_shift(46))
        _prog(c, "P-EO", empowered_official_assigned=0)
        _prog(c, "P-TCP-MISS", tcp_last_review_date=None)
        _prog(c, "P-TCP-OLD", tcp_last_review_date=_shift(-366))
        _prog(c, "P-TCP-OK", tcp_last_review_date=_shift(-365))
        _prog(c, "P-TRN-LOW", annual_training_pct=84)
        _prog(c, "P-TRN-MID", annual_training_pct=85)
        _prog(c, "P-VSD", open_vsd_count=2)
        _prog(c, "P-SCORE", regime="ear_eccn", tcp_last_review_date=_shift(-400), annual_training_pct=50, open_vsd_count=1)
    d = _get(TestClient(fastapi_app))
    ok = _one(d, "P-OK")
    assert ok["score"] == 100 and ok["status"] == "pass" and ok["findings"] == []
    x = _one(d, "P-DEEMED")
    assert _codes(d, "P-DEEMED") == {"deemed_export_unauthorized_foreign_national": "critical"}
    assert x["score"] == 65 and x["status"] == "fail"
    x = _one(d, "P-ENCL")
    assert _codes(d, "P-ENCL") == {"us_person_enclave_not_enforced": "critical"} and x["score"] == 70 and x["status"] == "fail"
    assert _codes(d, "P-EAR-ENCL") == {} and _one(d, "P-EAR-ENCL")["status"] == "pass"
    assert _codes(d, "P-DDTC-MISS") == {"ddtc_registration_expired_or_missing": "critical"}
    assert _one(d, "P-DDTC-MISS")["score"] == 75 and _one(d, "P-DDTC-MISS")["days_to_ddtc_expiry"] is None
    assert _codes(d, "P-DDTC-EXP") == {"ddtc_registration_expired_or_missing": "critical"}
    x = _one(d, "P-DDTC-SOON")
    assert _codes(d, "P-DDTC-SOON") == {"ddtc_registration_expiring_soon": "medium"} and x["score"] == 90 and x["status"] == "warn"
    assert _codes(d, "P-DDTC-OK") == {}
    x = _one(d, "P-LIC-EXP")
    assert _codes(d, "P-LIC-EXP") == {"export_license_expired": "critical"} and x["score"] == 75 and x["status"] == "fail"
    x = _one(d, "P-LIC-SOON")
    assert _codes(d, "P-LIC-SOON") == {"export_license_expiring_soon": "medium"} and x["score"] == 90 and x["status"] == "warn"
    assert _codes(d, "P-LIC-OK") == {}
    x = _one(d, "P-EO")
    assert _codes(d, "P-EO") == {"empowered_official_unassigned": "high"} and x["score"] == 80 and x["status"] == "warn"
    assert _codes(d, "P-TCP-MISS") == {"tcp_annual_review_overdue": "high"}
    x = _one(d, "P-TCP-OLD")
    assert _codes(d, "P-TCP-OLD") == {"tcp_annual_review_overdue": "high"} and x["score"] == 85 and x["status"] == "warn"
    assert _codes(d, "P-TCP-OK") == {}
    x = _one(d, "P-TRN-LOW")
    assert _codes(d, "P-TRN-LOW") == {"export_training_below_85": "high"} and x["score"] == 85
    x = _one(d, "P-TRN-MID")
    assert _codes(d, "P-TRN-MID") == {"export_training_incomplete": "medium"} and x["score"] == 95 and x["status"] == "warn"
    x = _one(d, "P-VSD")
    assert _codes(d, "P-VSD") == {"open_voluntary_self_disclosure": "high"} and x["score"] == 80 and x["status"] == "warn"
    x = _one(d, "P-SCORE")
    assert x["score"] == 50 and x["status"] == "fail" and x["critical_findings"] == 0
    for p in d["programs"]:
        assert p["score"] == max(0, 100 - sum(f["penalty"] for f in p["findings"]))
        assert 0 <= p["score"] <= 100


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    _seed_demo_rows()[2].cleanup()
    client = TestClient(fastapi_app)
    d = _get(client, regime="EAR-ECCN")
    assert d["filters"]["regime"] == "ear_eccn"
    assert sorted(x["program_code"] for x in d["programs"]) == ["EXP-03", "EXP-06"]
    d = _get(client, regime="dual itar ear")
    assert [x["program_code"] for x in d["programs"]] == ["EXP-02"]
    d = _get(client, regime="itar_usml")
    assert sorted(x["program_code"] for x in d["programs"]) == ["EXP-01", "EXP-04", "EXP-05"]
    for st, codes in (("FAIL", ["EXP-01", "EXP-02"]), ("warn", ["EXP-03", "EXP-04"]), ("pass", ["EXP-05", "EXP-06"])):
        d = _get(client, status=st)
        assert sorted(x["program_code"] for x in d["programs"]) == codes
    d = _get(client, us_person_enclave_enforced="false")
    assert d["filters"]["us_person_enclave_enforced"] is False
    assert [x["program_code"] for x in d["programs"]] == ["EXP-01"]
    d = _get(client, us_person_enclave_enforced="true")
    assert d["summary"]["total_programs"] == 5
    d = _get(client, empowered_official_assigned="false")
    assert [x["program_code"] for x in d["programs"]] == ["EXP-02"]
    d = _get(client, empowered_official_assigned="true")
    assert d["summary"]["total_programs"] == 5
    d = _get(client, has_open_vsd="true")
    assert d["filters"]["has_open_vsd"] is True
    assert sorted(x["program_code"] for x in d["programs"]) == ["EXP-01", "EXP-04"]
    d = _get(client, has_open_vsd="false")
    assert sorted(x["program_code"] for x in d["programs"]) == ["EXP-02", "EXP-03", "EXP-05", "EXP-06"]
    d = _get(client, q="helios")
    assert [x["program_code"] for x in d["programs"]] == ["EXP-02"]
    d = _get(client, q="eccn-5a002")
    assert [x["program_code"] for x in d["programs"]] == ["EXP-03"]
    d = _get(client, q="taa-2026-0411")
    assert [x["program_code"] for x in d["programs"]] == ["EXP-04"]
    d = _get(client, q="FOUNDRY TRADE")
    assert [x["program_code"] for x in d["programs"]] == ["EXP-06"]
    d = _get(client, q="exp-0")
    assert d["summary"]["total_programs"] == 6
    d = _get(client, regime="bogus", status="bogus", us_person_enclave_enforced="maybe")
    assert d["summary"]["total_programs"] == 6
    d = _get(client, regime="itar_usml", status="pass")
    assert [x["program_code"] for x in d["programs"]] == ["EXP-05"]


def test_markdown_rendering(monkeypatch):
    _auth(monkeypatch)
    _seed_demo_rows()[2].cleanup()
    client = TestClient(fastapi_app)
    for fmt in ("md", "markdown"):
        r = client.get(URL, params={"format": fmt})
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("text/markdown")
        body = r.text
        assert body.startswith("# Executive ITAR, EAR")
        for h in ("## Summary", "## Programs", "## Findings", "## Crosswalk"):
            assert h in body
        for code in SEED_CODES:
            assert code in body
        assert "deemed_export_unauthorized_foreign_national" in body
        assert "us_person_enclave_not_enforced" in body
        assert "export_license_expired" in body
        for cid in CROSSWALK:
            assert cid in body
        assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "status": "pass"})
    assert "EXP-05" in r.text and "EXP-01" not in r.text


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def test_table_recreation_after_drop(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _prog(c, "P-01")
        c.execute("DROP TABLE k_itar_ear_export_programs")
    d = _get(TestClient(fastapi_app))
    assert d["summary"]["total_programs"] == 0
    kcontracts.ensure_itar_ear_export_table()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_itar_ear_export_programs)").fetchall()}
    assert cols == set(COLUMNS)


def test_registered_in_apispec_and_sources_scrubbed():
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert key in apispec.SINGLE_OBJECTS
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index("ITAR_EAR_SCHEMA = "):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1320_itar_ear_export_demo"):seed_src.index("def main(argv=None):")]
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines() if "contracts/itar-ear-export-control-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = (ROOT / "tests/test_v1320_itar_ear_export_control_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
    assert "itar-ear-export-control-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "itar-ear-export-control-audit" in (ROOT / "docs/api/README.md").read_text()
