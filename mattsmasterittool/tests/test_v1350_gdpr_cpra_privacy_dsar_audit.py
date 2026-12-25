"""Tests for v13.50 GDPR (EU 2016/679) & US Multi-State Privacy (CCPA/CPRA, CPA, TDPSA) ROPA, DPIA, Cross-Border SCC/TIA & DSAR / 72h Breach SLA Auditor."""
import datetime as dt
import importlib.util
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1350_gdpr_cpra_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/gdpr-cpra-privacy-dsar-audit"
TABLE = "k_gdpr_cpra_privacy_programs"
BANNED = "c" + "ov"
COLUMNS = (
    "id", "org_id", "program_code", "system_name", "data_jurisdiction", "lawful_basis", "dpo_appointed",
    "ropa_last_updated_date", "dpia_required", "dpia_completed", "cross_border_transfer", "scc_tia_valid",
    "gpc_optout_honored", "overdue_dsar_count", "breach_notify_sla_hours", "subprocessor_dpa_gaps",
    "owner_name", "notes", "created_at",
)
SUMMARY_KEYS = (
    "total_programs", "pass_count", "warn_count", "fail_count", "missing_dpia_count", "invalid_transfer_count",
    "breach_sla_breach_count", "gpc_gap_count", "missing_dpo_count", "stale_ropa_count", "overdue_dsar_total",
    "subprocessor_dpa_gaps_total", "avg_readiness_score",
)
CROSSWALK = [
    "GDPR-Art30-ROPA", "GDPR-Art33-72h-Breach", "GDPR-Art35-DPIA", "GDPR-Art46-SCC-TIA", "CPRA-1798.135-GPC-DSAR",
]
SEED_CODES = ["PRIV-01", "PRIV-02", "PRIV-03", "PRIV-04", "PRIV-05", "PRIV-06"]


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
    kcontracts.ensure_gdpr_cpra_privacy_table()
    c.execute("DELETE FROM k_gdpr_cpra_privacy_programs")


def _prog(c, code, name="Generic Privacy System", **kw):
    row = dict(
        org_id=1, program_code=code, system_name=name, data_jurisdiction="eu_gdpr", lawful_basis="contract",
        dpo_appointed=1, ropa_last_updated_date=_shift(-30), dpia_required=0, dpia_completed=0,
        cross_border_transfer=0, scc_tia_valid=0, gpc_optout_honored=1, overdue_dsar_count=0,
        breach_notify_sla_hours=48, subprocessor_dpa_gaps=0, owner_name="Example Privacy Owner", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_gdpr_cpra_privacy_programs(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1350", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows():
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    mod.seed_1350_gdpr_cpra_privacy_demo(s, 1, {})
    mod.seed_1350_gdpr_cpra_privacy_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_gdpr_cpra_privacy_programs ORDER BY program_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_gdpr_cpra_privacy_programs(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td


def test_migration_creates_table_and_schema_is_static():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(GDPR_CPRA_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.GDPR_CPRA_SCHEMA)
    scratch.executescript(kcontracts.GDPR_CPRA_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_gdpr_cpra_privacy_programs)").fetchall()]
    scratch.execute("INSERT INTO k_gdpr_cpra_privacy_programs(org_id, program_code, system_name) VALUES(1, 'PRIV-X', 'A')")
    scratch.execute("INSERT INTO k_gdpr_cpra_privacy_programs(org_id, program_code, system_name) VALUES(2, 'PRIV-X', 'B')")
    dup = False
    try:
        scratch.execute("INSERT INTO k_gdpr_cpra_privacy_programs(org_id, program_code, system_name) VALUES(1, 'PRIV-X', 'C')")
    except sqlite3.IntegrityError:
        dup = True
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    block = src[src.index("GDPR_CPRA_SCHEMA = "):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block
    assert "{TABLE" not in block


def test_empty_org(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_gdpr_cpra_privacy_programs")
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
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_gdpr_cpra_privacy_programs)").fetchall()}
    assert cols == set(COLUMNS)


def test_seeded_demo_six_programs(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    assert [r["program_code"] for r in rows] == SEED_CODES
    assert all(not str(r["program_code"]).startswith("RS-") for r in rows)
    d = _get(TestClient(fastapi_app))
    m = {x["program_code"]: x for x in d["programs"]}
    assert d["summary"]["total_programs"] == 6
    assert m["PRIV-01"]["status"] == "fail" and m["PRIV-02"]["status"] == "fail"
    assert m["PRIV-03"]["status"] == "warn" and m["PRIV-04"]["status"] == "warn"
    assert m["PRIV-05"]["status"] == "pass" and m["PRIV-06"]["status"] == "pass"
    s = d["summary"]
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["PRIV-01"]["system_name"] == "NovaMart Global AdTech CDP"
    assert m["PRIV-01"]["data_jurisdiction"] == "global_dual" and m["PRIV-01"]["score"] == 0
    assert m["PRIV-01"]["missing_dpia"] and m["PRIV-01"]["invalid_transfer"] and m["PRIV-01"]["gpc_gap"]
    assert m["PRIV-01"]["overdue_dsar_count"] == 9 and m["PRIV-01"]["breach_notify_sla_hours"] == 96
    assert m["PRIV-02"]["system_name"] == "EuroPulse HR Analytics & Biometrics"
    assert m["PRIV-02"]["dpo_appointed"] == 0 and m["PRIV-02"]["days_since_ropa_update"] == 260
    assert m["PRIV-02"]["subprocessor_dpa_gaps"] == 4 and m["PRIV-02"]["breach_notify_sla_hours"] == 84
    assert m["PRIV-02"]["score"] == 0
    assert m["PRIV-03"]["days_since_ropa_update"] == 210 and m["PRIV-03"]["overdue_dsar_count"] == 3
    assert m["PRIV-03"]["gpc_optout_honored"] == 1 and m["PRIV-03"]["score"] == 75
    assert m["PRIV-04"]["subprocessor_dpa_gaps"] == 2 and m["PRIV-04"]["overdue_dsar_count"] == 2
    assert m["PRIV-04"]["score"] == 80
    assert m["PRIV-05"]["score"] == 100 and m["PRIV-05"]["days_since_ropa_update"] == 30 and m["PRIV-05"]["findings"] == []
    assert m["PRIV-06"]["score"] == 100 and m["PRIV-06"]["days_since_ropa_update"] == 40 and m["PRIV-06"]["findings"] == []
    assert s["missing_dpia_count"] == 2 and s["invalid_transfer_count"] == 1
    assert s["breach_sla_breach_count"] == 2 and s["gpc_gap_count"] == 1
    assert s["missing_dpo_count"] == 1 and s["stale_ropa_count"] == 2
    assert s["overdue_dsar_total"] == 14 and s["subprocessor_dpa_gaps_total"] == 6
    assert s["avg_readiness_score"] == round(sum(x["score"] for x in d["programs"]) / 6, 1)
    main_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    main_src = main_src[main_src.index("def main(argv=None):"):]
    assert "seed_1350_gdpr_cpra_privacy_demo(s, org, A)" in main_src
    assert main_src.index("seed_1330_nispom_fcl_foci_demo(s, org, A)") < main_src.index("seed_1350_gdpr_cpra_privacy_demo(s, org, A)")
    td.cleanup()


def test_scoring_rules(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _prog(c, "P-OK")
        _prog(c, "P-DPIA", dpia_required=1, dpia_completed=0)
        _prog(c, "P-DPIA-DONE", dpia_required=1, dpia_completed=1)
        _prog(c, "P-XFER", cross_border_transfer=1, scc_tia_valid=0)
        _prog(c, "P-XFER-OK", cross_border_transfer=1, scc_tia_valid=1)
        _prog(c, "P-SLA-73", breach_notify_sla_hours=73)
        _prog(c, "P-SLA-72", breach_notify_sla_hours=72)
        _prog(c, "P-GPC-US", data_jurisdiction="us_ccpa_cpra", gpc_optout_honored=0)
        _prog(c, "P-GPC-DUAL", data_jurisdiction="global_dual", gpc_optout_honored=0)
        _prog(c, "P-GPC-EU", data_jurisdiction="eu_gdpr", gpc_optout_honored=0)
        _prog(c, "P-DPO-EU", dpo_appointed=0)
        _prog(c, "P-DPO-UK", data_jurisdiction="uk_gdpr", dpo_appointed=0)
        _prog(c, "P-DPO-US", data_jurisdiction="us_ccpa_cpra", dpo_appointed=0)
        _prog(c, "P-DSAR-5", overdue_dsar_count=5)
        _prog(c, "P-DSAR-4", overdue_dsar_count=4)
        _prog(c, "P-ROPA-MISS", ropa_last_updated_date=None)
        _prog(c, "P-ROPA-OLD", ropa_last_updated_date=_shift(-181))
        _prog(c, "P-ROPA-OK", ropa_last_updated_date=_shift(-180))
        _prog(c, "P-DPA-3", subprocessor_dpa_gaps=3)
        _prog(c, "P-DPA-2", subprocessor_dpa_gaps=2)
        _prog(c, "P-SCORE", data_jurisdiction="us_ccpa_cpra", ropa_last_updated_date=_shift(-200),
              overdue_dsar_count=1, subprocessor_dpa_gaps=1, dpo_appointed=0)
    d = _get(TestClient(fastapi_app))
    ok = _one(d, "P-OK")
    assert ok["score"] == 100 and ok["status"] == "pass" and ok["findings"] == []
    x = _one(d, "P-DPIA")
    assert _codes(d, "P-DPIA") == {"dpia_missing_for_high_risk_processing": "critical"}
    assert x["score"] == 70 and x["status"] == "fail"
    assert _codes(d, "P-DPIA-DONE") == {}
    x = _one(d, "P-XFER")
    assert _codes(d, "P-XFER") == {"invalid_cross_border_transfer_mechanism": "critical"}
    assert x["score"] == 70 and x["status"] == "fail"
    assert _codes(d, "P-XFER-OK") == {}
    x = _one(d, "P-SLA-73")
    assert _codes(d, "P-SLA-73") == {"breach_notification_sla_exceeds_72h": "critical"}
    assert x["score"] == 75 and x["status"] == "fail"
    assert _codes(d, "P-SLA-72") == {}
    x = _one(d, "P-GPC-US")
    assert _codes(d, "P-GPC-US") == {"gpc_optout_signal_not_honored": "critical"} and x["score"] == 75 and x["status"] == "fail"
    assert _codes(d, "P-GPC-DUAL") == {"gpc_optout_signal_not_honored": "critical"}
    assert _codes(d, "P-GPC-EU") == {}
    x = _one(d, "P-DPO-EU")
    assert _codes(d, "P-DPO-EU") == {"dpo_unassigned": "high"} and x["score"] == 80 and x["status"] == "warn"
    assert _codes(d, "P-DPO-UK") == {"dpo_unassigned": "high"}
    assert _codes(d, "P-DPO-US") == {} and _one(d, "P-DPO-US")["status"] == "pass"
    x = _one(d, "P-DSAR-5")
    assert _codes(d, "P-DSAR-5") == {"overdue_dsar_requests": "high"} and x["score"] == 80 and x["status"] == "warn"
    x = _one(d, "P-DSAR-4")
    assert _codes(d, "P-DSAR-4") == {"overdue_dsar_requests": "medium"} and x["score"] == 90 and x["status"] == "warn"
    assert _codes(d, "P-ROPA-MISS") == {"ropa_stale_over_180_days": "high"}
    assert _one(d, "P-ROPA-MISS")["days_since_ropa_update"] is None
    x = _one(d, "P-ROPA-OLD")
    assert _codes(d, "P-ROPA-OLD") == {"ropa_stale_over_180_days": "high"} and x["score"] == 85 and x["status"] == "warn"
    assert x["days_since_ropa_update"] == 181
    assert _codes(d, "P-ROPA-OK") == {} and _one(d, "P-ROPA-OK")["days_since_ropa_update"] == 180
    x = _one(d, "P-DPA-3")
    assert _codes(d, "P-DPA-3") == {"subprocessor_dpa_gaps": "high"} and x["score"] == 85 and x["status"] == "warn"
    x = _one(d, "P-DPA-2")
    assert _codes(d, "P-DPA-2") == {"subprocessor_dpa_gaps": "medium"} and x["score"] == 90 and x["status"] == "warn"
    x = _one(d, "P-SCORE")
    assert x["score"] == 65 and x["status"] == "warn" and x["critical_findings"] == 0
    for p in d["programs"]:
        assert p["score"] == max(0, 100 - sum(f["penalty"] for f in p["findings"]))
        assert 0 <= p["score"] <= 100
        for f in p["findings"]:
            assert f["crosswalk_id"] in CROSSWALK


def test_score_below_60_without_critical_fails(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _prog(c, "P-LOW", dpo_appointed=0, ropa_last_updated_date=None, overdue_dsar_count=6, subprocessor_dpa_gaps=3)
    x = _one(_get(TestClient(fastapi_app)), "P-LOW")
    assert x["critical_findings"] == 0 and x["score"] == 30 and x["status"] == "fail"


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    _seed_demo_rows()[2].cleanup()
    client = TestClient(fastapi_app)
    d = _get(client, data_jurisdiction="GLOBAL-DUAL")
    assert d["filters"]["data_jurisdiction"] == "global_dual"
    assert sorted(x["program_code"] for x in d["programs"]) == ["PRIV-01", "PRIV-05"]
    d = _get(client, data_jurisdiction="us ccpa/cpra")
    assert sorted(x["program_code"] for x in d["programs"]) == ["PRIV-03", "PRIV-06"]
    d = _get(client, data_jurisdiction="eu_gdpr")
    assert [x["program_code"] for x in d["programs"]] == ["PRIV-02"]
    d = _get(client, data_jurisdiction="uk_gdpr")
    assert [x["program_code"] for x in d["programs"]] == ["PRIV-04"]
    for st, codes in (("FAIL", ["PRIV-01", "PRIV-02"]), ("warn", ["PRIV-03", "PRIV-04"]), ("pass", ["PRIV-05", "PRIV-06"])):
        d = _get(client, status=st)
        assert sorted(x["program_code"] for x in d["programs"]) == codes
    d = _get(client, dpia_required="true")
    assert d["filters"]["dpia_required"] is True
    assert sorted(x["program_code"] for x in d["programs"]) == ["PRIV-01", "PRIV-02", "PRIV-04", "PRIV-05", "PRIV-06"]
    d = _get(client, dpia_required="false")
    assert [x["program_code"] for x in d["programs"]] == ["PRIV-03"]
    d = _get(client, cross_border_transfer="true")
    assert sorted(x["program_code"] for x in d["programs"]) == ["PRIV-01", "PRIV-04", "PRIV-05"]
    d = _get(client, cross_border_transfer="false")
    assert sorted(x["program_code"] for x in d["programs"]) == ["PRIV-02", "PRIV-03", "PRIV-06"]
    d = _get(client, has_overdue_dsar="true")
    assert d["filters"]["has_overdue_dsar"] is True
    assert sorted(x["program_code"] for x in d["programs"]) == ["PRIV-01", "PRIV-03", "PRIV-04"]
    d = _get(client, has_overdue_dsar="false")
    assert sorted(x["program_code"] for x in d["programs"]) == ["PRIV-02", "PRIV-05", "PRIV-06"]
    d = _get(client, q="europulse")
    assert [x["program_code"] for x in d["programs"]] == ["PRIV-02"]
    d = _get(client, q="THAMESFIN DATA")
    assert [x["program_code"] for x in d["programs"]] == ["PRIV-04"]
    d = _get(client, q="priv-0")
    assert d["summary"]["total_programs"] == 6
    d = _get(client, q="patient portal")
    assert [x["program_code"] for x in d["programs"]] == ["PRIV-06"]
    d = _get(client, data_jurisdiction="bogus", status="bogus", dpia_required="maybe")
    assert d["summary"]["total_programs"] == 6
    d = _get(client, data_jurisdiction="global_dual", status="pass")
    assert [x["program_code"] for x in d["programs"]] == ["PRIV-05"]
    assert d["summary"]["pass_count"] == 1


def test_markdown_rendering(monkeypatch):
    _auth(monkeypatch)
    _seed_demo_rows()[2].cleanup()
    client = TestClient(fastapi_app)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    assert "gdpr-cpra-privacy-dsar-audit.md" in r.headers.get("content-disposition", "")
    body = r.text
    for code in SEED_CODES:
        assert code in body
    assert "NovaMart Global AdTech CDP" in body
    assert "dpia_missing_for_high_risk_processing" in body
    assert "invalid_cross_border_transfer_mechanism" in body
    assert "breach_notification_sla_exceeds_72h" in body
    assert "gpc_optout_signal_not_honored" in body
    for cid in CROSSWALK:
        assert cid in body
    assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "status": "pass"})
    assert "PRIV-05" in r.text and "PRIV-01" not in r.text


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def test_table_recreation_after_drop(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _prog(c, "P-01")
        c.execute("DROP TABLE k_gdpr_cpra_privacy_programs")
    d = _get(TestClient(fastapi_app))
    assert d["summary"]["total_programs"] == 0
    kcontracts.ensure_gdpr_cpra_privacy_table()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_gdpr_cpra_privacy_programs)").fetchall()}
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
    txt = txt[txt.index("GDPR_CPRA_SCHEMA = "):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1350_gdpr_cpra_privacy_demo"):seed_src.index("def main(argv=None):")]
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines() if "contracts/gdpr-cpra-privacy-dsar-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = (ROOT / "tests/test_v1350_gdpr_cpra_privacy_dsar_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
    assert "gdpr-cpra-privacy-dsar-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "gdpr-cpra-privacy-dsar-audit" in (ROOT / "docs/api/README.md").read_text()
