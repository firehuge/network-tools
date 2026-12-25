"""Tests for v16.00 M&A / Divestiture IT & Cyber Due-Diligence Data-Room Readiness Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1600_ma_diligence_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/ma-it-cyber-due-diligence-audit"
TABLE = "k_ma_cyber_diligence_targets"
BANNED = "c" + "ov"
MARKER = "# ---------------- v16.00 M&A / divestiture"
COLUMNS = (
    "id", "org_id", "deal_code", "target_entity_name", "deal_type", "deal_value_usd", "tsa_exit_deadline",
    "ad_forest_trust_isolated", "day1_soc_telemetry_ready", "oss_copyleft_cleanroom_passed",
    "undisclosed_breach_indicators", "far_novation_cui_cleared", "data_room_evidence_pct",
    "owner_name", "notes", "created_at",
)
SUMMARY_KEYS = (
    "total_deals", "pass_count", "warn_count", "fail_count", "total_deal_value_usd",
    "breach_indicator_deals_count", "total_breach_indicators", "ad_trust_gap_count",
    "tsa_overdue_count", "tsa_due_45d_count", "day1_soc_gap_count", "oss_cleanroom_gap_count",
    "novation_gap_count", "vdr_incomplete_count", "avg_diligence_score",
)
CROSSWALK = [
    "FAR-42.1204-Novation", "NIST-CSF-2.0-GV.SC", "M&A-TSA-IT-Separation",
    "SPDX-OSS-IP-Cleanroom", "CISA-Day1-SOC-Integration",
]
SEED_CODES = ["MAD-01", "MAD-02", "MAD-03", "MAD-04", "MAD-05", "MAD-06"]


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
    kcontracts.ensure_ma_cyber_diligence_table()
    c.execute("DELETE FROM k_ma_cyber_diligence_targets")


def _deal(c, code, name="Generic Target Entity", **kw):
    row = dict(
        org_id=1, deal_code=code, target_entity_name=name, deal_type="acquisition", deal_value_usd=1000000.0,
        tsa_exit_deadline=_shift(200), ad_forest_trust_isolated=1, day1_soc_telemetry_ready=1,
        oss_copyleft_cleanroom_passed=1, undisclosed_breach_indicators=0, far_novation_cui_cleared=1,
        data_room_evidence_pct=95, owner_name="Example Diligence Owner", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_ma_cyber_diligence_targets(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["deals"] if p["deal_code"] == code)


def _codes(d, code):
    return {f["code"]: f["severity"] for f in _one(d, code)["findings"]}


def _penalties(d, code):
    return {f["code"]: f["penalty"] for f in _one(d, code)["findings"]}


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1600", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows():
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    mod.seed_1600_ma_cyber_diligence_demo(s, 1, {})
    mod.seed_1600_ma_cyber_diligence_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute(
        "SELECT * FROM k_ma_cyber_diligence_targets ORDER BY deal_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_ma_cyber_diligence_targets(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td


def test_table_created_in_migrate_idempotently_and_static_sql():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(MA_CYBER_DILIGENCE_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.MA_CYBER_DILIGENCE_SCHEMA)
    scratch.executescript(kcontracts.MA_CYBER_DILIGENCE_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_ma_cyber_diligence_targets)").fetchall()]
    scratch.execute("INSERT INTO k_ma_cyber_diligence_targets(org_id, deal_code, target_entity_name) VALUES(1, 'U-1', 'Unique One')")
    try:
        scratch.execute("INSERT INTO k_ma_cyber_diligence_targets(org_id, deal_code, target_entity_name) VALUES(1, 'U-1', 'Unique Two')")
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
        kcontracts.ensure_ma_cyber_diligence_table()
        c.execute("DROP TABLE IF EXISTS k_ma_cyber_diligence_targets")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_deals"] == 0 and s["avg_diligence_score"] == 100.0
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k != "avg_diligence_score")
    assert d["deals"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_ma_cyber_diligence_targets)").fetchall()}
    assert cols == set(COLUMNS)


def test_seeded_demo_six_deals(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        assert [r["deal_code"] for r in rows] == SEED_CODES
        assert len(rows) == 6
        assert all(not str(r["deal_code"]).startswith("RS-") for r in rows)
        main_src = inspect.getsource(mod.main)
        assert "seed_1600_ma_cyber_diligence_demo(s, org, A)" in main_src
        assert main_src.index("seed_1590_sam_license_defense_demo(s, org, A)") < main_src.index("seed_1600_ma_cyber_diligence_demo(s, org, A)")
    d = _get(TestClient(fastapi_app))
    m = {x["deal_code"]: x for x in d["deals"]}
    s = d["summary"]
    assert s["total_deals"] == 6
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["MAD-01"]["status"] == "fail" and m["MAD-02"]["status"] == "fail"
    assert m["MAD-03"]["status"] == "warn" and m["MAD-04"]["status"] == "warn"
    assert m["MAD-05"]["status"] == "pass" and m["MAD-06"]["status"] == "pass"

    e1 = m["MAD-01"]
    assert e1["target_entity_name"] == "Project Cobalt - Legacy Logistics Acquisition"
    assert e1["deal_type"] == "acquisition" and e1["deal_value_usd"] == 185000000.0
    assert e1["days_until_tsa_exit"] == -14 and e1["score"] == 0
    assert _codes(d, "MAD-01") == {
        "ma_undisclosed_breach_indicators": "critical",
        "ma_ad_forest_trust_unisolated": "critical",
        "ma_tsa_exit_deadline_missed_or_missing": "critical",
        "ma_day1_soc_telemetry_not_ready": "high",
        "ma_oss_copyleft_cleanroom_unmitigated": "high",
        "ma_far_novation_cui_pending": "high",
        "ma_data_room_evidence_below_90_pct": "medium",
    }
    assert _penalties(d, "MAD-01") == {
        "ma_undisclosed_breach_indicators": 35,
        "ma_ad_forest_trust_unisolated": 30,
        "ma_tsa_exit_deadline_missed_or_missing": 25,
        "ma_day1_soc_telemetry_not_ready": 20,
        "ma_oss_copyleft_cleanroom_unmitigated": 20,
        "ma_far_novation_cui_pending": 15,
        "ma_data_room_evidence_below_90_pct": 10,
    }

    e2 = m["MAD-02"]
    assert e2["deal_type"] == "carve_out_divestiture" and e2["deal_value_usd"] == 92000000.0
    assert e2["days_until_tsa_exit"] == 110 and e2["score"] == 35
    assert _codes(d, "MAD-02") == {
        "ma_undisclosed_breach_indicators": "critical",
        "ma_ad_forest_trust_unisolated": "critical",
    }

    e3 = m["MAD-03"]
    assert e3["deal_type"] == "pe_rollup" and e3["days_until_tsa_exit"] == 30 and e3["score"] == 60
    assert _codes(d, "MAD-03") == {
        "ma_oss_copyleft_cleanroom_unmitigated": "high",
        "ma_tsa_exit_deadline_due_within_45d": "medium",
        "ma_data_room_evidence_below_90_pct": "medium",
    }

    e4 = m["MAD-04"]
    assert e4["deal_type"] == "joint_venture" and e4["days_until_tsa_exit"] == 150 and e4["score"] == 65
    assert _codes(d, "MAD-04") == {
        "ma_day1_soc_telemetry_not_ready": "high",
        "ma_far_novation_cui_pending": "high",
    }

    for code, days, pct in (("MAD-05", 210, 98), ("MAD-06", 180, 100)):
        assert m[code]["score"] == 100 and m[code]["findings"] == []
        assert m[code]["days_until_tsa_exit"] == days and m[code]["data_room_evidence_pct"] == pct
    assert m["MAD-05"]["target_entity_name"] == "Project Atlas - Aerospace Sensors Prime"
    assert m["MAD-06"]["target_entity_name"] == "Project Beacon - FinTech Payment Spin-Out"

    assert s["total_deal_value_usd"] == 916000000.0
    assert s["breach_indicator_deals_count"] == 2 and s["total_breach_indicators"] == 3
    assert s["ad_trust_gap_count"] == 2
    assert s["tsa_overdue_count"] == 1 and s["tsa_due_45d_count"] == 1
    assert s["day1_soc_gap_count"] == 2
    assert s["oss_cleanroom_gap_count"] == 2
    assert s["novation_gap_count"] == 2
    assert s["vdr_incomplete_count"] == 2
    assert s["avg_diligence_score"] == round((0 + 35 + 60 + 65 + 100 + 100) / 6, 1)


def test_filters(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    td.cleanup()
    client = TestClient(fastapi_app)

    def codes(**params):
        return sorted(x["deal_code"] for x in _get(client, **params)["deals"])

    assert codes(deal_type="acquisition") == ["MAD-01", "MAD-05"]
    assert codes(deal_type="carve_out_divestiture") == ["MAD-02", "MAD-06"]
    assert codes(deal_type="joint_venture") == ["MAD-04"]
    assert codes(deal_type="pe_rollup") == ["MAD-03"]
    assert codes(deal_type="merger") == SEED_CODES
    assert codes(status="fail") == ["MAD-01", "MAD-02"]
    assert codes(status="warn") == ["MAD-03", "MAD-04"]
    assert codes(status="pass") == ["MAD-05", "MAD-06"]
    assert codes(ad_forest_trust_isolated="false") == ["MAD-01", "MAD-02"]
    assert codes(ad_forest_trust_isolated="true") == ["MAD-03", "MAD-04", "MAD-05", "MAD-06"]
    assert codes(day1_soc_telemetry_ready="false") == ["MAD-01", "MAD-04"]
    assert codes(day1_soc_telemetry_ready="true") == ["MAD-02", "MAD-03", "MAD-05", "MAD-06"]
    assert codes(has_breach_indicators="true") == ["MAD-01", "MAD-02"]
    assert codes(has_breach_indicators="false") == ["MAD-03", "MAD-04", "MAD-05", "MAD-06"]
    assert codes(q="cobalt") == ["MAD-01"]
    assert codes(q="GRANITE") == ["MAD-02"]
    assert codes(q="joint_venture") == ["MAD-04"]
    assert codes(q="spin-out separation owner") == ["MAD-06"]
    assert codes(q="mad-0") == SEED_CODES
    d = _get(client, status="fail", has_breach_indicators="true")
    assert d["filters"]["status"] == "fail" and d["filters"]["has_breach_indicators"] is True
    assert d["summary"]["total_deals"] == 2


def test_markdown_rendering(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    td.cleanup()
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# M&A / Divestiture IT & Cyber Due-Diligence Data-Room Readiness Audit")
    for code in SEED_CODES:
        assert "| " + code + " |" in body
    assert "916,000,000.00" in body
    assert "ma_ad_forest_trust_unisolated" in body
    for cid in CROSSWALK:
        assert "- " + cid in body


def test_scoring_rules_and_boundaries(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _deal(c, "R-BREACH", undisclosed_breach_indicators=3)
        _deal(c, "R-AD", ad_forest_trust_isolated=0)
        _deal(c, "R-TSA-PAST", tsa_exit_deadline=_shift(-1))
        _deal(c, "R-TSA-MISS", tsa_exit_deadline=None)
        _deal(c, "R-TSA-BAD", tsa_exit_deadline="not-a-date")
        _deal(c, "R-D0", tsa_exit_deadline=_shift(0))
        _deal(c, "R-D45", tsa_exit_deadline=_shift(45))
        _deal(c, "R-D46", tsa_exit_deadline=_shift(46))
        _deal(c, "R-SOC", day1_soc_telemetry_ready=0)
        _deal(c, "R-OSS", oss_copyleft_cleanroom_passed=0)
        _deal(c, "R-NOV", far_novation_cui_cleared=0)
        _deal(c, "R-VDR89", data_room_evidence_pct=89)
        _deal(c, "R-VDR90", data_room_evidence_pct=90)
        _deal(c, "R-SCORE", day1_soc_telemetry_ready=0, oss_copyleft_cleanroom_passed=0,
              far_novation_cui_cleared=0, data_room_evidence_pct=50)
        _deal(c, "R-CLEAN")
    d = _get(TestClient(fastapi_app))

    b = _one(d, "R-BREACH")
    assert _penalties(d, "R-BREACH") == {"ma_undisclosed_breach_indicators": 35}
    assert b["score"] == 65 and b["status"] == "fail" and b["has_breach_indicators"] is True

    assert _codes(d, "R-AD") == {"ma_ad_forest_trust_unisolated": "critical"}
    assert _one(d, "R-AD")["score"] == 70 and _one(d, "R-AD")["status"] == "fail"

    past = _one(d, "R-TSA-PAST")
    assert _penalties(d, "R-TSA-PAST") == {"ma_tsa_exit_deadline_missed_or_missing": 25}
    assert past["days_until_tsa_exit"] == -1 and past["score"] == 75 and past["status"] == "fail"
    assert _one(d, "R-TSA-MISS")["tsa_exit_deadline"] is None
    for code in ("R-TSA-MISS", "R-TSA-BAD"):
        miss = _one(d, code)
        assert miss["days_until_tsa_exit"] is None
        assert _penalties(d, code) == {"ma_tsa_exit_deadline_missed_or_missing": 25} and miss["status"] == "fail"

    for code, days in (("R-D0", 0), ("R-D45", 45)):
        assert _penalties(d, code) == {"ma_tsa_exit_deadline_due_within_45d": 10}
        assert _one(d, code)["days_until_tsa_exit"] == days and _one(d, code)["score"] == 90
        assert _one(d, code)["status"] == "warn"
    assert _one(d, "R-D46")["findings"] == [] and _one(d, "R-D46")["status"] == "pass"

    assert _penalties(d, "R-SOC") == {"ma_day1_soc_telemetry_not_ready": 20}
    assert _one(d, "R-SOC")["score"] == 80 and _one(d, "R-SOC")["status"] == "warn"
    assert _penalties(d, "R-OSS") == {"ma_oss_copyleft_cleanroom_unmitigated": 20}
    assert _one(d, "R-OSS")["status"] == "warn"
    assert _penalties(d, "R-NOV") == {"ma_far_novation_cui_cleared": 15} or _penalties(d, "R-NOV") == {"ma_far_novation_cui_pending": 15}
    assert _one(d, "R-NOV")["score"] == 85 and _one(d, "R-NOV")["status"] == "warn"
    assert _penalties(d, "R-VDR89") == {"ma_data_room_evidence_below_90_pct": 10}
    assert _one(d, "R-VDR89")["score"] == 90 and _one(d, "R-VDR89")["status"] == "warn"
    assert _one(d, "R-VDR90")["findings"] == [] and _one(d, "R-VDR90")["status"] == "pass"

    low = _one(d, "R-SCORE")
    assert low["score"] == 35 and low["critical_findings"] == 0 and low["status"] == "fail"
    assert _one(d, "R-CLEAN")["score"] == 100 and _one(d, "R-CLEAN")["status"] == "pass"

    s = d["summary"]
    assert s["total_deals"] == 15
    assert s["tsa_overdue_count"] == 3
    assert s["tsa_due_45d_count"] == 2


def test_markdown_empty_org_and_unknown_filters(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
    client = TestClient(fastapi_app)
    r = client.get(URL, params={"format": "markdown"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "No findings." in r.text and "Deals audited: 0" in r.text
    d = _get(client, status="bogus", deal_type="bogus", ad_forest_trust_isolated="maybe")
    assert d["filters"] == {"deal_type": None, "status": None, "ad_forest_trust_isolated": None,
                          "day1_soc_telemetry_ready": None, "has_breach_indicators": None, "q": None}
    assert d["summary"]["total_deals"] == 0


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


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
    seed_src = seed_src[seed_src.index("def seed_1600_ma_cyber_diligence_demo"):seed_src.index("def main(argv=None):")]
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines()
                         if "contracts/ma-it-cyber-due-diligence-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = (ROOT / "tests/test_v1600_ma_it_cyber_due_diligence_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
    assert "ma-it-cyber-due-diligence-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "ma-it-cyber-due-diligence-audit" in (ROOT / "docs/api/README.md").read_text()
