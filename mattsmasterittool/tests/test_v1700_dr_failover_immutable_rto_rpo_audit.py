"""Tests for v17.00 Enterprise DR Failover Drill, Immutable Air-Gapped Backup & RTO/RPO SLA Compliance Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1700_dr_failover_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/dr-failover-immutable-rto-rpo-audit"
TABLE = "k_dr_failover_rto_rpo_tiers"
BANNED = "c" + "ov"
MARKER = "# ---------------- v17.00 enterprise DR failover drill"
COLUMNS = (
    "id", "org_id", "tier_code", "tier_name", "criticality_tier", "immutable_airgap_vault",
    "target_rto_minutes", "actual_rto_minutes", "target_rpo_minutes", "actual_rpo_minutes",
    "last_failover_drill_date", "key_escrow_tested", "geo_separated_replica", "open_drill_deficiencies",
    "resilience_owner", "notes", "created_at",
)
SUMMARY_KEYS = (
    "total_tiers", "pass_count", "warn_count", "fail_count", "immutable_gap_count",
    "rto_breach_count", "rpo_breach_count", "drill_overdue_count", "key_escrow_gap_count",
    "geo_replica_gap_count", "open_deficiency_tiers_count", "total_open_deficiencies", "avg_dr_score",
)
CROSSWALK = [
    "NIST-SP-800-34-CP", "FFIEC-BCM-IT-Resilience", "EU-DORA-Art-11-12",
    "ISO-27031-ICT-Continuity", "SOC2-A1-2-Availability",
]
SEED_CODES = ["DRT-01", "DRT-02", "DRT-03", "DRT-04", "DRT-05", "DRT-06"]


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
    kcontracts.ensure_dr_failover_rto_rpo_tiers_table()
    c.execute("DELETE FROM k_dr_failover_rto_rpo_tiers")


def _tier(c, code, name="Generic DR Tier", **kw):
    row = dict(
        org_id=1, tier_code=code, tier_name=name, criticality_tier="tier2_business_ops",
        immutable_airgap_vault=1, target_rto_minutes=60, actual_rto_minutes=30,
        target_rpo_minutes=15, actual_rpo_minutes=5, last_failover_drill_date=_ago(30),
        key_escrow_tested=1, geo_separated_replica=1, open_drill_deficiencies=0,
        resilience_owner="Example Resilience Owner", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_dr_failover_rto_rpo_tiers(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["tiers"] if p["tier_code"] == code)


def _codes(d, code):
    return {f["code"]: f["severity"] for f in _one(d, code)["findings"]}


def _penalties(d, code):
    return {f["code"]: f["penalty"] for f in _one(d, code)["findings"]}


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1700", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows():
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    mod.seed_1700_dr_failover_rto_rpo_demo(s, 1, {})
    mod.seed_1700_dr_failover_rto_rpo_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute(
        "SELECT * FROM k_dr_failover_rto_rpo_tiers ORDER BY tier_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_dr_failover_rto_rpo_tiers(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td


def test_table_created_in_migrate_idempotently_and_static_sql():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(DR_FAILOVER_RTO_RPO_TIERS_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.DR_FAILOVER_RTO_RPO_TIERS_SCHEMA)
    scratch.executescript(kcontracts.DR_FAILOVER_RTO_RPO_TIERS_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_dr_failover_rto_rpo_tiers)").fetchall()]
    scratch.execute("INSERT INTO k_dr_failover_rto_rpo_tiers(org_id, tier_code, tier_name) VALUES(1, 'U-1', 'Unique One')")
    scratch.execute("INSERT INTO k_dr_failover_rto_rpo_tiers(org_id, tier_code, tier_name) VALUES(2, 'U-1', 'Other Org')")
    try:
        scratch.execute("INSERT INTO k_dr_failover_rto_rpo_tiers(org_id, tier_code, tier_name) VALUES(1, 'U-1', 'Unique Two')")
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
        kcontracts.ensure_dr_failover_rto_rpo_tiers_table()
        c.execute("DROP TABLE IF EXISTS k_dr_failover_rto_rpo_tiers")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_tiers"] == 0 and s["avg_dr_score"] == 100.0
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k != "avg_dr_score")
    assert d["tiers"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_dr_failover_rto_rpo_tiers)").fetchall()}
    assert cols == set(COLUMNS)
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "No findings." in r.text and "DR tiers audited: 0" in r.text
    d = _get(TestClient(fastapi_app), status="bogus", criticality_tier="bogus", immutable_airgap_vault="maybe")
    assert d["filters"] == {"criticality_tier": None, "status": None, "immutable_airgap_vault": None,
                            "rto_breached": None, "rpo_breached": None, "q": None}
    assert d["summary"]["total_tiers"] == 0


def test_seeded_demo_six_tiers(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        assert [r["tier_code"] for r in rows] == SEED_CODES
        assert len(rows) == 6
        assert all(not str(r["tier_code"]).startswith("RS-") for r in rows)
        main_src = inspect.getsource(mod.main)
        assert "seed_1700_dr_failover_rto_rpo_demo(s, org, A)" in main_src
        assert main_src.index("seed_1670_vdp_pentest_sla_demo(s, org, A)") < main_src.index("seed_1700_dr_failover_rto_rpo_demo(s, org, A)")
    d = _get(TestClient(fastapi_app))
    m = {x["tier_code"]: x for x in d["tiers"]}
    s = d["summary"]
    assert s["total_tiers"] == 6
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["DRT-01"]["status"] == "fail" and m["DRT-02"]["status"] == "fail"
    assert m["DRT-03"]["status"] == "warn" and m["DRT-04"]["status"] == "warn"
    assert m["DRT-05"]["status"] == "pass" and m["DRT-06"]["status"] == "pass"

    e1 = m["DRT-01"]
    assert e1["tier_name"] == "Legacy On-Prem ERP & Billing" and e1["criticality_tier"] == "tier0_mission_critical"
    assert e1["immutable_airgap_vault"] == 0 and e1["key_escrow_tested"] == 0 and e1["geo_separated_replica"] == 0
    assert (e1["target_rto_minutes"], e1["actual_rto_minutes"]) == (120, 480)
    assert (e1["target_rpo_minutes"], e1["actual_rpo_minutes"]) == (30, 240)
    assert e1["days_since_failover_drill"] == 390 and e1["open_drill_deficiencies"] == 2
    assert e1["rto_breached"] is True and e1["rpo_breached"] is True and e1["score"] == 0
    assert _codes(d, "DRT-01") == {
        "dr_immutable_airgap_vault_missing": "critical",
        "dr_rto_sla_breached": "critical",
        "dr_rpo_sla_breached": "critical",
        "dr_failover_drill_overdue_180d": "high",
        "dr_key_escrow_untested": "high",
        "dr_geo_separated_replica_missing": "high",
        "dr_open_drill_deficiencies": "medium",
    }
    assert _penalties(d, "DRT-01") == {
        "dr_immutable_airgap_vault_missing": 30,
        "dr_rto_sla_breached": 30,
        "dr_rpo_sla_breached": 25,
        "dr_failover_drill_overdue_180d": 20,
        "dr_key_escrow_untested": 15,
        "dr_geo_separated_replica_missing": 15,
        "dr_open_drill_deficiencies": 10,
    }

    e2 = m["DRT-02"]
    assert e2["tier_name"] == "Regional Claims & Settlement DB" and e2["criticality_tier"] == "tier1_financial_core"
    assert e2["immutable_airgap_vault"] == 1 and e2["days_since_failover_drill"] == 120
    assert e2["rto_breached"] is True and e2["rpo_breached"] is False and e2["score"] == 60
    assert _codes(d, "DRT-02") == {"dr_rto_sla_breached": "critical", "dr_open_drill_deficiencies": "medium"}

    e3 = m["DRT-03"]
    assert e3["tier_name"] == "Commercial Customer Support Portal" and e3["criticality_tier"] == "tier2_business_ops"
    assert e3["days_since_failover_drill"] == 220 and e3["score"] == 80
    assert _codes(d, "DRT-03") == {"dr_failover_drill_overdue_180d": "high"}

    e4 = m["DRT-04"]
    assert e4["tier_name"] == "Partner EDI & File Gateway" and e4["criticality_tier"] == "tier2_business_ops"
    assert e4["key_escrow_tested"] == 0 and e4["days_since_failover_drill"] == 90 and e4["score"] == 75
    assert _codes(d, "DRT-04") == {"dr_key_escrow_untested": "high", "dr_open_drill_deficiencies": "medium"}

    for code, rto, drill in (("DRT-05", 25, 45), ("DRT-06", 40, 60)):
        assert m[code]["score"] == 100 and m[code]["findings"] == []
        assert m[code]["actual_rto_minutes"] == rto and m[code]["days_since_failover_drill"] == drill
        assert m[code]["criticality_tier"] == "tier0_mission_critical"
    assert m["DRT-05"]["tier_name"] == "Core SaaS Production Control Plane"
    assert m["DRT-06"]["tier_name"] == "Federal Mission High-Availability Enclave"

    assert s["immutable_gap_count"] == 1
    assert s["rto_breach_count"] == 2
    assert s["rpo_breach_count"] == 1
    assert s["drill_overdue_count"] == 2
    assert s["key_escrow_gap_count"] == 2
    assert s["geo_replica_gap_count"] == 1
    assert s["open_deficiency_tiers_count"] == 3
    assert s["total_open_deficiencies"] == 4
    assert s["avg_dr_score"] == round((0 + 60 + 80 + 75 + 100 + 100) / 6, 1)


def test_filters(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    td.cleanup()
    client = TestClient(fastapi_app)

    def codes(**params):
        return sorted(x["tier_code"] for x in _get(client, **params)["tiers"])

    assert codes(criticality_tier="tier0_mission_critical") == ["DRT-01", "DRT-05", "DRT-06"]
    assert codes(criticality_tier="tier1_financial_core") == ["DRT-02"]
    assert codes(criticality_tier="tier2-business-ops") == ["DRT-03", "DRT-04"]
    assert codes(criticality_tier="tier3_support") == []
    assert codes(criticality_tier="hardware") == SEED_CODES
    assert codes(status="fail") == ["DRT-01", "DRT-02"]
    assert codes(status="warn") == ["DRT-03", "DRT-04"]
    assert codes(status="pass") == ["DRT-05", "DRT-06"]
    assert codes(immutable_airgap_vault="false") == ["DRT-01"]
    assert codes(immutable_airgap_vault="true") == ["DRT-02", "DRT-03", "DRT-04", "DRT-05", "DRT-06"]
    assert codes(rto_breached="true") == ["DRT-01", "DRT-02"]
    assert codes(rto_breached="false") == ["DRT-03", "DRT-04", "DRT-05", "DRT-06"]
    assert codes(rpo_breached="true") == ["DRT-01"]
    assert codes(rpo_breached="false") == ["DRT-02", "DRT-03", "DRT-04", "DRT-05", "DRT-06"]
    assert codes(q="billing") == ["DRT-01"]
    assert codes(q="FEDERAL") == ["DRT-06"]
    assert codes(q="edi integration resilience owner") == ["DRT-04"]
    assert codes(q="drt-0") == SEED_CODES
    d = _get(client, status="fail", rto_breached="true")
    assert d["filters"]["status"] == "fail" and d["filters"]["rto_breached"] is True
    assert d["summary"]["total_tiers"] == 2


def test_markdown_rendering(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    td.cleanup()
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "attachment" in r.headers.get("content-disposition", "")
    body = r.text
    assert body.startswith("# Enterprise DR Failover Drill, Immutable Air-Gapped Backup & RTO/RPO SLA Compliance Audit")
    for code in SEED_CODES:
        assert "| " + code + " |" in body
    assert "dr_immutable_airgap_vault_missing" in body
    assert "dr_rto_sla_breached" in body
    assert "dr_rpo_sla_breached" in body
    assert "DR tiers audited: 6 (pass 2, warn 2, fail 2)" in body
    for cid in CROSSWALK:
        assert "- " + cid in body


def test_markdown_respects_filters(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    td.cleanup()
    r = TestClient(fastapi_app).get(URL, params={"format": "markdown", "status": "pass"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert "| DRT-05 |" in body and "| DRT-06 |" in body
    for code in ("DRT-01", "DRT-02", "DRT-03", "DRT-04"):
        assert "| " + code + " |" not in body
    assert "DR tiers audited: 2 (pass 2, warn 0, fail 0)" in body
    assert "No findings." in body


def test_scoring_rules_and_boundaries(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _tier(c, "R-IMM", immutable_airgap_vault=0)
        _tier(c, "R-RTO", actual_rto_minutes=61)
        _tier(c, "R-RTO-EQ", actual_rto_minutes=60)
        _tier(c, "R-RPO", actual_rpo_minutes=16)
        _tier(c, "R-RPO-EQ", actual_rpo_minutes=15)
        _tier(c, "R-D180", last_failover_drill_date=_ago(180))
        _tier(c, "R-D181", last_failover_drill_date=_ago(181))
        _tier(c, "R-D-MISS", last_failover_drill_date=None)
        _tier(c, "R-D-BAD", last_failover_drill_date="not-a-date")
        _tier(c, "R-ESCROW", key_escrow_tested=0)
        _tier(c, "R-GEO", geo_separated_replica=0)
        _tier(c, "R-DEF", open_drill_deficiencies=3)
        _tier(c, "R-HIGH3", last_failover_drill_date=_ago(200), key_escrow_tested=0, geo_separated_replica=0)
        _tier(c, "R-CLEAN")
    d = _get(TestClient(fastapi_app))

    assert _penalties(d, "R-IMM") == {"dr_immutable_airgap_vault_missing": 30}
    assert _one(d, "R-IMM")["score"] == 70 and _one(d, "R-IMM")["status"] == "fail"

    assert _penalties(d, "R-RTO") == {"dr_rto_sla_breached": 30}
    assert _one(d, "R-RTO")["score"] == 70 and _one(d, "R-RTO")["status"] == "fail"
    assert _one(d, "R-RTO")["rto_breached"] is True
    assert _one(d, "R-RTO-EQ")["findings"] == [] and _one(d, "R-RTO-EQ")["status"] == "pass"
    assert _one(d, "R-RTO-EQ")["rto_breached"] is False

    assert _penalties(d, "R-RPO") == {"dr_rpo_sla_breached": 25}
    assert _one(d, "R-RPO")["score"] == 75 and _one(d, "R-RPO")["status"] == "fail"
    assert _one(d, "R-RPO")["rpo_breached"] is True
    assert _one(d, "R-RPO-EQ")["findings"] == [] and _one(d, "R-RPO-EQ")["rpo_breached"] is False

    assert _one(d, "R-D180")["findings"] == [] and _one(d, "R-D180")["failover_drill_overdue"] is False
    assert _one(d, "R-D180")["days_since_failover_drill"] == 180
    for code in ("R-D181", "R-D-MISS", "R-D-BAD"):
        assert _penalties(d, code) == {"dr_failover_drill_overdue_180d": 20}
        assert _one(d, code)["score"] == 80 and _one(d, code)["status"] == "warn"
        assert _one(d, code)["failover_drill_overdue"] is True
    assert _one(d, "R-D-MISS")["days_since_failover_drill"] is None
    assert _one(d, "R-D-BAD")["days_since_failover_drill"] is None
    assert _one(d, "R-D181")["days_since_failover_drill"] == 181

    assert _penalties(d, "R-ESCROW") == {"dr_key_escrow_untested": 15}
    assert _one(d, "R-ESCROW")["score"] == 85 and _one(d, "R-ESCROW")["status"] == "warn"
    assert _penalties(d, "R-GEO") == {"dr_geo_separated_replica_missing": 15}
    assert _one(d, "R-GEO")["score"] == 85 and _one(d, "R-GEO")["status"] == "warn"
    assert _penalties(d, "R-DEF") == {"dr_open_drill_deficiencies": 10}
    assert _one(d, "R-DEF")["score"] == 90 and _one(d, "R-DEF")["status"] == "warn"
    assert _one(d, "R-DEF")["open_drill_deficiencies"] == 3

    h3 = _one(d, "R-HIGH3")
    assert h3["score"] == 50 and h3["status"] == "fail" and h3["high_findings"] == 3

    clean = _one(d, "R-CLEAN")
    assert clean["score"] == 100 and clean["status"] == "pass" and clean["findings"] == []
    assert clean["days_since_failover_drill"] == 30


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
    seed_src = seed_src[seed_src.index("def seed_1700_dr_failover_rto_rpo_demo"):seed_src.index("def main(argv=None):")]
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines()
                         if "contracts/dr-failover-immutable-rto-rpo-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = (ROOT / "tests/test_v1700_dr_failover_immutable_rto_rpo_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
    assert "dr-failover-immutable-rto-rpo-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "dr-failover-immutable-rto-rpo-audit" in (ROOT / "docs/api/README.md").read_text()
