"""Tests for v13.10 EU DORA (Regulation 2022/2554) ICT Third-Party Register of Information, TLPT & Major ICT Incident Readiness Auditor."""
import datetime as dt
import importlib.util
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1310_dora_ict_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/dora-ict-tlpt-register-audit"
TABLE = "k_dora_ict_tp_arrangements"
BANNED = "c" + "ov"
COLUMNS = (
    "id", "org_id", "arrangement_code", "entity_name", "entity_sector", "ict_provider_name", "provider_lei_code",
    "supports_cif", "designated_ctpp", "roi_complete", "art30_contract_clauses_signed", "exit_strategy_tested_date",
    "tlpt_required", "last_tlpt_date", "art19_incident_sla_hours", "concentration_risk_tier",
    "subcontractor_chain_mapped", "rto_hours", "rto_target_hours", "next_contract_review_date",
    "owner_name", "notes", "created_at",
)
SUMMARY_KEYS = (
    "total_arrangements", "pass_count", "warn_count", "fail_count", "cif_count", "ctpp_count",
    "roi_incomplete_count", "art30_missing_count", "tlpt_overdue_count", "art19_sla_breach_count",
    "rto_breach_count", "avg_readiness_score",
)
CROSSWALK = [
    "DORA-Art19-Incident-Reporting", "DORA-Art26-TLPT", "DORA-Art28-ICT-RoI-Exit",
    "DORA-Art30-Contract-Clauses", "EBA-ITS-RoI-2024",
]
SEED_STATUS = {
    "DORA-01": "fail", "DORA-02": "fail", "DORA-03": "warn",
    "DORA-04": "warn", "DORA-05": "pass", "DORA-06": "pass",
}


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
    kcontracts.ensure_dora_ict_tp_table()
    c.execute("DELETE FROM k_dora_ict_tp_arrangements")


def _arr(c, code, entity="Generic EU Bank", provider="Generic ICT Provider", **kw):
    row = dict(
        org_id=1, arrangement_code=code, entity_name=entity, entity_sector="credit_institution",
        ict_provider_name=provider, provider_lei_code="529900TESTLEI0000001",
        supports_cif=1, designated_ctpp=0, roi_complete=1, art30_contract_clauses_signed=1,
        exit_strategy_tested_date=_shift(-90), tlpt_required=1, last_tlpt_date=_shift(-180),
        art19_incident_sla_hours=4, concentration_risk_tier="low", subcontractor_chain_mapped=1,
        rto_hours=2, rto_target_hours=4, next_contract_review_date=_shift(180),
        owner_name="Example ICT Owner", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_dora_ict_tp_arrangements(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _seed_portfolio(c):
    _reset(c)
    _arr(c, "T-01")
    _arr(c, "T-02", roi_complete=0)
    _arr(c, "T-03", art30_contract_clauses_signed=0)
    _arr(c, "T-04", supports_cif=0, art30_contract_clauses_signed=0, tlpt_required=0, last_tlpt_date=None,
         exit_strategy_tested_date=None, subcontractor_chain_mapped=0)
    _arr(c, "T-05", exit_strategy_tested_date=None)
    _arr(c, "T-06", exit_strategy_tested_date=_shift(-366))
    _arr(c, "T-07", exit_strategy_tested_date=_shift(-365))
    _arr(c, "T-08", last_tlpt_date=None)
    _arr(c, "T-09", last_tlpt_date=_shift(-1096))
    _arr(c, "T-10", last_tlpt_date=_shift(-1095))
    _arr(c, "T-11", tlpt_required=0, last_tlpt_date=_shift(-2000))
    _arr(c, "T-12", art19_incident_sla_hours=5)
    _arr(c, "T-13", subcontractor_chain_mapped=0)
    _arr(c, "T-14", rto_hours=5, rto_target_hours=4)
    _arr(c, "T-15", concentration_risk_tier="critical")
    _arr(c, "T-16", concentration_risk_tier="critical", supports_cif=0, tlpt_required=0)
    _arr(c, "T-17", next_contract_review_date=_shift(-1))
    _arr(c, "T-18", next_contract_review_date=_shift(0))
    _arr(c, "T-19", next_contract_review_date=_shift(45))
    _arr(c, "T-20", next_contract_review_date=_shift(46))
    _arr(c, "T-21", next_contract_review_date=None)
    _arr(c, "T-22", entity_sector="payment_institution", designated_ctpp=1, entity="Nordic Payments House",
         provider="LedgerLink Switch", owner_name="Payments Resilience Lead")
    _arr(c, "T-23", entity_sector="crypto_asset_sp", concentration_risk_tier="high", designated_ctpp=1)
    _arr(c, "T-24", entity_sector="ctp_ict_provider", concentration_risk_tier="moderate")
    _arr(c, "T-25", roi_complete=0, art30_contract_clauses_signed=0, last_tlpt_date=_shift(-1300),
         exit_strategy_tested_date=_shift(-500), art19_incident_sla_hours=24, subcontractor_chain_mapped=0,
         rto_hours=12, rto_target_hours=4, concentration_risk_tier="critical", next_contract_review_date=_shift(-10))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _item(d, code):
    return next(p for p in d["arrangements"] if p["arrangement_code"] == code)


def _codes(d, code):
    return {f["code"]: f["severity"] for f in _item(d, code)["findings"]}


def test_migration_creates_table_and_schema_is_static():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(DORA_ICT_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.DORA_ICT_SCHEMA)
    scratch.executescript(kcontracts.DORA_ICT_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_dora_ict_tp_arrangements)").fetchall()]
    scratch.execute("INSERT INTO k_dora_ict_tp_arrangements(org_id, arrangement_code, entity_name, ict_provider_name) VALUES(1, 'X-1', 'E', 'P')")
    dup = False
    try:
        scratch.execute("INSERT INTO k_dora_ict_tp_arrangements(org_id, arrangement_code, entity_name, ict_provider_name) VALUES(1, 'X-1', 'E', 'P')")
    except sqlite3.IntegrityError:
        dup = True
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    block = src[src.index("DORA_ICT_SCHEMA = "):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block
    assert "{TABLE" not in block


def test_empty_org(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_dora_ict_tp_arrangements")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_arrangements"] == 0 and s["avg_readiness_score"] == 100.0
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k not in ("avg_readiness_score",))
    assert d["arrangements"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_dora_ict_tp_arrangements)").fetchall()}
    assert cols == set(COLUMNS)


def test_scoring_and_findings(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    d = _get(TestClient(fastapi_app))
    m = {x["arrangement_code"]: x for x in d["arrangements"]}
    assert d["summary"]["total_arrangements"] == len(m) == 25
    assert m["T-01"]["status"] == "pass" and m["T-01"]["score"] == 100 and m["T-01"]["findings"] == []
    assert m["T-01"]["days_since_exit_test"] == 90 and m["T-01"]["days_since_tlpt"] == 180
    assert m["T-01"]["days_to_review"] == 180
    # Art. 28(3) Register of Information
    assert _codes(d, "T-02") == {"roi_incomplete": "critical"}
    assert m["T-02"]["score"] == 75 and m["T-02"]["status"] == "fail"
    # Art. 30 CIF clauses
    assert _codes(d, "T-03") == {"art30_clauses_missing": "critical"}
    assert m["T-03"]["score"] == 70 and m["T-03"]["status"] == "fail" and m["T-03"]["art30_missing"] is True
    # non-CIF: Art. 30, exit test and subcontractor chain rules do not apply
    assert m["T-04"]["findings"] == [] and m["T-04"]["status"] == "pass"
    # Art. 28(8) exit strategy
    assert _codes(d, "T-05") == {"exit_strategy_untested": "high"} and m["T-05"]["days_since_exit_test"] is None
    assert _codes(d, "T-06") == {"exit_strategy_untested": "high"} and m["T-06"]["days_since_exit_test"] == 366
    assert m["T-06"]["score"] == 85 and m["T-06"]["status"] == "warn"
    assert m["T-07"]["findings"] == [] and m["T-07"]["status"] == "pass"
    # Art. 26 TLPT 3-year cadence
    assert _codes(d, "T-08") == {"tlpt_overdue": "critical"} and m["T-08"]["status"] == "fail"
    assert _codes(d, "T-09") == {"tlpt_overdue": "critical"} and m["T-09"]["score"] == 75 and m["T-09"]["status"] == "fail"
    assert m["T-10"]["findings"] == [] and m["T-10"]["status"] == "pass"
    assert m["T-11"]["findings"] == [] and m["T-11"]["tlpt_overdue"] is False
    # Art. 19 notification SLA
    assert _codes(d, "T-12") == {"art19_sla_breach": "high"} and m["T-12"]["score"] == 85 and m["T-12"]["status"] == "warn"
    # Art. 28(2) subcontractor chain
    assert _codes(d, "T-13") == {"subcontractor_chain_unmapped": "medium"}
    assert m["T-13"]["score"] == 90 and m["T-13"]["status"] == "warn"
    # RTO
    assert _codes(d, "T-14") == {"rto_exceeds_target": "high"} and m["T-14"]["rto_breach"] is True
    # Art. 29 concentration
    assert _codes(d, "T-15") == {"critical_concentration_risk": "medium"} and m["T-15"]["score"] == 90
    assert m["T-16"]["findings"] == [] and m["T-16"]["status"] == "pass"
    # contract review
    assert _codes(d, "T-17") == {"contract_review_overdue": "high"} and m["T-17"]["days_to_review"] == -1
    assert m["T-17"]["score"] == 85 and m["T-17"]["status"] == "warn"
    assert _codes(d, "T-18") == {"contract_review_due_soon": "medium"} and m["T-18"]["score"] == 95
    assert _codes(d, "T-19") == {"contract_review_due_soon": "medium"} and m["T-19"]["status"] == "warn"
    assert m["T-20"]["findings"] == [] and m["T-20"]["status"] == "pass"
    assert m["T-21"]["findings"] == [] and m["T-21"]["days_to_review"] is None
    # everything wrong: floored at 0 and fail
    assert m["T-25"]["score"] == 0 and m["T-25"]["status"] == "fail"
    assert m["T-25"]["critical_findings"] == 3
    s = d["summary"]
    assert s["pass_count"] + s["warn_count"] + s["fail_count"] == 25
    assert s["cif_count"] == sum(1 for x in m.values() if x["supports_cif"] == 1)
    assert s["ctpp_count"] == 2
    assert s["roi_incomplete_count"] == 2
    assert s["art30_missing_count"] == 2
    assert s["tlpt_overdue_count"] == 3
    assert s["art19_sla_breach_count"] == 2
    assert s["rto_breach_count"] == 2
    assert s["avg_readiness_score"] == round(sum(x["score"] for x in m.values()) / 25, 1)
    assert d["crosswalk_ids"] == CROSSWALK


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    client = TestClient(fastapi_app)
    d = _get(client, entity_sector="payment_institution")
    assert [x["arrangement_code"] for x in d["arrangements"]] == ["T-22"]
    assert d["filters"]["entity_sector"] == "payment_institution"
    d = _get(client, status="fail")
    assert d["arrangements"] and all(x["status"] == "fail" for x in d["arrangements"])
    assert d["summary"]["fail_count"] == d["summary"]["total_arrangements"]
    d = _get(client, status="pass")
    assert all(x["status"] == "pass" for x in d["arrangements"]) and "T-01" in {x["arrangement_code"] for x in d["arrangements"]}
    d = _get(client, supports_cif="false")
    assert {x["arrangement_code"] for x in d["arrangements"]} == {"T-04", "T-16"}
    assert d["filters"]["supports_cif"] is False
    d = _get(client, supports_cif="true")
    assert d["summary"]["total_arrangements"] == 23 and d["filters"]["supports_cif"] is True
    d = _get(client, designated_ctpp="true")
    assert {x["arrangement_code"] for x in d["arrangements"]} == {"T-22", "T-23"}
    d = _get(client, designated_ctpp="0")
    assert d["summary"]["total_arrangements"] == 23
    d = _get(client, concentration_risk_tier="critical")
    assert {x["arrangement_code"] for x in d["arrangements"]} == {"T-15", "T-16", "T-25"}
    d = _get(client, q="LEDGERLINK")
    assert [x["arrangement_code"] for x in d["arrangements"]] == ["T-22"]
    d = _get(client, q="nordic payments")
    assert [x["arrangement_code"] for x in d["arrangements"]] == ["T-22"]
    d = _get(client, q="resilience lead")
    assert [x["arrangement_code"] for x in d["arrangements"]] == ["T-22"]
    d = _get(client, q="t-2")
    assert {x["arrangement_code"] for x in d["arrangements"]} == {"T-20", "T-21", "T-22", "T-23", "T-24", "T-25"}
    d = _get(client, entity_sector="not_a_sector", status="bogus", concentration_risk_tier="nope")
    assert d["summary"]["total_arrangements"] == 25
    assert d["filters"]["entity_sector"] is None and d["filters"]["status"] is None


def test_markdown_rendering(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    client = TestClient(fastapi_app)
    for fmt in ("md", "markdown"):
        r = client.get(URL, params={"format": fmt})
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("text/markdown")
        body = r.text
        assert body.startswith("# Executive EU DORA")
        for h in ("## Summary", "## Arrangements", "## Findings", "## Crosswalk"):
            assert h in body
        assert "T-02" in body and "roi_incomplete" in body
        assert "tlpt_overdue" in body and "art30_clauses_missing" in body and "art19_sla_breach" in body
        for cid in CROSSWALK:
            assert cid in body
        assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "status": "pass"})
    assert "roi_incomplete" not in r.text and "T-01" in r.text


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1310", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_seed_six_arrangements_idempotent(monkeypatch):
    _auth(monkeypatch)
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    mod.seed_1310_dora_ict_tlpt_demo(s, 1, {})
    mod.seed_1310_dora_ict_tlpt_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_dora_ict_tp_arrangements ORDER BY arrangement_code").fetchall()]
    assert len(rows) == 6
    assert [r["arrangement_code"] for r in rows] == list(SEED_STATUS)
    assert all(not str(r["arrangement_code"]).startswith("RS-") for r in rows)
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_dora_ict_tp_arrangements(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    d = _get(TestClient(fastapi_app))
    st = d["summary"]
    assert st["total_arrangements"] == 6
    assert (st["fail_count"], st["warn_count"], st["pass_count"]) == (2, 2, 2)
    assert {x["arrangement_code"]: x["status"] for x in d["arrangements"]} == SEED_STATUS
    one = _item(d, "DORA-01")
    assert one["supports_cif"] == 1 and one["designated_ctpp"] == 1
    assert {"art30_clauses_missing", "tlpt_overdue", "art19_sla_breach", "rto_exceeds_target"} <= set(_codes(d, "DORA-01"))
    assert one["days_since_tlpt"] > 1200
    two = _item(d, "DORA-02")
    assert {"roi_incomplete", "exit_strategy_untested", "art19_sla_breach", "subcontractor_chain_unmapped"} <= set(_codes(d, "DORA-02"))
    assert two["days_since_exit_test"] > 450
    assert set(_codes(d, "DORA-03")) == {"exit_strategy_untested", "subcontractor_chain_unmapped"}
    assert _item(d, "DORA-03")["days_since_exit_test"] == 400
    assert set(_codes(d, "DORA-04")) == {"contract_review_due_soon", "rto_exceeds_target"}
    assert _item(d, "DORA-04")["days_to_review"] == 25
    five = _item(d, "DORA-05")
    assert five["score"] == 100 and five["days_since_exit_test"] == 90 and five["days_since_tlpt"] == 180
    assert _item(d, "DORA-06")["score"] == 100 and _item(d, "DORA-06")["days_to_review"] == 180
    assert st["cif_count"] == 4 and st["ctpp_count"] == 2
    main_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    main_src = main_src[main_src.index("def main(argv=None):"):]
    assert "seed_1310_dora_ict_tlpt_demo(s, org, A)" in main_src
    assert main_src.index("seed_1280_ferpa_coppa_edtech_demo(s, org, A)") < main_src.index("seed_1310_dora_ict_tlpt_demo(s, org, A)")
    td.cleanup()


def test_table_recreation_after_drop(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _arr(c, "T-01")
        c.execute("DROP TABLE k_dora_ict_tp_arrangements")
    d = _get(TestClient(fastapi_app))
    assert d["summary"]["total_arrangements"] == 0
    kcontracts.ensure_dora_ict_tp_table()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_dora_ict_tp_arrangements)").fetchall()}
    assert cols == set(COLUMNS)


def test_registered_in_apispec_and_sources_scrubbed():
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert apispec.PUBLIC[key]["kind"] == "object"
    assert key in apispec.SINGLE_OBJECTS
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index("DORA_ICT_SCHEMA = "):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1310_dora_ict_tlpt_demo"):seed_src.index("def main(argv=None):")]
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines() if ("dora-ict" in l or "DoraIct" in l) and not l.startswith("SINGLE_OBJECTS"))
    test_src = (ROOT / "tests/test_v1310_dora_ict_tlpt_register_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
    assert "dora-ict-tlpt-register-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "dora-ict-tlpt-register-audit" in (ROOT / "docs/api/README.md").read_text()
