"""Tests for v25.00 Enterprise GovCon Limitation of Cost / Limitation of Funds (FAR 52.232-20 / FAR 52.232-22) & Burn-Rate Ceiling Early-Warning Auditor."""
import datetime as dt
import importlib.util
import os
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2500_lof_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent

URL = "/api/v1/contracts/govcon-far3222-lof-burn-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_lof_burn_rate_watches"
COLUMNS = (
    "id", "org_id", "watch_code", "contract_number", "program_name", "funding_type", "funded_ceiling_usd",
    "cumulative_cost_usd", "monthly_burn_usd", "notification_threshold_pct", "co_notice_sent",
    "incremental_mod_pending", "at_risk_work_authorized", "pop_end_date", "program_finance_owner", "notes",
    "updated_at",
)
INSERT_COLS = COLUMNS[1:]
INSERT_SQL = "INSERT INTO " + TABLE + "(" + ", ".join(INSERT_COLS) + ") VALUES(" + ",".join("?" for _ in INSERT_COLS) + ")"
SUMMARY_KEYS = (
    "total_watches", "compliant_count", "at_risk_count", "non_compliant_count", "incremental_lof_count",
    "fully_funded_loc_count", "tm_ceiling_count", "ffp_loe_count", "ceiling_breach_count",
    "missing_co_notice_count", "critical_runway_count", "total_funded_ceiling_usd", "total_cumulative_cost_usd",
    "total_remaining_funded_usd", "total_unfunded_overrun_usd", "overall_readiness_pct", "overall_status",
    "far_clauses",
)
SEED_CODES = ["LOF-01", "LOF-02", "LOF-03", "LOF-04", "LOF-05", "LOF-06"]


def _auth(monkeypatch, org=1):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": org, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _ahead(n):
    return (dt.date.today() + dt.timedelta(days=n)).isoformat()


def _reset(c):
    kcontracts.ensure_govcon_lof_burn_rate_watches_table()
    c.execute("DELETE FROM k_govcon_lof_burn_rate_watches")


def _watch(c, code, **kw):
    # Default: fully funded, 40% burn, 360 days runway, PoP well in the future -> compliant.
    row = dict(
        org_id=1, watch_code=code, contract_number="DEMO-TEST-26-C-0001", program_name="Generic Test Program",
        funding_type="FULLY_FUNDED_LOC", funded_ceiling_usd=2000000.0, cumulative_cost_usd=800000.0,
        monthly_burn_usd=100000.0, notification_threshold_pct=75.0, co_notice_sent=0, incremental_mod_pending=0,
        at_risk_work_authorized=0, pop_end_date=_ahead(200), program_finance_owner="Generic Program Finance Lead",
        notes="", updated_at="2026-12-01 00:00:00",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(w for w in d["watches"] if w["watch_code"] == code)


def _codes(w):
    return {f["code"] for f in w["findings"]}


def _seed_demo_rows():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2500_lof", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        mod.seed_govcon_lof_burn_rate_watches(s, 1, {})


def test_empty_org_returns_zero_watches(monkeypatch):
    with conn() as c:
        _reset(c)
        cols = tuple(r[1] for r in c.execute("PRAGMA table_info(k_govcon_lof_burn_rate_watches)").fetchall())
        assert cols == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_lof_burn_rate_watches)").fetchall()]
        assert "ux_k_govcon_lof_burn_rate_watches_org_code" in idx
        _watch(c, "UNIQ-01")
        try:
            _watch(c, "UNIQ-01")
            dup = False
        except Exception:
            dup = True
        assert dup
        _watch(c, "UNIQ-01", org_id=2)
        _reset(c)
    seen = _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert seen == ["compliance:read"]
    assert d["watches"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    assert sm["total_watches"] == 0 and sm["overall_readiness_pct"] == 100.0
    assert sm["overall_status"] == "compliant"
    for k in ("compliant_count", "at_risk_count", "non_compliant_count", "incremental_lof_count",
              "fully_funded_loc_count", "tm_ceiling_count", "ffp_loe_count", "ceiling_breach_count",
              "missing_co_notice_count", "critical_runway_count", "total_funded_ceiling_usd",
              "total_cumulative_cost_usd", "total_remaining_funded_usd", "total_unfunded_overrun_usd"):
        assert sm[k] == 0, k
    refs = " ".join(sm["far_clauses"])
    assert "FAR 52.232-20" in refs and "FAR 52.232-22" in refs and "FAR 52.232-7" in refs
    assert d["as_of_date"] == dt.date.today().isoformat()
    assert d["filters"] == {"funding_type": None, "status": None}


def test_seeded_demo_rollup_math(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()  # idempotent
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert [w["watch_code"] for w in d["watches"]] == SEED_CODES
    sm = d["summary"]
    assert sm["total_watches"] == 6
    w1, w2 = _one(d, "LOF-01"), _one(d, "LOF-02")
    assert _codes(w1) == set() and w1["funding_type"] == "FULLY_FUNDED_LOC"
    assert w1["burn_pct"] == 40.0 and w1["remaining_funded_usd"] == 1200000.0 and w1["runway_days"] == 360.0
    assert w1["compliance_status"] == "compliant" and w1["risk_score"] == 0
    assert _codes(w2) == set() and w2["funding_type"] == "FFP_LOE"
    assert w2["burn_pct"] == 40.0 and w2["remaining_funded_usd"] == 900000.0 and w2["runway_days"] == 540.0
    assert w2["compliance_status"] == "compliant" and w2["risk_score"] == 0
    w3 = _one(d, "LOF-03")
    assert _codes(w3) == {"lof_co_notice_missing"} and w3["funding_type"] == "INCREMENTAL_LOF"
    assert w3["burn_pct"] == 82.0 and w3["co_notice_sent"] == 0 and w3["incremental_mod_pending"] == 1
    assert w3["remaining_funded_usd"] == 180000.0 and w3["runway_days"] == 90.0
    assert w3["risk_score"] == 25 and w3["compliance_status"] == "at_risk"
    assert w3["findings"][0]["clause_ref"].startswith("FAR 52.232-22")
    w4 = _one(d, "LOF-04")
    assert _codes(w4) == {"funded_ceiling_breached", "unauthorized_at_risk_spend"}
    assert w4["funding_type"] == "TM_CEILING" and w4["burn_pct"] == 108.0
    assert w4["remaining_funded_usd"] == -60000.0 and w4["runway_days"] == 0.0
    assert w4["unfunded_overrun_usd"] == 60000.0 and w4["at_risk_work_authorized"] == 0
    assert w4["risk_score"] == 75 and w4["compliance_status"] == "non_compliant"
    assert w4["findings"][0]["clause_ref"].startswith("FAR 52.232-7")
    w5 = _one(d, "LOF-05")
    assert _codes(w5) == {"critical_runway_under_30d"} and w5["funding_type"] == "INCREMENTAL_LOF"
    assert w5["burn_pct"] == 60.0 and w5["remaining_funded_usd"] == 400000.0
    assert w5["runway_days"] == round(400000.0 / (700000.0 / 30.0), 1) and w5["runway_days"] < 20.0
    assert w5["risk_score"] == 20 and w5["compliance_status"] == "at_risk"
    w6 = _one(d, "LOF-06")
    assert _codes(w6) == {"runway_warning_under_60d"} and w6["co_notice_sent"] == 1
    assert w6["burn_pct"] == 85.0 and w6["remaining_funded_usd"] == 150000.0 and w6["runway_days"] == 45.0
    assert w6["risk_score"] == 10 and w6["compliance_status"] == "at_risk"
    assert sm["compliant_count"] == 2 and sm["at_risk_count"] == 3 and sm["non_compliant_count"] == 1
    assert sm["incremental_lof_count"] == 3 and sm["fully_funded_loc_count"] == 1
    assert sm["tm_ceiling_count"] == 1 and sm["ffp_loe_count"] == 1
    assert sm["ceiling_breach_count"] == 1 and sm["missing_co_notice_count"] == 1 and sm["critical_runway_count"] == 1
    assert sm["total_funded_ceiling_usd"] == 7250000.00
    assert sm["total_cumulative_cost_usd"] == 4480000.00
    assert sm["total_remaining_funded_usd"] == 2770000.00
    assert sm["total_unfunded_overrun_usd"] == 60000.00
    assert sm["overall_readiness_pct"] == round((100 + 100 + 75 + 25 + 80 + 90) / 6, 1)
    assert sm["overall_status"] == "non_compliant"
    assert len(d["findings"]) == 5
    src = (ROOT / "scripts" / "seed_full_demo.py").read_text()
    assert "        seed_govcon_lof_burn_rate_watches(s, org, A)\n" in src
    assert "        seed_govcon_ctip_compliance_plans(s, org, A)\n" in src


def test_funding_type_and_status_filters(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _auth(monkeypatch, org=1)
    client = TestClient(fastapi_app)
    d = _get(client, funding_type="incremental_lof")
    assert [w["watch_code"] for w in d["watches"]] == ["LOF-03", "LOF-05", "LOF-06"]
    assert d["filters"]["funding_type"] == "INCREMENTAL_LOF" and d["summary"]["incremental_lof_count"] == 3
    d = _get(client, funding_type="fully-funded-loc")
    assert [w["watch_code"] for w in d["watches"]] == ["LOF-01"]
    d = _get(client, funding_type="T&M")
    assert [w["watch_code"] for w in d["watches"]] == ["LOF-04"]
    d = _get(client, funding_type="FFP_LOE")
    assert [w["watch_code"] for w in d["watches"]] == ["LOF-02"]
    d = _get(client, status="non_compliant")
    assert [w["watch_code"] for w in d["watches"]] == ["LOF-04"]
    assert d["summary"]["total_watches"] == 1 and d["summary"]["total_unfunded_overrun_usd"] == 60000.0
    d = _get(client, status="at-risk")
    assert [w["watch_code"] for w in d["watches"]] == ["LOF-03", "LOF-05", "LOF-06"]
    assert d["summary"]["overall_status"] == "at_risk"
    d = _get(client, status="compliant")
    assert [w["watch_code"] for w in d["watches"]] == ["LOF-01", "LOF-02"]
    d = _get(client, funding_type="INCREMENTAL_LOF", status="at_risk")
    assert [w["watch_code"] for w in d["watches"]] == ["LOF-03", "LOF-05", "LOF-06"]
    d = _get(client, funding_type="bogus", status="bogus")
    assert d["summary"]["total_watches"] == 6 and d["filters"] == {"funding_type": None, "status": None}


def test_ceiling_breach_and_unauthorized_at_risk_spend(monkeypatch):
    with conn() as c:
        _reset(c)
        _watch(c, "BR-UNAUTH", funded_ceiling_usd=500000.0, cumulative_cost_usd=560000.0, monthly_burn_usd=20000.0,
               co_notice_sent=1, at_risk_work_authorized=0)
        _watch(c, "BR-AUTH", funded_ceiling_usd=500000.0, cumulative_cost_usd=525000.0, monthly_burn_usd=20000.0,
               co_notice_sent=1, at_risk_work_authorized=1)
        _watch(c, "BR-EQUAL", funded_ceiling_usd=500000.0, cumulative_cost_usd=500000.0, monthly_burn_usd=0.0,
               co_notice_sent=1)
        _watch(c, "BR-ZERO-CEIL", funded_ceiling_usd=0.0, cumulative_cost_usd=1000.0, monthly_burn_usd=0.0,
               co_notice_sent=1)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    x = _one(d, "BR-UNAUTH")
    assert _codes(x) == {"funded_ceiling_breached", "unauthorized_at_risk_spend"}
    assert x["compliance_status"] == "non_compliant" and x["risk_score"] == 75
    assert x["remaining_funded_usd"] == -60000.0 and x["runway_days"] == 0.0 and x["unfunded_overrun_usd"] == 60000.0
    y = _one(d, "BR-AUTH")
    assert _codes(y) == {"funded_ceiling_breached"} and y["at_risk_work_authorized"] == 1
    assert y["compliance_status"] == "non_compliant" and y["risk_score"] == 35
    assert y["unfunded_overrun_usd"] == 25000.0
    z = _one(d, "BR-EQUAL")
    assert "funded_ceiling_breached" not in _codes(z) and z["burn_pct"] == 100.0
    assert z["remaining_funded_usd"] == 0.0 and z["runway_days"] == 0.0
    q = _one(d, "BR-ZERO-CEIL")
    assert q["burn_pct"] == 0.0 and q["funded_ceiling_breached"] is True
    assert d["summary"]["ceiling_breach_count"] == 3
    assert d["summary"]["total_unfunded_overrun_usd"] == 86000.0


def test_co_notice_threshold_missing_vs_sent(monkeypatch):
    with conn() as c:
        _reset(c)
        _watch(c, "NT-MISS-75", funded_ceiling_usd=1000000.0, cumulative_cost_usd=750000.0, monthly_burn_usd=50000.0,
               co_notice_sent=0)
        _watch(c, "NT-SENT-75", funded_ceiling_usd=1000000.0, cumulative_cost_usd=750000.0, monthly_burn_usd=50000.0,
               co_notice_sent=1)
        _watch(c, "NT-UNDER", funded_ceiling_usd=1000000.0, cumulative_cost_usd=749000.0, monthly_burn_usd=50000.0,
               co_notice_sent=0)
        _watch(c, "NT-CUSTOM", funded_ceiling_usd=1000000.0, cumulative_cost_usd=800000.0, monthly_burn_usd=50000.0,
               notification_threshold_pct=85.0, co_notice_sent=0)
        _watch(c, "NT-LOW", funded_ceiling_usd=1000000.0, cumulative_cost_usd=610000.0, monthly_burn_usd=50000.0,
               notification_threshold_pct=60.0, co_notice_sent=0)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    x = _one(d, "NT-MISS-75")
    assert _codes(x) == {"lof_co_notice_missing"} and x["burn_pct"] == 75.0
    assert x["runway_days"] == 150.0 and x["compliance_status"] == "at_risk" and x["risk_score"] == 25
    assert _codes(_one(d, "NT-SENT-75")) == set()
    assert _codes(_one(d, "NT-UNDER")) == set() and _one(d, "NT-UNDER")["burn_pct"] == 74.9
    assert _codes(_one(d, "NT-CUSTOM")) == set()
    y = _one(d, "NT-LOW")
    assert _codes(y) == {"lof_co_notice_missing"} and y["notification_threshold_pct"] == 60.0
    assert d["summary"]["missing_co_notice_count"] == 2


def test_critical_vs_warning_runway(monkeypatch):
    with conn() as c:
        _reset(c)
        # remaining 100,000; monthly burn sized for exact runway targets (daily burn = monthly / 30)
        _watch(c, "RW-29", funded_ceiling_usd=1000000.0, cumulative_cost_usd=900000.0,
               monthly_burn_usd=round(100000.0 / 29.0 * 30.0, 6), co_notice_sent=1)
        _watch(c, "RW-30", funded_ceiling_usd=1000000.0, cumulative_cost_usd=900000.0,
               monthly_burn_usd=100000.0, co_notice_sent=1)
        _watch(c, "RW-59", funded_ceiling_usd=1000000.0, cumulative_cost_usd=900000.0,
               monthly_burn_usd=round(100000.0 / 59.0 * 30.0, 6), co_notice_sent=1)
        _watch(c, "RW-60", funded_ceiling_usd=1000000.0, cumulative_cost_usd=900000.0,
               monthly_burn_usd=50000.0, co_notice_sent=1)
        _watch(c, "RW-NOBURN", funded_ceiling_usd=1000000.0, cumulative_cost_usd=500000.0, monthly_burn_usd=0.0)
        _watch(c, "RW-DEPLETED", funded_ceiling_usd=1000000.0, cumulative_cost_usd=1000000.0, monthly_burn_usd=50000.0,
               co_notice_sent=1)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    x = _one(d, "RW-29")
    assert x["runway_days"] == 29.0 and _codes(x) == {"critical_runway_under_30d"}
    assert x["compliance_status"] == "at_risk" and x["risk_score"] == 20
    y = _one(d, "RW-30")
    assert y["runway_days"] == 30.0 and _codes(y) == {"runway_warning_under_60d"} and y["risk_score"] == 10
    z = _one(d, "RW-59")
    assert z["runway_days"] == 59.0 and _codes(z) == {"runway_warning_under_60d"}
    w = _one(d, "RW-60")
    assert w["runway_days"] == 60.0 and _codes(w) == set() and w["compliance_status"] == "compliant"
    nb = _one(d, "RW-NOBURN")
    assert nb["runway_days"] == 999.0 and _codes(nb) == set()
    dep = _one(d, "RW-DEPLETED")
    assert dep["runway_days"] == 0.0 and _codes(dep) == set()
    assert d["summary"]["critical_runway_count"] == 1


def test_expired_pop_with_active_burn(monkeypatch):
    with conn() as c:
        _reset(c)
        _watch(c, "POP-EXP", pop_end_date=_ahead(-1), monthly_burn_usd=100000.0)
        _watch(c, "POP-TODAY", pop_end_date=_ahead(0), monthly_burn_usd=100000.0)
        _watch(c, "POP-EXP-IDLE", pop_end_date=_ahead(-30), monthly_burn_usd=0.0)
        _watch(c, "POP-NONE", pop_end_date=None)
        _watch(c, "POP-BAD", pop_end_date="not-a-date")
        _watch(c, "POP-FUTURE", pop_end_date=_ahead(10))
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    x = _one(d, "POP-EXP")
    assert _codes(x) == {"pop_expired_with_active_burn"} and x["days_until_pop_end"] == -1
    assert x["compliance_status"] == "non_compliant" and x["risk_score"] == 30
    assert _one(d, "POP-TODAY")["days_until_pop_end"] == 0 and _codes(_one(d, "POP-TODAY")) == set()
    for code in ("POP-EXP-IDLE", "POP-NONE", "POP-BAD", "POP-FUTURE"):
        assert _codes(_one(d, code)) == set(), code
    assert _one(d, "POP-BAD")["days_until_pop_end"] is None
    assert _one(d, "POP-FUTURE")["days_until_pop_end"] == 10
    assert d["summary"]["non_compliant_count"] == 1


def test_combined_findings_risk_cap(monkeypatch):
    with conn() as c:
        _reset(c)
        _watch(c, "ALL-BAD", funding_type="INCREMENTAL_LOF", funded_ceiling_usd=1000000.0,
               cumulative_cost_usd=1100000.0, monthly_burn_usd=50000.0, co_notice_sent=0,
               at_risk_work_authorized=0, pop_end_date=_ahead(-5))
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    x = _one(d, "ALL-BAD")
    assert _codes(x) == {"funded_ceiling_breached", "unauthorized_at_risk_spend", "lof_co_notice_missing",
                         "pop_expired_with_active_burn"}
    assert x["risk_score"] == 100 and x["compliance_status"] == "non_compliant"
    assert x["finding_count"] == 4 and len(d["findings"]) == 4


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _watch(c, "ORG1-01", funded_ceiling_usd=100.0, cumulative_cost_usd=10.0, monthly_burn_usd=1.0)
        _watch(c, "ORG2-01", org_id=2, funded_ceiling_usd=5000.0, cumulative_cost_usd=1000.0, monthly_burn_usd=100.0)
        _watch(c, "ORG2-02", org_id=2, funded_ceiling_usd=2500.0, cumulative_cost_usd=3000.0, monthly_burn_usd=100.0,
               co_notice_sent=1)
    _auth(monkeypatch, org=1)
    d1 = _get(TestClient(fastapi_app))
    assert [w["watch_code"] for w in d1["watches"]] == ["ORG1-01"] and d1["org_id"] == 1
    assert d1["summary"]["total_funded_ceiling_usd"] == 100.0
    assert d1["summary"]["non_compliant_count"] == 0
    _auth(monkeypatch, org=2)
    d2 = _get(TestClient(fastapi_app))
    assert sorted(w["watch_code"] for w in d2["watches"]) == ["ORG2-01", "ORG2-02"]
    assert all(w["org_id"] == 2 for w in d2["watches"])
    assert d2["summary"]["total_funded_ceiling_usd"] == 7500.0
    assert d2["summary"]["non_compliant_count"] == 1
    assert d2["summary"]["total_unfunded_overrun_usd"] == 500.0
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["watches"] == []
    _auth(monkeypatch, org=None)
    assert _get(TestClient(fastapi_app))["watches"] == []


def test_api_spec_presence():
    assert KEY in apispec.PUBLIC
    assert apispec.PUBLIC[KEY]["scope"] == "compliance:read"
    assert KEY in apispec._EXTRA_TREES
    assert KEY in apispec.SINGLE_OBJECTS
    src = (ROOT / "app/p4/apispec.py").read_text()
    assert src.count("SINGLE_OBJECTS = ") == 1
    spec = (ROOT / "docs/api/openapi-v1.json").read_text()
    assert URL in spec
