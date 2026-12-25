"""Tests for v15.30 FinOps FOCUS v1.1 Multi-Cloud Spend Governance, Tagging Hygiene, Commitment Utilization & Budget-Anomaly Auditor."""
import datetime as dt
import importlib.util
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1530_finops_focus_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/finops-focus-cloud-spend-audit"
TABLE = "k_finops_focus_cloud_accounts"
BANNED = "c" + "ov"
COLUMNS = (
    "id", "org_id", "account_code", "account_name", "cloud_provider", "focus_v11_normalized",
    "monthly_budget_usd", "monthly_effective_spend_usd", "tag_compliance_pct", "commitment_utilization_pct",
    "idle_waste_usd", "anomaly_alerts_enabled", "open_unreconciled_anomalies", "last_showback_date",
    "owner_name", "notes", "created_at",
)
SUMMARY_KEYS = (
    "total_accounts", "pass_count", "warn_count", "fail_count", "total_monthly_budget_usd",
    "total_monthly_effective_spend_usd", "total_idle_waste_usd", "over_budget_count", "focus_gap_count",
    "tag_gap_count", "commitment_gap_count", "waste_gap_count", "anomaly_alert_gap_count",
    "open_anomalies_total", "overdue_showback_count", "avg_readiness_score",
)
CROSSWALK = [
    "FinOps-FOCUS-v1.1", "FinOps-Framework-Allocation", "FinOps-Rate-Optimization",
    "FinOps-Anomaly-Mgmt", "OMB-Cloud-Smart-Cost",
]
SEED_CODES = ["FIN-01", "FIN-02", "FIN-03", "FIN-04", "FIN-05", "FIN-06"]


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
    kcontracts.ensure_finops_focus_cloud_table()
    c.execute("DELETE FROM k_finops_focus_cloud_accounts")


def _acct(c, code, name="Generic Billing Account", **kw):
    row = dict(
        org_id=1, account_code=code, account_name=name, cloud_provider="aws",
        focus_v11_normalized=1, monthly_budget_usd=100000.0, monthly_effective_spend_usd=95000.0,
        tag_compliance_pct=98, commitment_utilization_pct=92, idle_waste_usd=1900.0,
        anomaly_alerts_enabled=1, open_unreconciled_anomalies=0, last_showback_date=_shift(-10),
        owner_name="Example FinOps Owner", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_finops_focus_cloud_accounts(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["accounts"] if p["account_code"] == code)


def _codes(d, code):
    return {f["code"]: f["severity"] for f in _one(d, code)["findings"]}


def _penalties(d, code):
    return {f["code"]: f["penalty"] for f in _one(d, code)["findings"]}


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1530", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows():
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    mod.seed_1530_finops_focus_cloud_demo(s, 1, {})
    mod.seed_1530_finops_focus_cloud_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_finops_focus_cloud_accounts ORDER BY account_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_finops_focus_cloud_accounts(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td


def test_migration_creates_table_and_schema_is_static():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(FINOPS_FOCUS_CLOUD_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.FINOPS_FOCUS_CLOUD_SCHEMA)
    scratch.executescript(kcontracts.FINOPS_FOCUS_CLOUD_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_finops_focus_cloud_accounts)").fetchall()]
    scratch.execute("INSERT INTO k_finops_focus_cloud_accounts(org_id, account_code, account_name) VALUES(1, 'FIN-X', 'A')")
    scratch.execute("INSERT INTO k_finops_focus_cloud_accounts(org_id, account_code, account_name) VALUES(2, 'FIN-X', 'B')")
    dup = False
    try:
        scratch.execute("INSERT INTO k_finops_focus_cloud_accounts(org_id, account_code, account_name) VALUES(1, 'FIN-X', 'C')")
    except sqlite3.IntegrityError:
        dup = True
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    block = src[src.index("FINOPS_FOCUS_CLOUD_SCHEMA = "):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block
    assert "{TABLE" not in block


def test_empty_org(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_finops_focus_cloud_accounts")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_accounts"] == 0 and s["avg_readiness_score"] == 100.0
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k != "avg_readiness_score")
    assert d["accounts"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_finops_focus_cloud_accounts)").fetchall()}
    assert cols == set(COLUMNS)


def test_seeded_demo_six_accounts(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    assert [r["account_code"] for r in rows] == SEED_CODES
    assert all(not str(r["account_code"]).startswith("RS-") for r in rows)
    d = _get(TestClient(fastapi_app))
    m = {x["account_code"]: x for x in d["accounts"]}
    assert d["summary"]["total_accounts"] == 6
    assert m["FIN-01"]["status"] == "fail" and m["FIN-02"]["status"] == "fail"
    assert m["FIN-03"]["status"] == "warn" and m["FIN-04"]["status"] == "warn"
    assert m["FIN-05"]["status"] == "pass" and m["FIN-06"]["status"] == "pass"
    s = d["summary"]
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)

    a1 = m["FIN-01"]
    assert a1["account_name"] == "Legacy Sandbox & GPU Research" and a1["cloud_provider"] == "aws"
    assert a1["budget_variance_pct"] == 30.0 and a1["idle_waste_pct"] == 11.9
    assert a1["days_since_showback"] == 55 and a1["score"] == 0
    assert _codes(d, "FIN-01") == {
        "finops_budget_variance_over_15_pct": "critical",
        "finops_focus_v11_export_not_normalized": "critical",
        "finops_tag_compliance_below_80_pct": "critical",
        "finops_commitment_utilization_below_85_pct": "high",
        "finops_idle_waste_over_5_pct_of_spend": "high",
        "finops_daily_spend_anomaly_alerting_disabled": "high",
        "finops_open_unreconciled_spend_anomalies": "high",
        "finops_monthly_showback_overdue": "medium",
    }
    a2 = m["FIN-02"]
    assert a2["account_name"] == "Regional Analytics Lakehouse" and a2["cloud_provider"] == "azure"
    assert a2["budget_variance_pct"] == 22.4 and a2["idle_waste_pct"] == 6.9
    assert a2["days_since_showback"] == 45 and a2["score"] == 0
    assert _codes(d, "FIN-02") == {
        "finops_budget_variance_over_15_pct": "critical",
        "finops_focus_v11_export_not_normalized": "critical",
        "finops_tag_compliance_below_80_pct": "critical",
        "finops_commitment_utilization_below_85_pct": "high",
        "finops_idle_waste_over_5_pct_of_spend": "high",
        "finops_open_unreconciled_spend_anomalies": "high",
        "finops_monthly_showback_overdue": "medium",
    }
    a3 = m["FIN-03"]
    assert a3["account_name"] == "Multi-Tenant SaaS Data Platform" and a3["cloud_provider"] == "gcp"
    assert a3["budget_variance_pct"] == 9.5 and a3["idle_waste_pct"] == 3.0 and a3["score"] == 75
    assert _penalties(d, "FIN-03") == {
        "finops_budget_variance_5_to_15_pct": 15,
        "finops_tag_compliance_below_95_pct_target": 10,
    }
    a4 = m["FIN-04"]
    assert a4["account_name"] == "Sovereign Enterprise ERP Cloud" and a4["cloud_provider"] == "oci"
    assert a4["budget_variance_pct"] == -3.3 and a4["idle_waste_pct"] == 3.4
    assert a4["days_since_showback"] == 42 and a4["score"] == 75
    assert _penalties(d, "FIN-04") == {
        "finops_commitment_utilization_below_85_pct": 15,
        "finops_monthly_showback_overdue": 10,
    }
    for code, prov, var, waste in (("FIN-05", "aws", -5.7, 1.9), ("FIN-06", "saas_ai", -5.3, 2.0)):
        x = m[code]
        assert x["cloud_provider"] == prov and x["score"] == 100 and x["findings"] == []
        assert x["budget_variance_pct"] == var and x["idle_waste_pct"] == waste
    assert m["FIN-05"]["account_name"] == "Federal Production Core Enclave"
    assert m["FIN-06"]["account_name"] == "Enterprise AI Inference Gateway"

    assert s["total_monthly_budget_usd"] == 645000.0
    assert s["total_monthly_effective_spend_usd"] == 691000.0
    assert s["total_idle_waste_usd"] == 36000.0
    assert s["over_budget_count"] == 3
    assert s["focus_gap_count"] == 2
    assert s["tag_gap_count"] == 3
    assert s["commitment_gap_count"] == 3
    assert s["waste_gap_count"] == 2
    assert s["anomaly_alert_gap_count"] == 1
    assert s["open_anomalies_total"] == 5
    assert s["overdue_showback_count"] == 3
    assert s["avg_readiness_score"] == round((0 + 0 + 75 + 75 + 100 + 100) / 6, 1)


def test_all_six_filters(monkeypatch):
    _auth(monkeypatch)
    _seed_demo_rows()
    client = TestClient(fastapi_app)
    d = _get(client, cloud_provider="AWS")
    assert d["filters"]["cloud_provider"] == "aws"
    assert [x["account_code"] for x in d["accounts"]] == ["FIN-01", "FIN-05"]
    d = _get(client, cloud_provider="saas_ai")
    assert [x["account_code"] for x in d["accounts"]] == ["FIN-06"]
    for st, codes in (("FAIL", ["FIN-01", "FIN-02"]), ("warn", ["FIN-03", "FIN-04"]), ("pass", ["FIN-05", "FIN-06"])):
        d = _get(client, status=st)
        assert sorted(x["account_code"] for x in d["accounts"]) == codes
    d = _get(client, focus_v11_normalized="true")
    assert d["filters"]["focus_v11_normalized"] is True
    assert sorted(x["account_code"] for x in d["accounts"]) == ["FIN-03", "FIN-04", "FIN-05", "FIN-06"]
    d = _get(client, focus_v11_normalized="false")
    assert sorted(x["account_code"] for x in d["accounts"]) == ["FIN-01", "FIN-02"]
    d = _get(client, anomaly_alerts_enabled="true")
    assert d["filters"]["anomaly_alerts_enabled"] is True
    assert sorted(x["account_code"] for x in d["accounts"]) == ["FIN-02", "FIN-03", "FIN-04", "FIN-05", "FIN-06"]
    d = _get(client, anomaly_alerts_enabled="false")
    assert [x["account_code"] for x in d["accounts"]] == ["FIN-01"]
    d = _get(client, over_budget="true")
    assert d["filters"]["over_budget"] is True
    assert sorted(x["account_code"] for x in d["accounts"]) == ["FIN-01", "FIN-02", "FIN-03"]
    d = _get(client, over_budget="false")
    assert sorted(x["account_code"] for x in d["accounts"]) == ["FIN-04", "FIN-05", "FIN-06"]
    d = _get(client, q="lakehouse")
    assert [x["account_code"] for x in d["accounts"]] == ["FIN-02"]
    d = _get(client, q="SOVEREIGN ERP CLOUD FINANCE")
    assert [x["account_code"] for x in d["accounts"]] == ["FIN-04"]
    d = _get(client, q="fin-0")
    assert d["summary"]["total_accounts"] == 6
    d = _get(client, q="inference platform owner")
    assert [x["account_code"] for x in d["accounts"]] == ["FIN-06"]
    d = _get(client, cloud_provider="bogus", status="bogus", over_budget="maybe")
    assert d["summary"]["total_accounts"] == 6
    d = _get(client, status="fail", over_budget="true", focus_v11_normalized="false")
    assert sorted(x["account_code"] for x in d["accounts"]) == ["FIN-01", "FIN-02"]


def test_markdown_rendering(monkeypatch):
    _auth(monkeypatch)
    _seed_demo_rows()
    client = TestClient(fastapi_app)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    assert "finops-focus-cloud-spend-audit.md" in r.headers.get("content-disposition", "")
    body = r.text
    assert body.startswith("# FinOps FOCUS v1.1")
    for code in SEED_CODES:
        assert code in body
    assert "## Summary" in body and "## Accounts" in body and "## Findings" in body and "## Crosswalk" in body
    assert "finops_focus_v11_export_not_normalized" in body
    assert "[MEDIUM] FIN-04 finops_monthly_showback_overdue" in body
    for cid in CROSSWALK:
        assert f"- {cid}" in body
    assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "status": "pass"})
    assert "FIN-05" in r.text and "FIN-01" not in r.text
    with conn() as c:
        _reset(c)
    r = client.get(URL, params={"format": "markdown"})
    assert r.status_code == 200 and "No findings." in r.text


def test_budget_variance_and_focus_rules(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _acct(c, "T-V15", monthly_effective_spend_usd=115000.0)
        _acct(c, "T-V151", monthly_effective_spend_usd=115100.0)
        _acct(c, "T-V05", monthly_effective_spend_usd=105000.0)
        _acct(c, "T-V051", monthly_effective_spend_usd=105100.0)
        _acct(c, "T-NOBUDGET", monthly_budget_usd=0.0, monthly_effective_spend_usd=50000.0, idle_waste_usd=0.0)
        _acct(c, "T-FOCUS", focus_v11_normalized=0)
    d = _get(TestClient(fastapi_app))
    assert _one(d, "T-V15")["budget_variance_pct"] == 15.0
    assert _penalties(d, "T-V15") == {"finops_budget_variance_5_to_15_pct": 15}
    assert _one(d, "T-V15")["score"] == 85 and _one(d, "T-V15")["status"] == "warn"
    assert _one(d, "T-V151")["budget_variance_pct"] == 15.1
    assert _codes(d, "T-V151") == {"finops_budget_variance_over_15_pct": "critical"}
    assert _one(d, "T-V151")["score"] == 70 and _one(d, "T-V151")["status"] == "fail"
    assert _one(d, "T-V05")["budget_variance_pct"] == 5.0 and _one(d, "T-V05")["findings"] == []
    assert _one(d, "T-V05")["status"] == "pass" and _one(d, "T-V05")["over_budget"] is True
    assert _penalties(d, "T-V051") == {"finops_budget_variance_5_to_15_pct": 15}
    nb = _one(d, "T-NOBUDGET")
    assert nb["budget_variance_pct"] == 0.0 and nb["findings"] == [] and nb["status"] == "pass"
    assert _penalties(d, "T-FOCUS") == {"finops_focus_v11_export_not_normalized": 25}
    assert _one(d, "T-FOCUS")["score"] == 75 and _one(d, "T-FOCUS")["status"] == "fail"


def test_tagging_commitment_waste_anomaly_showback_rules(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _acct(c, "T-TAG79", tag_compliance_pct=79)
        _acct(c, "T-TAG80", tag_compliance_pct=80)
        _acct(c, "T-TAG94", tag_compliance_pct=94)
        _acct(c, "T-TAG95", tag_compliance_pct=95)
        _acct(c, "T-COM84", commitment_utilization_pct=84)
        _acct(c, "T-COM85", commitment_utilization_pct=85)
        _acct(c, "T-WASTE5", idle_waste_usd=4750.0)
        _acct(c, "T-WASTE6", idle_waste_usd=5700.0)
        _acct(c, "T-NOSPEND", monthly_effective_spend_usd=0.0, idle_waste_usd=500.0)
        _acct(c, "T-ALERT", anomaly_alerts_enabled=0)
        _acct(c, "T-OPEN", open_unreconciled_anomalies=2)
        _acct(c, "T-SHOW35", last_showback_date=_shift(-35))
        _acct(c, "T-SHOW36", last_showback_date=_shift(-36))
        _acct(c, "T-SHOWNONE", last_showback_date=None)
        _acct(c, "T-LOW", commitment_utilization_pct=70, anomaly_alerts_enabled=0, open_unreconciled_anomalies=1)
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "T-TAG79") == {"finops_tag_compliance_below_80_pct": "critical"}
    assert _one(d, "T-TAG79")["score"] == 75 and _one(d, "T-TAG79")["status"] == "fail"
    assert _penalties(d, "T-TAG80") == {"finops_tag_compliance_below_95_pct_target": 10}
    assert _one(d, "T-TAG80")["score"] == 90 and _one(d, "T-TAG80")["status"] == "warn"
    assert _penalties(d, "T-TAG94") == {"finops_tag_compliance_below_95_pct_target": 10}
    assert _one(d, "T-TAG95")["findings"] == [] and _one(d, "T-TAG95")["status"] == "pass"
    assert _penalties(d, "T-COM84") == {"finops_commitment_utilization_below_85_pct": 15}
    assert _one(d, "T-COM84")["score"] == 85 and _one(d, "T-COM84")["status"] == "warn"
    assert _one(d, "T-COM85")["findings"] == [] and _one(d, "T-COM85")["status"] == "pass"
    assert _one(d, "T-WASTE5")["idle_waste_pct"] == 5.0 and _one(d, "T-WASTE5")["findings"] == []
    assert _one(d, "T-WASTE6")["idle_waste_pct"] == 6.0
    assert _penalties(d, "T-WASTE6") == {"finops_idle_waste_over_5_pct_of_spend": 15}
    ns = _one(d, "T-NOSPEND")
    assert ns["idle_waste_pct"] == 0.0 and ns["findings"] == []
    assert _penalties(d, "T-ALERT") == {"finops_daily_spend_anomaly_alerting_disabled": 15}
    assert _penalties(d, "T-OPEN") == {"finops_open_unreconciled_spend_anomalies": 20}
    assert _one(d, "T-OPEN")["score"] == 80 and _one(d, "T-OPEN")["status"] == "warn"
    assert _one(d, "T-SHOW35")["days_since_showback"] == 35 and _one(d, "T-SHOW35")["findings"] == []
    assert _one(d, "T-SHOW36")["days_since_showback"] == 36
    assert _penalties(d, "T-SHOW36") == {"finops_monthly_showback_overdue": 10}
    assert _one(d, "T-SHOW36")["score"] == 90 and _one(d, "T-SHOW36")["status"] == "warn"
    assert _one(d, "T-SHOWNONE")["days_since_showback"] is None
    assert _codes(d, "T-SHOWNONE") == {"finops_monthly_showback_overdue": "medium"}
    low = _one(d, "T-LOW")
    assert low["score"] == 50 and low["status"] == "fail" and low["high_findings"] == 3
    s = d["summary"]
    assert s["tag_gap_count"] == 3
    assert s["commitment_gap_count"] == 2
    assert s["waste_gap_count"] == 1
    assert s["anomaly_alert_gap_count"] == 2
    assert s["open_anomalies_total"] == 3
    assert s["overdue_showback_count"] == 2


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def test_table_recreation_after_drop(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _acct(c, "E-01")
        c.execute("DROP TABLE k_finops_focus_cloud_accounts")
    d = _get(TestClient(fastapi_app))
    assert d["summary"]["total_accounts"] == 0
    kcontracts.ensure_finops_focus_cloud_table()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_finops_focus_cloud_accounts)").fetchall()}
    assert cols == set(COLUMNS)


def test_crosswalk_ids_and_registered_in_apispec_and_sources_scrubbed(monkeypatch):
    _auth(monkeypatch)
    d = _get(TestClient(fastapi_app))
    assert d["crosswalk_ids"] == CROSSWALK
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert apispec.PUBLIC[key]["kind"] == "object"
    assert key in apispec.SINGLE_OBJECTS
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index("FINOPS_FOCUS_CLOUD_SCHEMA = "):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1530_finops_focus_cloud_demo"):seed_src.index("def main(argv=None):")]
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines() if "contracts/finops-focus-cloud-spend-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = (ROOT / "tests/test_v1530_finops_focus_cloud_spend_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
    assert "finops-focus-cloud-spend-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "finops-focus-cloud-spend-audit" in (ROOT / "docs/api/README.md").read_text()
