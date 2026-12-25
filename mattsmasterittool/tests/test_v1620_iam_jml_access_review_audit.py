"""Tests for v16.20 Workforce IAM Joiner-Mover-Leaver (JML), Orphaned-Account & Privileged Access Recertification Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1620_iam_jml_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/iam-jml-access-review-audit"
TABLE = "k_iam_jml_access_reviews"
BANNED = "c" + "ov"
MARKER = "# ---------------- v16.20 Workforce IAM"
COLUMNS = (
    "id", "org_id", "system_code", "system_name", "identity_store_type", "leaver_deprovision_sla_hours",
    "orphaned_active_accounts", "sod_toxic_conflicts_open", "last_priv_recert_date",
    "breakglass_accounts_vaulted", "service_accounts_owned_pct", "owner_name", "notes", "created_at",
)
SUMMARY_KEYS = (
    "total_systems", "pass_count", "warn_count", "fail_count", "total_orphaned_accounts",
    "orphaned_systems_count", "total_sod_conflicts", "sod_systems_count", "sla_breach_count",
    "breakglass_gap_count", "recert_overdue_count", "service_acct_gap_count", "avg_iam_score",
)
CROSSWALK = [
    "SOX-404-ITGC-Access", "NIST-SP-800-53-AC-2", "ISO-27001-A5.18-Access",
    "AICPA-SOC2-CC6.2-CC6.3", "CIS-v8-5-Account-Mgmt",
]
SEED_CODES = ["IAM-01", "IAM-02", "IAM-03", "IAM-04", "IAM-05", "IAM-06"]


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
    kcontracts.ensure_iam_jml_access_review_table()
    c.execute("DELETE FROM k_iam_jml_access_reviews")


def _system(c, code, name="Generic Identity Store", **kw):
    row = dict(
        org_id=1, system_code=code, system_name=name, identity_store_type="cloud_idp",
        leaver_deprovision_sla_hours=4, orphaned_active_accounts=0, sod_toxic_conflicts_open=0,
        last_priv_recert_date=_ago(20), breakglass_accounts_vaulted=1, service_accounts_owned_pct=99,
        owner_name="Example Identity Owner", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_iam_jml_access_reviews(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["systems"] if p["system_code"] == code)


def _codes(d, code):
    return {f["code"]: f["severity"] for f in _one(d, code)["findings"]}


def _penalties(d, code):
    return {f["code"]: f["penalty"] for f in _one(d, code)["findings"]}


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1620", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows():
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    mod.seed_1620_iam_jml_access_review_demo(s, 1, {})
    mod.seed_1620_iam_jml_access_review_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute(
        "SELECT * FROM k_iam_jml_access_reviews ORDER BY system_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_iam_jml_access_reviews(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td


def test_table_created_in_migrate_idempotently_and_static_sql():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(IAM_JML_ACCESS_REVIEW_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.IAM_JML_ACCESS_REVIEW_SCHEMA)
    scratch.executescript(kcontracts.IAM_JML_ACCESS_REVIEW_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_iam_jml_access_reviews)").fetchall()]
    scratch.execute("INSERT INTO k_iam_jml_access_reviews(org_id, system_code, system_name) VALUES(1, 'U-1', 'Unique One')")
    scratch.execute("INSERT INTO k_iam_jml_access_reviews(org_id, system_code, system_name) VALUES(2, 'U-1', 'Other Org')")
    try:
        scratch.execute("INSERT INTO k_iam_jml_access_reviews(org_id, system_code, system_name) VALUES(1, 'U-1', 'Unique Two')")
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
        kcontracts.ensure_iam_jml_access_review_table()
        c.execute("DROP TABLE IF EXISTS k_iam_jml_access_reviews")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_systems"] == 0 and s["avg_iam_score"] == 100.0
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k != "avg_iam_score")
    assert d["systems"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_iam_jml_access_reviews)").fetchall()}
    assert cols == set(COLUMNS)


def test_seeded_demo_six_systems(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        assert [r["system_code"] for r in rows] == SEED_CODES
        assert len(rows) == 6
        assert all(not str(r["system_code"]).startswith("RS-") for r in rows)
        main_src = inspect.getsource(mod.main)
        assert "seed_1620_iam_jml_access_review_demo(s, org, A)" in main_src
        assert main_src.index("seed_1600_ma_cyber_diligence_demo(s, org, A)") < main_src.index("seed_1620_iam_jml_access_review_demo(s, org, A)")
    d = _get(TestClient(fastapi_app))
    m = {x["system_code"]: x for x in d["systems"]}
    s = d["summary"]
    assert s["total_systems"] == 6
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["IAM-01"]["status"] == "fail" and m["IAM-02"]["status"] == "fail"
    assert m["IAM-03"]["status"] == "warn" and m["IAM-04"]["status"] == "warn"
    assert m["IAM-05"]["status"] == "pass" and m["IAM-06"]["status"] == "pass"

    e1 = m["IAM-01"]
    assert e1["system_name"] == "Corp On-Prem Active Directory" and e1["identity_store_type"] == "active_directory"
    assert e1["leaver_deprovision_sla_hours"] == 120 and e1["orphaned_active_accounts"] == 14
    assert e1["days_since_priv_recert"] == 145 and e1["score"] == 0
    assert _codes(d, "IAM-01") == {
        "iam_orphaned_active_accounts": "critical",
        "iam_sod_toxic_conflicts_open": "critical",
        "iam_leaver_deprovision_sla_over_72h": "critical",
        "iam_breakglass_accounts_not_vaulted": "critical",
        "iam_priv_recert_overdue_90d": "high",
        "iam_service_account_ownership_below_95_pct": "high",
    }
    assert _penalties(d, "IAM-01") == {
        "iam_orphaned_active_accounts": 35,
        "iam_sod_toxic_conflicts_open": 30,
        "iam_leaver_deprovision_sla_over_72h": 30,
        "iam_breakglass_accounts_not_vaulted": 25,
        "iam_priv_recert_overdue_90d": 20,
        "iam_service_account_ownership_below_95_pct": 15,
    }

    e2 = m["IAM-02"]
    assert e2["system_name"] == "Global Finance ERP Ledger" and e2["identity_store_type"] == "erp_sox"
    assert e2["sod_toxic_conflicts_open"] == 2 and e2["days_since_priv_recert"] == 40
    assert e2["score"] == 70 and _codes(d, "IAM-02") == {"iam_sod_toxic_conflicts_open": "critical"}

    e3 = m["IAM-03"]
    assert e3["system_name"] == "Enterprise SaaS Billing Suite" and e3["identity_store_type"] == "saas_critical"
    assert e3["days_since_priv_recert"] == 112 and e3["score"] == 65
    assert _codes(d, "IAM-03") == {
        "iam_leaver_deprovision_sla_over_24h": "high",
        "iam_priv_recert_overdue_90d": "high",
    }

    e4 = m["IAM-04"]
    assert e4["system_name"] == "Hybrid Cloud Dev IdP" and e4["identity_store_type"] == "cloud_idp"
    assert e4["service_accounts_owned_pct"] == 88 and e4["score"] == 85
    assert _codes(d, "IAM-04") == {"iam_service_account_ownership_below_95_pct": "high"}

    for code, sla, days, pct in (("IAM-05", 2, 25, 100), ("IAM-06", 4, 30, 99)):
        assert m[code]["score"] == 100 and m[code]["findings"] == []
        assert m[code]["leaver_deprovision_sla_hours"] == sla
        assert m[code]["days_since_priv_recert"] == days and m[code]["service_accounts_owned_pct"] == pct
    assert m["IAM-05"]["system_name"] == "Sovereign GovCloud PAM Vault" and m["IAM-05"]["identity_store_type"] == "pam_vault"
    assert m["IAM-06"]["system_name"] == "Primary Workforce SSO IdP"

    assert s["total_orphaned_accounts"] == 14 and s["orphaned_systems_count"] == 1
    assert s["total_sod_conflicts"] == 5 and s["sod_systems_count"] == 2
    assert s["sla_breach_count"] == 2
    assert s["breakglass_gap_count"] == 1
    assert s["recert_overdue_count"] == 2
    assert s["service_acct_gap_count"] == 2
    assert s["avg_iam_score"] == round((0 + 70 + 65 + 85 + 100 + 100) / 6, 1)


def test_filters(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    td.cleanup()
    client = TestClient(fastapi_app)

    def codes(**params):
        return sorted(x["system_code"] for x in _get(client, **params)["systems"])

    assert codes(identity_store_type="active_directory") == ["IAM-01"]
    assert codes(identity_store_type="cloud_idp") == ["IAM-04", "IAM-06"]
    assert codes(identity_store_type="erp_sox") == ["IAM-02"]
    assert codes(identity_store_type="pam_vault") == ["IAM-05"]
    assert codes(identity_store_type="saas_critical") == ["IAM-03"]
    assert codes(identity_store_type="ldap") == SEED_CODES
    assert codes(status="fail") == ["IAM-01", "IAM-02"]
    assert codes(status="warn") == ["IAM-03", "IAM-04"]
    assert codes(status="pass") == ["IAM-05", "IAM-06"]
    assert codes(breakglass_accounts_vaulted="false") == ["IAM-01"]
    assert codes(breakglass_accounts_vaulted="true") == ["IAM-02", "IAM-03", "IAM-04", "IAM-05", "IAM-06"]
    assert codes(has_orphaned_accounts="true") == ["IAM-01"]
    assert codes(has_orphaned_accounts="false") == ["IAM-02", "IAM-03", "IAM-04", "IAM-05", "IAM-06"]
    assert codes(has_sod_conflicts="true") == ["IAM-01", "IAM-02"]
    assert codes(has_sod_conflicts="false") == ["IAM-03", "IAM-04", "IAM-05", "IAM-06"]
    assert codes(q="billing") == ["IAM-03"]
    assert codes(q="GOVCLOUD") == ["IAM-05"]
    assert codes(q="directory services manager") == ["IAM-01"]
    assert codes(q="iam-0") == SEED_CODES
    d = _get(client, status="fail", has_sod_conflicts="true")
    assert d["filters"]["status"] == "fail" and d["filters"]["has_sod_conflicts"] is True
    assert d["summary"]["total_systems"] == 2


def test_markdown_rendering(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    td.cleanup()
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# Workforce IAM Joiner-Mover-Leaver (JML), Orphaned-Account & Privileged Access Recertification Audit")
    for code in SEED_CODES:
        assert "| " + code + " |" in body
    assert "iam_orphaned_active_accounts" in body
    assert "iam_sod_toxic_conflicts_open" in body
    for cid in CROSSWALK:
        assert "- " + cid in body


def test_scoring_rules_and_boundaries(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _system(c, "R-ORPHAN", orphaned_active_accounts=1)
        _system(c, "R-SOD", sod_toxic_conflicts_open=1)
        _system(c, "R-SLA24", leaver_deprovision_sla_hours=24)
        _system(c, "R-SLA25", leaver_deprovision_sla_hours=25)
        _system(c, "R-SLA72", leaver_deprovision_sla_hours=72)
        _system(c, "R-SLA73", leaver_deprovision_sla_hours=73)
        _system(c, "R-BG", breakglass_accounts_vaulted=0)
        _system(c, "R-REC90", last_priv_recert_date=_ago(90))
        _system(c, "R-REC91", last_priv_recert_date=_ago(91))
        _system(c, "R-REC-MISS", last_priv_recert_date=None)
        _system(c, "R-REC-BAD", last_priv_recert_date="not-a-date")
        _system(c, "R-SVC94", service_accounts_owned_pct=94)
        _system(c, "R-SVC95", service_accounts_owned_pct=95)
        _system(c, "R-SCORE", last_priv_recert_date=_ago(120), service_accounts_owned_pct=50,
                leaver_deprovision_sla_hours=30)
        _system(c, "R-CLEAN")
    d = _get(TestClient(fastapi_app))

    o = _one(d, "R-ORPHAN")
    assert _penalties(d, "R-ORPHAN") == {"iam_orphaned_active_accounts": 35}
    assert o["score"] == 65 and o["status"] == "fail" and o["has_orphaned_accounts"] is True

    assert _codes(d, "R-SOD") == {"iam_sod_toxic_conflicts_open": "critical"}
    assert _one(d, "R-SOD")["score"] == 70 and _one(d, "R-SOD")["status"] == "fail"
    assert _one(d, "R-SOD")["has_sod_conflicts"] is True

    assert _one(d, "R-SLA24")["findings"] == [] and _one(d, "R-SLA24")["status"] == "pass"
    assert _one(d, "R-SLA24")["leaver_sla_breached"] is False
    for code in ("R-SLA25", "R-SLA72"):
        assert _penalties(d, code) == {"iam_leaver_deprovision_sla_over_24h": 15}
        assert _codes(d, code) == {"iam_leaver_deprovision_sla_over_24h": "high"}
        assert _one(d, code)["score"] == 85 and _one(d, code)["status"] == "warn"
        assert _one(d, code)["leaver_sla_breached"] is True
    assert _penalties(d, "R-SLA73") == {"iam_leaver_deprovision_sla_over_72h": 30}
    assert _one(d, "R-SLA73")["score"] == 70 and _one(d, "R-SLA73")["status"] == "fail"

    assert _penalties(d, "R-BG") == {"iam_breakglass_accounts_not_vaulted": 25}
    assert _one(d, "R-BG")["score"] == 75 and _one(d, "R-BG")["status"] == "fail"

    assert _one(d, "R-REC90")["findings"] == [] and _one(d, "R-REC90")["days_since_priv_recert"] == 90
    assert _one(d, "R-REC90")["status"] == "pass"
    assert _penalties(d, "R-REC91") == {"iam_priv_recert_overdue_90d": 20}
    assert _one(d, "R-REC91")["days_since_priv_recert"] == 91 and _one(d, "R-REC91")["status"] == "warn"
    for code in ("R-REC-MISS", "R-REC-BAD"):
        miss = _one(d, code)
        assert miss["days_since_priv_recert"] is None and miss["priv_recert_overdue"] is True
        assert _penalties(d, code) == {"iam_priv_recert_overdue_90d": 20} and miss["status"] == "warn"
    assert _one(d, "R-REC-MISS")["last_priv_recert_date"] is None

    assert _penalties(d, "R-SVC94") == {"iam_service_account_ownership_below_95_pct": 15}
    assert _one(d, "R-SVC94")["score"] == 85 and _one(d, "R-SVC94")["status"] == "warn"
    assert _one(d, "R-SVC95")["findings"] == [] and _one(d, "R-SVC95")["status"] == "pass"

    low = _one(d, "R-SCORE")
    assert low["score"] == 50 and low["critical_findings"] == 0 and low["status"] == "fail"
    assert _one(d, "R-CLEAN")["score"] == 100 and _one(d, "R-CLEAN")["status"] == "pass"

    s = d["summary"]
    assert s["total_systems"] == 15
    assert s["sla_breach_count"] == 4
    assert s["recert_overdue_count"] == 4
    assert s["orphaned_systems_count"] == 1 and s["sod_systems_count"] == 1
    assert s["breakglass_gap_count"] == 1 and s["service_acct_gap_count"] == 2


def test_markdown_empty_org_and_unknown_filters(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
    client = TestClient(fastapi_app)
    r = client.get(URL, params={"format": "markdown"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "No findings." in r.text and "Systems audited: 0" in r.text
    d = _get(client, status="bogus", identity_store_type="bogus", breakglass_accounts_vaulted="maybe")
    assert d["filters"] == {"identity_store_type": None, "status": None, "breakglass_accounts_vaulted": None,
                            "has_orphaned_accounts": None, "has_sod_conflicts": None, "q": None}
    assert d["summary"]["total_systems"] == 0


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
    seed_src = seed_src[seed_src.index("def seed_1620_iam_jml_access_review_demo"):seed_src.index("def main(argv=None):")]
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines()
                         if "contracts/iam-jml-access-review-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = (ROOT / "tests/test_v1620_iam_jml_access_review_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
    assert "iam-jml-access-review-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "iam-jml-access-review-audit" in (ROOT / "docs/api/README.md").read_text()
