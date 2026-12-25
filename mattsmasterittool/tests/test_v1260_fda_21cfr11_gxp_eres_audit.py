"""Tests for v12.60 FDA 21 CFR Part 11 & GxP Electronic Records / Electronic Signatures (ERES), CSA Validation & Audit-Trail Integrity Auditor."""
import datetime as dt
import importlib.util
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1260_fda_gxp_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/fda-21cfr11-gxp-eres-audit"
TABLE = "k_fda_21cfr11_gxp_systems"
BANNED = "c" + "ov"
COLUMNS = (
    "id", "org_id", "contract_id", "system_code", "system_name", "gxp_domain", "gamp5_category",
    "fda_nonrepudiation_letter_filed", "validation_status", "last_csa_periodic_review_date",
    "audit_trail_tamper_evident", "last_audit_trail_review_date", "esig_two_component_enforced",
    "shared_accounts_count", "alcoa_plus_verified", "open_capa_count", "overdue_capa_count",
    "change_control_unapproved_count", "record_retention_years", "system_owner", "notes",
    "created_at", "updated_at",
)
SUMMARY_KEYS = (
    "total_systems", "pass_count", "warn_count", "fail_count", "avg_score", "unvalidated_count",
    "audit_trail_gap_count", "shared_account_systems_count", "total_overdue_capas",
    "nonrepudiation_gap_count", "gxp_domain_breakdown",
)
CROSSWALK = ["FDA 21 CFR Part 11", "EU GMP Annex 11", "ISPE GAMP 5 (2nd Ed)", "FDA CSA Guidance", "21 CFR Part 820 / QMSR"]
SEED_NAMES = [
    "BioBatch Manufacturing MES", "ClinVault Phase-III EDC", "LabTrack Chromatography LIMS",
    "SafetyPulse Drug Safety DB", "QualiDocs Controlled eQMS", "MedDevice Design History Vault",
]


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
    kcontracts.ensure_fda_21cfr11_gxp_table()
    c.execute("DELETE FROM k_fda_21cfr11_gxp_systems")


def _sys(c, code, name="Generic GxP System", **kw):
    row = dict(
        org_id=1, contract_id=None, system_code=code, system_name=name,
        gxp_domain="gmp", gamp5_category="cat_4_configured",
        fda_nonrepudiation_letter_filed=1, validation_status="validated",
        last_csa_periodic_review_date=_shift(-100),
        audit_trail_tamper_evident=1, last_audit_trail_review_date=_shift(-30),
        esig_two_component_enforced=1, shared_accounts_count=0, alcoa_plus_verified=1,
        open_capa_count=0, overdue_capa_count=0, change_control_unapproved_count=0,
        record_retention_years=7, system_owner="Example Owner", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_fda_21cfr11_gxp_systems(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _seed_portfolio(c):
    _reset(c)
    _sys(c, "F-01")
    _sys(c, "F-02", fda_nonrepudiation_letter_filed=0)
    _sys(c, "F-03", validation_status="unvalidated", gxp_domain="gcp", gamp5_category="cat_5_custom")
    _sys(c, "F-04", validation_status="quarantined")
    _sys(c, "F-05", validation_status="revalidation_due")
    _sys(c, "F-06", last_csa_periodic_review_date=None)
    _sys(c, "F-07", last_csa_periodic_review_date=_shift(-731))
    _sys(c, "F-08", last_csa_periodic_review_date=_shift(-730))
    _sys(c, "F-09", last_csa_periodic_review_date=_shift(-366))
    _sys(c, "F-10", last_csa_periodic_review_date=_shift(-365))
    _sys(c, "F-11", audit_trail_tamper_evident=0)
    _sys(c, "F-12", last_audit_trail_review_date=None)
    _sys(c, "F-13", last_audit_trail_review_date=_shift(-91))
    _sys(c, "F-14", last_audit_trail_review_date=_shift(-90))
    _sys(c, "F-15", esig_two_component_enforced=0)
    _sys(c, "F-16", shared_accounts_count=2)
    _sys(c, "F-17", alcoa_plus_verified=0)
    _sys(c, "F-18", overdue_capa_count=2, open_capa_count=3)
    _sys(c, "F-19", open_capa_count=2)
    _sys(c, "F-20", change_control_unapproved_count=1)
    _sys(c, "F-21", record_retention_years=4)
    _sys(c, "F-22", record_retention_years=5)
    _sys(c, "F-23", contract_id=91260, gxp_domain="qsr_820", gamp5_category="cat_3_cots")
    _sys(c, "F-24", contract_id=91261, gxp_domain="glp")
    _sys(c, "F-25", gxp_domain="gpvp", fda_nonrepudiation_letter_filed=0, validation_status="quarantined",
         last_csa_periodic_review_date=None, audit_trail_tamper_evident=0, esig_two_component_enforced=0,
         shared_accounts_count=1, alcoa_plus_verified=0, overdue_capa_count=1, change_control_unapproved_count=2,
         last_audit_trail_review_date=None, record_retention_years=1)


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _codes(d, code):
    x = next(p for p in d["systems"] if p["system_code"] == code)
    return {f["code"]: f["severity"] for f in x["findings"]}


def test_migration_creates_table_and_schema_is_static():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(FDA_GXP_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.FDA_GXP_SCHEMA)
    scratch.executescript(kcontracts.FDA_GXP_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_fda_21cfr11_gxp_systems)").fetchall()]
    scratch.close()
    assert cols == list(COLUMNS)
    block = src[src.index("FDA_GXP_SCHEMA = "):]
    assert "f\"SELECT" not in block and "f\"INSERT" not in block and "f\"CREATE" not in block
    assert "{TABLE" not in block


def test_empty_org(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_fda_21cfr11_gxp_systems")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_systems"] == 0 and s["avg_score"] == 100.0
    assert s["pass_count"] == s["warn_count"] == s["fail_count"] == 0
    assert s["unvalidated_count"] == s["audit_trail_gap_count"] == s["shared_account_systems_count"] == 0
    assert s["total_overdue_capas"] == s["nonrepudiation_gap_count"] == 0
    assert d["systems"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_fda_21cfr11_gxp_systems)").fetchall()}
    assert cols == set(COLUMNS)


def test_scoring_fail_warn_pass(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    d = _get(TestClient(fastapi_app))
    m = {x["system_code"]: x for x in d["systems"]}
    assert d["summary"]["total_systems"] == len(m) == 25
    assert m["F-01"]["status"] == "pass" and m["F-01"]["score"] == 100 and m["F-01"]["findings"] == []
    # 21 CFR 11.100(c) non-repudiation letter
    assert _codes(d, "F-02") == {"nonrepudiation_letter_missing": "fail"}
    # 21 CFR 11.10(a) validation
    assert _codes(d, "F-03") == {"system_not_validated": "fail"} and m["F-03"]["unvalidated"] is True
    assert _codes(d, "F-04") == {"system_not_validated": "fail"}
    assert _codes(d, "F-05") == {"revalidation_due": "warn"} and m["F-05"]["unvalidated"] is False
    # CSA periodic validation review
    assert _codes(d, "F-06") == {"periodic_review_overdue": "fail"} and m["F-06"]["days_since_periodic_review"] is None
    assert _codes(d, "F-07") == {"periodic_review_overdue": "fail"} and m["F-07"]["days_since_periodic_review"] == 731
    assert _codes(d, "F-08") == {"periodic_review_due_soon": "warn"}
    assert _codes(d, "F-09") == {"periodic_review_due_soon": "warn"}
    assert _codes(d, "F-10") == {}
    # 21 CFR 11.10(e) audit trail
    assert _codes(d, "F-11") == {"audit_trail_not_tamper_evident": "fail"}
    assert _codes(d, "F-12") == {"audit_trail_review_lag": "warn"} and m["F-12"]["days_since_audit_trail_review"] is None
    assert _codes(d, "F-13") == {"audit_trail_review_lag": "warn"} and m["F-13"]["days_since_audit_trail_review"] == 91
    assert _codes(d, "F-14") == {}
    # 21 CFR 11.200 / 11.50 electronic signatures
    assert _codes(d, "F-15") == {"esig_two_component_defect": "fail"}
    # 21 CFR 11.10(g) unique user IDs
    assert _codes(d, "F-16") == {"shared_accounts_present": "fail"}
    # ALCOA+ data integrity
    assert _codes(d, "F-17") == {"alcoa_plus_not_verified": "fail"}
    # CAPA: overdue fails, open-only warns
    assert _codes(d, "F-18") == {"overdue_capa": "fail"}
    assert _codes(d, "F-19") == {"open_capa": "warn"}
    assert _codes(d, "F-20") == {"unapproved_change_control": "fail"}
    assert _codes(d, "F-21") == {"record_retention_short": "warn"}
    assert _codes(d, "F-22") == {}
    assert _codes(d, "F-23") == {} and _codes(d, "F-24") == {}
    assert len([f for f in m["F-25"]["findings"] if f["severity"] == "fail"]) == 9
    assert m["F-25"]["score"] == 0 and m["F-25"]["status"] == "fail"
    for code in ("F-02", "F-03", "F-04", "F-06", "F-07", "F-11", "F-15", "F-16", "F-17", "F-18", "F-20"):
        assert m[code]["status"] == "fail" and m[code]["score"] == 75, code
    for code in ("F-05", "F-08", "F-09", "F-12", "F-13", "F-19", "F-21"):
        assert m[code]["status"] == "warn" and m[code]["score"] == 92, code
    for x in d["systems"]:
        exp = max(0, 100 - 25 * x["fail_findings"] - 8 * x["warn_findings"])
        assert x["score"] == exp, x["system_code"]
        assert x["status"] == ("fail" if x["fail_findings"] else "warn" if x["warn_findings"] else "pass")
    s = d["summary"]
    assert s["pass_count"] + s["warn_count"] + s["fail_count"] == 25
    assert s["fail_count"] == sum(1 for x in d["systems"] if x["status"] == "fail")
    assert s["avg_score"] == round(sum(x["score"] for x in d["systems"]) / 25, 1)
    assert s["unvalidated_count"] == 3
    assert s["audit_trail_gap_count"] == 2
    assert s["shared_account_systems_count"] == 2
    assert s["total_overdue_capas"] == 3
    assert s["nonrepudiation_gap_count"] == 2
    assert sum(s["gxp_domain_breakdown"].values()) == 25
    assert s["gxp_domain_breakdown"]["gcp"] == 1
    assert s["gxp_domain_breakdown"]["qsr_820"] == 1
    assert s["gxp_domain_breakdown"]["glp"] == 1
    assert s["gxp_domain_breakdown"]["gpvp"] == 1
    assert d["crosswalk_ids"] == CROSSWALK


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    client = TestClient(fastapi_app)
    d = _get(client, gxp_domain="GCP")
    assert d["filters"]["gxp_domain"] == "gcp"
    assert [x["system_code"] for x in d["systems"]] == ["F-03"]
    d = _get(client, gxp_domain="qsr-820")
    assert [x["system_code"] for x in d["systems"]] == ["F-23"]
    d = _get(client, gamp5_category="cat-5-custom")
    assert d["filters"]["gamp5_category"] == "cat_5_custom"
    assert [x["system_code"] for x in d["systems"]] == ["F-03"]
    d = _get(client, gamp5_category="cat_3_cots")
    assert [x["system_code"] for x in d["systems"]] == ["F-23"]
    d = _get(client, status="WARN")
    assert d["filters"]["status"] == "warn" and d["systems"]
    assert all(x["status"] == "warn" for x in d["systems"])
    assert d["summary"]["warn_count"] == d["summary"]["total_systems"] == 7
    d = _get(client, status="fail")
    assert d["summary"]["fail_count"] == d["summary"]["total_systems"] == 12
    d = _get(client, status="pass")
    assert d["summary"]["total_systems"] == 6 and all(x["status"] == "pass" for x in d["systems"])
    d = _get(client, overdue_capa_only="1")
    assert d["filters"]["overdue_capa_only"] is True
    assert sorted(x["system_code"] for x in d["systems"]) == ["F-18", "F-25"]
    d = _get(client, overdue_capa_only="false")
    assert d["summary"]["total_systems"] == 25
    d = _get(client, unvalidated_only="true")
    assert d["filters"]["unvalidated_only"] is True
    assert sorted(x["system_code"] for x in d["systems"]) == ["F-03", "F-04", "F-25"]
    d = _get(client, contract_id=91260)
    assert d["filters"]["contract_id"] == 91260
    assert [x["system_code"] for x in d["systems"]] == ["F-23"]
    d = _get(client, gxp_domain="glp", contract_id=91261)
    assert [x["system_code"] for x in d["systems"]] == ["F-24"]
    d = _get(client, gxp_domain="bogus", gamp5_category="bogus", status="bogus", contract_id="abc")
    assert d["summary"]["total_systems"] == 25


def test_markdown_executive_brief(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    client = TestClient(fastapi_app)
    for fmt in ("md", "markdown"):
        r = client.get(URL, params={"format": fmt})
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("text/markdown")
        body = r.text
        assert body.startswith("# Executive FDA 21 CFR Part 11")
        for h in ("## Summary", "## Systems", "## Findings", "## Crosswalk"):
            assert h in body
        assert "F-02" in body and "nonrepudiation_letter_missing" in body
        assert "audit_trail_not_tamper_evident" in body and "shared_accounts_present" in body
        for cid in CROSSWALK:
            assert cid in body
        assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "status": "pass"})
    assert "nonrepudiation_letter_missing" not in r.text and "F-01" in r.text


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1260", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_seed_idempotent_double_run(monkeypatch):
    _auth(monkeypatch)
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    c = sqlite3.connect(db)
    c.execute("CREATE TABLE fin_customer_contracts (id INTEGER PRIMARY KEY, name TEXT)")
    c.executemany("INSERT INTO fin_customer_contracts(id, name) VALUES(?, ?)", [(1, "Demo A"), (2, "Demo B")])
    c.commit()
    c.close()
    s = mod.Seeder(db)
    mod.seed_1260_fda_21cfr11_gxp_demo(s, 1, {})
    mod.seed_1260_fda_21cfr11_gxp_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_fda_21cfr11_gxp_systems ORDER BY system_code").fetchall()]
    assert len(rows) == 6
    assert sorted(r["system_name"] for r in rows) == sorted(SEED_NAMES)
    assert all(not str(r["system_code"]).startswith("RS-") for r in rows)
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_fda_21cfr11_gxp_systems(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    d = _get(TestClient(fastapi_app))
    st = d["summary"]
    assert st["total_systems"] == 6
    assert (st["fail_count"], st["warn_count"], st["pass_count"]) == (2, 2, 2)
    by_name = {x["system_name"]: x["status"] for x in d["systems"]}
    assert by_name["BioBatch Manufacturing MES"] == "fail"
    assert by_name["ClinVault Phase-III EDC"] == "fail"
    assert by_name["LabTrack Chromatography LIMS"] == "warn"
    assert by_name["SafetyPulse Drug Safety DB"] == "warn"
    assert by_name["QualiDocs Controlled eQMS"] == "pass"
    assert by_name["MedDevice Design History Vault"] == "pass"
    main_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    main_src = main_src[main_src.index("def main(argv=None):"):]
    assert "seed_1260_fda_21cfr11_gxp_demo(s, org, A)" in main_src
    assert main_src.index("seed_1190_glba_nydfs500_finserv_demo(s, org, A)") < main_src.index("seed_1260_fda_21cfr11_gxp_demo(s, org, A)")
    td.cleanup()


def test_table_recreation_after_drop(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _sys(c, "F-01")
        c.execute("DROP TABLE k_fda_21cfr11_gxp_systems")
    d = _get(TestClient(fastapi_app))
    assert d["summary"]["total_systems"] == 0
    kcontracts.ensure_fda_21cfr11_gxp_table()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_fda_21cfr11_gxp_systems)").fetchall()}
    assert cols == set(COLUMNS)


def test_registered_in_apispec_and_sources_scrubbed():
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert key in apispec.SINGLE_OBJECTS
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index("FDA_GXP_SCHEMA = "):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1260_fda_21cfr11_gxp_demo"):seed_src.index("def main(argv=None):")]
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines() if "fda-21cfr11" in l or "Fda21Cfr11" in l)
    test_src = (ROOT / "tests/test_v1260_fda_21cfr11_gxp_eres_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
    assert "fda-21cfr11-gxp-eres-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "fda-21cfr11-gxp-eres-audit" in (ROOT / "docs/api/README.md").read_text()
