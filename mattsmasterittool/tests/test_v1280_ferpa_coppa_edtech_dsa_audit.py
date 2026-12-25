"""Tests for v12.80 FERPA (34 CFR Part 99), COPPA (16 CFR Part 312) & Higher-Ed / EdTech Student Data-Sharing Agreement (DSA) & Subprocessor Auditor."""
import datetime as dt
import importlib.util
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1280_ferpa_dsa_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/ferpa-coppa-edtech-dsa-audit"
TABLE = "k_ferpa_coppa_edtech_dsas"
BANNED = "c" + "ov"
COLUMNS = (
    "id", "org_id", "contract_id", "dsa_code", "vendor_platform_name", "institution_tier", "regime_scope",
    "dsa_signed", "dsa_expiry_date", "handles_under_13_pii", "verifiable_parental_consent_active",
    "no_targeted_ads_clause", "subprocessor_list_current_date", "unapproved_subprocessors_count",
    "data_deletion_sla_days", "breach_notify_sla_hours", "hecvat_assessment_date", "directory_optout_enforced",
    "encryption_at_rest_transit", "dsa_owner", "notes", "created_at", "updated_at",
)
SUMMARY_KEYS = (
    "total_dsas", "pass_count", "warn_count", "fail_count", "avg_score", "under_13_count",
    "unsigned_or_expired_count", "coppa_vpc_gap_count", "unapproved_subprocessor_total",
    "ad_clause_gap_count", "institution_breakdown",
)
CROSSWALK = ["FERPA (34 CFR Part 99)", "COPPA (16 CFR Part 312)", "SDPC National DPA", "EDUCAUSE HECVAT", "NIST SP 800-53 Rev 5"]
SEED_NAMES = [
    "BrightPath K-12 Adaptive Math", "CampusOne Student Info System", "ScholarCloud Exam Proctoring",
    "ReadSpark Elementary Literacy", "UniLedger Financial Aid Portal", "StateEd Longitudinal Warehouse",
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
    kcontracts.ensure_ferpa_coppa_edtech_dsa_table()
    c.execute("DELETE FROM k_ferpa_coppa_edtech_dsas")


def _dsa(c, code, name="Generic EdTech Platform", **kw):
    row = dict(
        org_id=1, contract_id=None, dsa_code=code, vendor_platform_name=name,
        institution_tier="k12_district", regime_scope="ferpa",
        dsa_signed=1, dsa_expiry_date=_shift(180),
        handles_under_13_pii=0, verifiable_parental_consent_active=0,
        no_targeted_ads_clause=1, subprocessor_list_current_date=_shift(-60),
        unapproved_subprocessors_count=0, data_deletion_sla_days=30, breach_notify_sla_hours=48,
        hecvat_assessment_date=_shift(-90), directory_optout_enforced=1, encryption_at_rest_transit=1,
        dsa_owner="Example Privacy Officer", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_ferpa_coppa_edtech_dsas(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _seed_portfolio(c):
    _reset(c)
    _dsa(c, "D-01")
    _dsa(c, "D-02", dsa_signed=0)
    _dsa(c, "D-03", dsa_expiry_date=None)
    _dsa(c, "D-04", dsa_expiry_date=_shift(-1))
    _dsa(c, "D-05", dsa_expiry_date=_shift(0))
    _dsa(c, "D-06", dsa_expiry_date=_shift(60))
    _dsa(c, "D-07", dsa_expiry_date=_shift(61))
    _dsa(c, "D-08", handles_under_13_pii=1, verifiable_parental_consent_active=0, regime_scope="coppa")
    _dsa(c, "D-09", handles_under_13_pii=1, verifiable_parental_consent_active=1, regime_scope="dual_ferpa_coppa")
    _dsa(c, "D-10", no_targeted_ads_clause=0)
    _dsa(c, "D-11", unapproved_subprocessors_count=3)
    _dsa(c, "D-12", data_deletion_sla_days=61)
    _dsa(c, "D-13", data_deletion_sla_days=60)
    _dsa(c, "D-14", data_deletion_sla_days=31)
    _dsa(c, "D-15", data_deletion_sla_days=30)
    _dsa(c, "D-16", breach_notify_sla_hours=73)
    _dsa(c, "D-17", breach_notify_sla_hours=72)
    _dsa(c, "D-18", encryption_at_rest_transit=0)
    _dsa(c, "D-19", directory_optout_enforced=0)
    _dsa(c, "D-20", subprocessor_list_current_date=None)
    _dsa(c, "D-21", subprocessor_list_current_date=_shift(-366))
    _dsa(c, "D-22", subprocessor_list_current_date=_shift(-365))
    _dsa(c, "D-23", hecvat_assessment_date=None)
    _dsa(c, "D-24", hecvat_assessment_date=_shift(-366), institution_tier="higher_ed_university")
    _dsa(c, "D-25", hecvat_assessment_date=_shift(-365), institution_tier="state_ed_agency")
    _dsa(c, "D-26", contract_id=91280, institution_tier="edtech_saas")
    _dsa(c, "D-27", contract_id=91281, institution_tier="higher_ed_university", regime_scope="ferpa")
    _dsa(c, "D-28", dsa_signed=0, dsa_expiry_date=_shift(-30), handles_under_13_pii=1,
         verifiable_parental_consent_active=0, no_targeted_ads_clause=0, unapproved_subprocessors_count=2,
         data_deletion_sla_days=90, breach_notify_sla_hours=120, encryption_at_rest_transit=0,
         directory_optout_enforced=0, subprocessor_list_current_date=None, hecvat_assessment_date=None,
         regime_scope="dual_ferpa_coppa", institution_tier="edtech_saas")


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _codes(d, code):
    x = next(p for p in d["dsas"] if p["dsa_code"] == code)
    return {f["code"]: f["severity"] for f in x["findings"]}


def test_migration_creates_table_and_schema_is_static():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(FERPA_DSA_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.FERPA_DSA_SCHEMA)
    scratch.executescript(kcontracts.FERPA_DSA_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_ferpa_coppa_edtech_dsas)").fetchall()]
    scratch.close()
    assert cols == list(COLUMNS)
    block = src[src.index("FERPA_DSA_SCHEMA = "):]
    assert "f\"SELECT" not in block and "f\"INSERT" not in block and "f\"CREATE" not in block
    assert "{TABLE" not in block


def test_empty_org(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_ferpa_coppa_edtech_dsas")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_dsas"] == 0 and s["avg_score"] == 100.0
    assert s["pass_count"] == s["warn_count"] == s["fail_count"] == 0
    assert s["under_13_count"] == s["unsigned_or_expired_count"] == s["coppa_vpc_gap_count"] == 0
    assert s["unapproved_subprocessor_total"] == s["ad_clause_gap_count"] == 0
    assert d["dsas"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_ferpa_coppa_edtech_dsas)").fetchall()}
    assert cols == set(COLUMNS)


def test_scoring_fail_warn_pass(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    d = _get(TestClient(fastapi_app))
    m = {x["dsa_code"]: x for x in d["dsas"]}
    assert d["summary"]["total_dsas"] == len(m) == 28
    assert m["D-01"]["status"] == "pass" and m["D-01"]["score"] == 100 and m["D-01"]["findings"] == []
    # 34 CFR 99.31(a)(1)(i)(B) school official written agreement
    assert _codes(d, "D-02") == {"dsa_not_signed": "fail"} and m["D-02"]["unsigned_or_expired"] is True
    # expiry missing, past, today, within 60 days, beyond 60 days
    assert _codes(d, "D-03") == {"dsa_expired": "fail"} and m["D-03"]["days_to_dsa_expiry"] is None
    assert _codes(d, "D-04") == {"dsa_expired": "fail"} and m["D-04"]["days_to_dsa_expiry"] == -1
    assert _codes(d, "D-05") == {"dsa_expiring_soon": "warn"} and m["D-05"]["expired"] is False
    assert _codes(d, "D-06") == {"dsa_expiring_soon": "warn"}
    assert _codes(d, "D-07") == {} and m["D-07"]["days_to_dsa_expiry"] == 61
    # 16 CFR 312.5 COPPA verifiable parental consent
    assert _codes(d, "D-08") == {"coppa_vpc_missing": "fail"} and m["D-08"]["coppa_vpc_gap"] is True
    assert _codes(d, "D-09") == {} and m["D-09"]["coppa_vpc_gap"] is False
    # no targeted advertising clause
    assert _codes(d, "D-10") == {"targeted_ads_clause_missing": "fail"}
    # 34 CFR 99.33 unapproved subprocessors
    assert _codes(d, "D-11") == {"unapproved_subprocessors": "fail"}
    # deletion SLA
    assert _codes(d, "D-12") == {"deletion_sla_excessive": "fail"}
    assert _codes(d, "D-13") == {"deletion_sla_elevated": "warn"}
    assert _codes(d, "D-14") == {"deletion_sla_elevated": "warn"}
    assert _codes(d, "D-15") == {}
    # breach notification SLA
    assert _codes(d, "D-16") == {"breach_notify_sla_excessive": "fail"}
    assert _codes(d, "D-17") == {}
    # encryption
    assert _codes(d, "D-18") == {"encryption_missing": "fail"}
    # 34 CFR 99.37 directory information opt-out
    assert _codes(d, "D-19") == {"directory_optout_not_enforced": "fail"}
    # annual subprocessor disclosure
    assert _codes(d, "D-20") == {"subprocessor_list_stale": "warn"}
    assert _codes(d, "D-21") == {"subprocessor_list_stale": "warn"}
    assert _codes(d, "D-22") == {}
    # annual HECVAT assessment
    assert _codes(d, "D-23") == {"hecvat_assessment_stale": "warn"} and m["D-23"]["days_since_hecvat"] is None
    assert _codes(d, "D-24") == {"hecvat_assessment_stale": "warn"} and m["D-24"]["days_since_hecvat"] == 366
    assert _codes(d, "D-25") == {} and m["D-25"]["days_since_hecvat"] == 365
    assert _codes(d, "D-26") == {} and _codes(d, "D-27") == {}
    assert len([f for f in m["D-28"]["findings"] if f["severity"] == "fail"]) == 9
    assert len([f for f in m["D-28"]["findings"] if f["severity"] == "warn"]) == 2
    assert m["D-28"]["score"] == 0 and m["D-28"]["status"] == "fail"
    for code in ("D-02", "D-03", "D-04", "D-08", "D-10", "D-11", "D-12", "D-16", "D-18", "D-19"):
        assert m[code]["status"] == "fail" and m[code]["score"] == 75, code
    for code in ("D-05", "D-06", "D-13", "D-14", "D-20", "D-21", "D-23", "D-24"):
        assert m[code]["status"] == "warn" and m[code]["score"] == 92, code
    for x in d["dsas"]:
        exp = max(0, 100 - 25 * x["fail_findings"] - 8 * x["warn_findings"])
        assert x["score"] == exp, x["dsa_code"]
        assert x["status"] == ("fail" if x["fail_findings"] else "warn" if x["warn_findings"] else "pass")
    s = d["summary"]
    assert s["pass_count"] + s["warn_count"] + s["fail_count"] == 28
    assert s["fail_count"] == sum(1 for x in d["dsas"] if x["status"] == "fail") == 11
    assert s["warn_count"] == 8
    assert s["pass_count"] == 9
    assert s["avg_score"] == round(sum(x["score"] for x in d["dsas"]) / 28, 1)
    assert s["under_13_count"] == 3
    assert s["unsigned_or_expired_count"] == 4
    assert s["coppa_vpc_gap_count"] == 2
    assert s["unapproved_subprocessor_total"] == 5
    assert s["ad_clause_gap_count"] == 2
    assert sum(s["institution_breakdown"].values()) == 28
    assert s["institution_breakdown"]["higher_ed_university"] == 2
    assert s["institution_breakdown"]["state_ed_agency"] == 1
    assert s["institution_breakdown"]["edtech_saas"] == 2
    assert s["institution_breakdown"]["k12_district"] == 23
    assert d["crosswalk_ids"] == CROSSWALK


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    client = TestClient(fastapi_app)
    d = _get(client, institution_tier="Higher-Ed-University")
    assert d["filters"]["institution_tier"] == "higher_ed_university"
    assert sorted(x["dsa_code"] for x in d["dsas"]) == ["D-24", "D-27"]
    d = _get(client, institution_tier="state ed agency")
    assert [x["dsa_code"] for x in d["dsas"]] == ["D-25"]
    d = _get(client, institution_tier="edtech_saas")
    assert sorted(x["dsa_code"] for x in d["dsas"]) == ["D-26", "D-28"]
    d = _get(client, regime_scope="COPPA")
    assert d["filters"]["regime_scope"] == "coppa"
    assert [x["dsa_code"] for x in d["dsas"]] == ["D-08"]
    d = _get(client, regime_scope="dual-ferpa-coppa")
    assert sorted(x["dsa_code"] for x in d["dsas"]) == ["D-09", "D-28"]
    d = _get(client, status="WARN")
    assert d["filters"]["status"] == "warn" and d["dsas"]
    assert all(x["status"] == "warn" for x in d["dsas"])
    assert d["summary"]["warn_count"] == d["summary"]["total_dsas"] == 8
    d = _get(client, status="fail")
    assert d["summary"]["fail_count"] == d["summary"]["total_dsas"] == 11
    d = _get(client, status="pass")
    assert d["summary"]["total_dsas"] == 9 and all(x["status"] == "pass" for x in d["dsas"])
    d = _get(client, under_13_only="1")
    assert d["filters"]["under_13_only"] is True
    assert sorted(x["dsa_code"] for x in d["dsas"]) == ["D-08", "D-09", "D-28"]
    d = _get(client, under_13_only="false")
    assert d["summary"]["total_dsas"] == 28
    d = _get(client, unsigned_or_expired_only="true")
    assert d["filters"]["unsigned_or_expired_only"] is True
    assert sorted(x["dsa_code"] for x in d["dsas"]) == ["D-02", "D-03", "D-04", "D-28"]
    d = _get(client, unsigned_or_expired_only="0")
    assert d["summary"]["total_dsas"] == 28
    d = _get(client, contract_id=91280)
    assert d["filters"]["contract_id"] == 91280
    assert [x["dsa_code"] for x in d["dsas"]] == ["D-26"]
    d = _get(client, institution_tier="higher_ed_university", contract_id=91281)
    assert [x["dsa_code"] for x in d["dsas"]] == ["D-27"]
    d = _get(client, institution_tier="bogus", regime_scope="bogus", status="bogus", contract_id="abc")
    assert d["summary"]["total_dsas"] == 28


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
        assert body.startswith("# Executive FERPA, COPPA")
        for h in ("## Summary", "## Agreements", "## Findings", "## Crosswalk"):
            assert h in body
        assert "D-02" in body and "dsa_not_signed" in body
        assert "coppa_vpc_missing" in body and "unapproved_subprocessors" in body
        assert "directory_optout_not_enforced" in body
        for cid in CROSSWALK:
            assert cid in body
        assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "status": "pass"})
    assert "dsa_not_signed" not in r.text and "D-01" in r.text


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1280", ROOT / "scripts" / "seed_full_demo.py")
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
    mod.seed_1280_ferpa_coppa_edtech_demo(s, 1, {})
    mod.seed_1280_ferpa_coppa_edtech_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_ferpa_coppa_edtech_dsas ORDER BY dsa_code").fetchall()]
    assert len(rows) == 6
    assert sorted(r["vendor_platform_name"] for r in rows) == sorted(SEED_NAMES)
    assert all(not str(r["dsa_code"]).startswith("RS-") for r in rows)
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_ferpa_coppa_edtech_dsas(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    d = _get(TestClient(fastapi_app))
    st = d["summary"]
    assert st["total_dsas"] == 6
    assert (st["fail_count"], st["warn_count"], st["pass_count"]) == (2, 2, 2)
    by_name = {x["vendor_platform_name"]: x["status"] for x in d["dsas"]}
    assert by_name["BrightPath K-12 Adaptive Math"] == "fail"
    assert by_name["ScholarCloud Exam Proctoring"] == "fail"
    assert by_name["ReadSpark Elementary Literacy"] == "warn"
    assert by_name["CampusOne Student Info System"] == "warn"
    assert by_name["UniLedger Financial Aid Portal"] == "pass"
    assert by_name["StateEd Longitudinal Warehouse"] == "pass"
    main_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    main_src = main_src[main_src.index("def main(argv=None):"):]
    assert "seed_1280_ferpa_coppa_edtech_demo(s, org, A)" in main_src
    assert main_src.index("seed_1260_fda_21cfr11_gxp_demo(s, org, A)") < main_src.index("seed_1280_ferpa_coppa_edtech_demo(s, org, A)")
    td.cleanup()


def test_table_recreation_after_drop(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _dsa(c, "D-01")
        c.execute("DROP TABLE k_ferpa_coppa_edtech_dsas")
    d = _get(TestClient(fastapi_app))
    assert d["summary"]["total_dsas"] == 0
    kcontracts.ensure_ferpa_coppa_edtech_dsa_table()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_ferpa_coppa_edtech_dsas)").fetchall()}
    assert cols == set(COLUMNS)


def test_registered_in_apispec_and_sources_scrubbed():
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert key in apispec.SINGLE_OBJECTS
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index("FERPA_DSA_SCHEMA = "):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1280_ferpa_coppa_edtech_demo"):seed_src.index("def main(argv=None):")]
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines() if ("ferpa-coppa" in l or "FerpaCoppa" in l) and not l.startswith("SINGLE_OBJECTS"))
    test_src = (ROOT / "tests/test_v1280_ferpa_coppa_edtech_dsa_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
    assert "ferpa-coppa-edtech-dsa-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "ferpa-coppa-edtech-dsa-audit" in (ROOT / "docs/api/README.md").read_text()
