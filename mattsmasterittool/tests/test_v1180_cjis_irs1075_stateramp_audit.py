"""Tests for v11.80 CJIS Security Policy v5.9.5, IRS Publication 1075 (FTI) and StateRAMP / GovRAMP Public-Sector Assurance Auditor."""
import datetime as dt
import importlib.util
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1180_cjis_irs_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/cjis-irs1075-stateramp-audit"
TABLE = "k_cjis_irs1075_stateramp_enclaves"
BANNED = "c" + "ov"
COLUMNS = (
    "id", "org_id", "contract_id", "enclave_code", "enclave_name", "jurisdiction_tier", "regime_scope",
    "cjis_security_addendum_signed", "cjis_fingerprint_cleared_pct", "cjis_last_triennial_audit_date", "cjis_next_audit_due",
    "cjis_fips_140_encrypted", "irs1075_handles_fti", "irs1075_ssr_submitted_date", "irs1075_cap_open_findings",
    "irs1075_cap_overdue_findings", "irs1075_us_only_personnel", "stateramp_impact_level", "stateramp_status",
    "stateramp_last_conmon_date", "stateramp_pmo_score", "incident_sla_hours", "enclave_owner", "notes",
    "created_at", "updated_at",
)
SUMMARY_KEYS = (
    "total_enclaves", "pass_count", "warn_count", "fail_count", "avg_score", "fti_enclave_count",
    "unsigned_cjis_addendum_count", "overdue_cap_total", "conmon_overdue_count", "sla_breach_count", "regime_breakdown",
)
CROSSWALK = ["FBI CJIS Security Policy v5.9.5", "IRS Publication 1075 (FTI)", "StateRAMP / GovRAMP", "NIST SP 800-53 Rev 5", "FIPS 140-3"]
SEED_NAMES = [
    "Cascadia Public Safety Portal", "Heartland Revenue FTI Vault", "Summit State Benefits Cloud",
    "Sierra Municipal Justice Grid", "Prairie Tax Modernization Enclave", "Alpine SLED Analytics Platform",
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
    kcontracts.ensure_cjis_irs1075_stateramp_table()
    c.execute("DELETE FROM k_cjis_irs1075_stateramp_enclaves")


def _enc(c, code, name="Generic Public Enclave", **kw):
    row = dict(
        org_id=1, contract_id=None, enclave_code=code, enclave_name=name,
        jurisdiction_tier="state_justice", regime_scope="cjis",
        cjis_security_addendum_signed=1, cjis_fingerprint_cleared_pct=100.0,
        cjis_last_triennial_audit_date=_shift(-300), cjis_next_audit_due=_shift(700), cjis_fips_140_encrypted=1,
        irs1075_handles_fti=0, irs1075_ssr_submitted_date=_shift(-90), irs1075_cap_open_findings=0,
        irs1075_cap_overdue_findings=0, irs1075_us_only_personnel=1,
        stateramp_impact_level="moderate", stateramp_status="authorized",
        stateramp_last_conmon_date=_shift(-10), stateramp_pmo_score=95, incident_sla_hours=24,
        enclave_owner="Example Owner", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_cjis_irs1075_stateramp_enclaves(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _seed_portfolio(c):
    _reset(c)
    _enc(c, "P-01")
    _enc(c, "P-02", cjis_security_addendum_signed=0)
    _enc(c, "P-03", cjis_fingerprint_cleared_pct=99.5)
    _enc(c, "P-04", cjis_fips_140_encrypted=0)
    _enc(c, "P-05", cjis_next_audit_due=_shift(-1))
    _enc(c, "P-06", cjis_next_audit_due=None)
    _enc(c, "P-07", cjis_next_audit_due=_shift(0))
    _enc(c, "P-08", cjis_next_audit_due=_shift(60))
    _enc(c, "P-09", cjis_next_audit_due=_shift(61))
    _enc(c, "P-10", regime_scope="irs1075", jurisdiction_tier="state_revenue_fti", irs1075_handles_fti=1,
         cjis_security_addendum_signed=0, irs1075_ssr_submitted_date=_shift(-366))
    _enc(c, "P-11", regime_scope="irs1075", irs1075_handles_fti=1, irs1075_ssr_submitted_date=_shift(-365))
    _enc(c, "P-12", regime_scope="irs1075", irs1075_handles_fti=1, irs1075_ssr_submitted_date=_shift(-301))
    _enc(c, "P-13", regime_scope="irs1075", irs1075_handles_fti=1, irs1075_ssr_submitted_date=_shift(-300))
    _enc(c, "P-14", regime_scope="cjis", irs1075_handles_fti=1, irs1075_ssr_submitted_date=None)
    _enc(c, "P-15", regime_scope="irs1075", irs1075_handles_fti=1, irs1075_cap_open_findings=4, irs1075_cap_overdue_findings=2)
    _enc(c, "P-16", regime_scope="irs1075", irs1075_handles_fti=1, irs1075_cap_open_findings=2)
    _enc(c, "P-17", regime_scope="cjis_irs1075", irs1075_us_only_personnel=0)
    _enc(c, "P-18", regime_scope="stateramp", jurisdiction_tier="sled_cloud_govramp", stateramp_status="expired")
    _enc(c, "P-19", regime_scope="stateramp", stateramp_status="in_process")
    _enc(c, "P-20", regime_scope="stateramp", stateramp_status="provisional")
    _enc(c, "P-21", regime_scope="stateramp", stateramp_last_conmon_date=_shift(-36))
    _enc(c, "P-22", regime_scope="stateramp", stateramp_last_conmon_date=_shift(-35))
    _enc(c, "P-23", regime_scope="stateramp", stateramp_last_conmon_date=_shift(-26))
    _enc(c, "P-24", regime_scope="stateramp", stateramp_last_conmon_date=_shift(-25))
    _enc(c, "P-25", regime_scope="stateramp", stateramp_last_conmon_date=None)
    _enc(c, "P-26", regime_scope="stateramp", stateramp_pmo_score=69)
    _enc(c, "P-27", regime_scope="stateramp", stateramp_pmo_score=70)
    _enc(c, "P-28", regime_scope="stateramp", stateramp_pmo_score=84)
    _enc(c, "P-29", regime_scope="stateramp", stateramp_pmo_score=85)
    _enc(c, "P-30", regime_scope="irs1075", stateramp_status="expired", stateramp_last_conmon_date=None, stateramp_pmo_score=10)
    _enc(c, "P-31", incident_sla_hours=25)
    _enc(c, "P-32", regime_scope="full_sled", jurisdiction_tier="multi_regime", contract_id=91180, irs1075_handles_fti=1)
    _enc(c, "P-33", regime_scope="full_sled", jurisdiction_tier="multi_regime", contract_id=91181,
         cjis_security_addendum_signed=0, cjis_fingerprint_cleared_pct=50.0, cjis_fips_140_encrypted=0,
         cjis_next_audit_due=_shift(-5), irs1075_handles_fti=1)


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _codes(d, code):
    x = next(e for e in d["enclaves"] if e["enclave_code"] == code)
    return {f["code"]: f["severity"] for f in x["findings"]}


def test_migration_creates_table_and_empty_org(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_cjis_irs1075_stateramp_enclaves")
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(CJIS_IRS_SR_SCHEMA)" in mig
    # run the migration's own static schema statement on a scratch database
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.CJIS_IRS_SR_SCHEMA)
    scratch.executescript(kcontracts.CJIS_IRS_SR_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_cjis_irs1075_stateramp_enclaves)").fetchall()]
    scratch.close()
    assert cols == list(COLUMNS)


def test_empty_org(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_cjis_irs1075_stateramp_enclaves")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_enclaves"] == 0 and s["avg_score"] == 100.0
    assert s["pass_count"] == s["warn_count"] == s["fail_count"] == 0
    assert d["enclaves"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_cjis_irs1075_stateramp_enclaves)").fetchall()}
    assert cols == set(COLUMNS)


def test_scoring_fail_warn_pass(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    d = _get(TestClient(fastapi_app))
    m = {x["enclave_code"]: x for x in d["enclaves"]}
    assert d["summary"]["total_enclaves"] == len(m) == 33
    assert m["P-01"]["status"] == "pass" and m["P-01"]["score"] == 100 and m["P-01"]["findings"] == []
    # CJIS
    assert _codes(d, "P-02") == {"cjis_security_addendum_unsigned": "fail"}
    assert _codes(d, "P-03") == {"cjis_fingerprint_clearance_gap": "fail"}
    assert _codes(d, "P-04") == {"cjis_fips_140_encryption_gap": "fail"}
    assert _codes(d, "P-05") == {"cjis_triennial_audit_overdue": "fail"} and m["P-05"]["days_to_cjis_audit"] == -1
    assert _codes(d, "P-06") == {"cjis_triennial_audit_overdue": "fail"} and m["P-06"]["days_to_cjis_audit"] is None
    assert _codes(d, "P-07") == {"cjis_triennial_audit_due_soon": "warn"}
    assert _codes(d, "P-08") == {"cjis_triennial_audit_due_soon": "warn"}
    assert _codes(d, "P-09") == {}
    # IRS 1075: CJIS-only checks do not apply to P-10 even though its addendum is unsigned
    assert _codes(d, "P-10") == {"irs1075_ssr_overdue": "fail"} and m["P-10"]["days_since_ssr"] == 366
    assert _codes(d, "P-11") == {"irs1075_ssr_due_soon": "warn"}
    assert _codes(d, "P-12") == {"irs1075_ssr_due_soon": "warn"}
    assert _codes(d, "P-13") == {}
    assert _codes(d, "P-14") == {"irs1075_ssr_overdue": "fail"}
    assert _codes(d, "P-15") == {"irs1075_cap_overdue_findings": "fail"}
    assert _codes(d, "P-16") == {"irs1075_cap_open_findings": "warn"}
    assert _codes(d, "P-17") == {"irs1075_non_us_personnel_access": "fail"}
    # StateRAMP
    assert _codes(d, "P-18") == {"stateramp_status_expired": "fail"}
    assert _codes(d, "P-19") == {"stateramp_status_pending": "warn"}
    assert _codes(d, "P-20") == {"stateramp_status_pending": "warn"}
    assert _codes(d, "P-21") == {"stateramp_conmon_overdue": "fail"}
    assert _codes(d, "P-22") == {"stateramp_conmon_due_soon": "warn"}
    assert _codes(d, "P-23") == {"stateramp_conmon_due_soon": "warn"}
    assert _codes(d, "P-24") == {}
    assert _codes(d, "P-25") == {"stateramp_conmon_overdue": "fail"}
    assert _codes(d, "P-26") == {"stateramp_pmo_score_low": "fail"}
    assert _codes(d, "P-27") == {"stateramp_pmo_score_watch": "warn"}
    assert _codes(d, "P-28") == {"stateramp_pmo_score_watch": "warn"}
    assert _codes(d, "P-29") == {}
    assert _codes(d, "P-30") == {}
    assert _codes(d, "P-31") == {"incident_reporting_sla_breach": "fail"}
    assert _codes(d, "P-32") == {}
    assert len(_codes(d, "P-33")) == 4
    for code in ("P-02", "P-03", "P-04", "P-05", "P-10", "P-15", "P-18", "P-31"):
        assert m[code]["status"] == "fail" and m[code]["score"] == 75, code
    for code in ("P-07", "P-08", "P-11", "P-16", "P-19", "P-27"):
        assert m[code]["status"] == "warn" and m[code]["score"] == 92, code
    assert m["P-33"]["status"] == "fail" and m["P-33"]["score"] == 0
    for x in d["enclaves"]:
        exp = max(0, 100 - 25 * x["fail_findings"] - 8 * x["warn_findings"])
        assert x["score"] == exp, x["enclave_code"]
        assert x["status"] == ("fail" if x["fail_findings"] else "warn" if x["warn_findings"] else "pass")
    s = d["summary"]
    assert s["pass_count"] + s["warn_count"] + s["fail_count"] == 33
    assert s["fail_count"] == sum(1 for x in d["enclaves"] if x["status"] == "fail")
    assert s["avg_score"] == round(sum(x["score"] for x in d["enclaves"]) / 33, 1)
    assert s["fti_enclave_count"] == sum(1 for x in d["enclaves"] if x["irs1075_handles_fti"] == 1)
    assert s["unsigned_cjis_addendum_count"] == 2
    assert s["overdue_cap_total"] == 2
    assert s["sla_breach_count"] == 1
    assert s["conmon_overdue_count"] == 2
    assert sum(s["regime_breakdown"].values()) == 33
    assert d["crosswalk_ids"] == CROSSWALK


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    client = TestClient(fastapi_app)
    d = _get(client, regime_scope="StateRAMP")
    assert d["filters"]["regime_scope"] == "stateramp"
    assert sorted(x["enclave_code"] for x in d["enclaves"]) == [f"P-{i}" for i in range(18, 30)]
    d = _get(client, regime_scope="full_sled")
    assert sorted(x["enclave_code"] for x in d["enclaves"]) == ["P-32", "P-33"]
    d = _get(client, jurisdiction_tier="multi-regime")
    assert d["filters"]["jurisdiction_tier"] == "multi_regime"
    assert sorted(x["enclave_code"] for x in d["enclaves"]) == ["P-32", "P-33"]
    d = _get(client, jurisdiction_tier="sled_cloud_govramp")
    assert [x["enclave_code"] for x in d["enclaves"]] == ["P-18"]
    d = _get(client, status="WARN")
    assert d["filters"]["status"] == "warn" and d["enclaves"]
    assert all(x["status"] == "warn" for x in d["enclaves"])
    assert d["summary"]["warn_count"] == d["summary"]["total_enclaves"]
    d = _get(client, status="fail")
    assert d["summary"]["fail_count"] == d["summary"]["total_enclaves"] > 0
    d = _get(client, status="pass")
    assert all(x["status"] == "pass" for x in d["enclaves"]) and d["enclaves"]
    d = _get(client, fti_only="1")
    assert d["filters"]["fti_only"] is True
    assert d["enclaves"] and all(x["irs1075_handles_fti"] == 1 for x in d["enclaves"])
    assert d["summary"]["fti_enclave_count"] == d["summary"]["total_enclaves"]
    d = _get(client, fti_only="false")
    assert d["summary"]["total_enclaves"] == 33
    d = _get(client, conmon_overdue_only="true")
    assert d["filters"]["conmon_overdue_only"] is True
    assert sorted(x["enclave_code"] for x in d["enclaves"]) == ["P-21", "P-25"]
    d = _get(client, contract_id=91180)
    assert d["filters"]["contract_id"] == 91180
    assert [x["enclave_code"] for x in d["enclaves"]] == ["P-32"]
    d = _get(client, regime_scope="bogus", jurisdiction_tier="bogus", status="bogus", contract_id="abc")
    assert d["summary"]["total_enclaves"] == 33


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
        assert body.startswith("# Executive CJIS, IRS Publication 1075")
        for h in ("## Summary", "## Enclaves", "## Findings", "## Crosswalk"):
            assert h in body
        assert "P-02" in body and "cjis_security_addendum_unsigned" in body
        for cid in CROSSWALK:
            assert cid in body
        assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "status": "pass"})
    assert "cjis_security_addendum_unsigned" not in r.text and "P-01" in r.text


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1180", ROOT / "scripts" / "seed_full_demo.py")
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
    mod.seed_1180_cjis_irs1075_stateramp_demo(s, 1, {})
    mod.seed_1180_cjis_irs1075_stateramp_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_cjis_irs1075_stateramp_enclaves ORDER BY enclave_code").fetchall()]
    assert len(rows) == 6
    assert sorted(r["enclave_name"] for r in rows) == sorted(SEED_NAMES)
    assert {r["regime_scope"] for r in rows} <= set(kcontracts.CJIS_IRS_SR_REGIMES)
    assert {r["jurisdiction_tier"] for r in rows} <= set(kcontracts.CJIS_IRS_SR_TIERS)
    assert all(r["contract_id"] in (1, 2) for r in rows)
    with conn() as app_c:
        _reset(app_c)
        cols = [k for k in rows[0] if k != "id"]
        for r in rows:
            app_c.execute("INSERT INTO k_cjis_irs1075_stateramp_enclaves(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                          tuple(r[k] for k in cols))
    d = _get(TestClient(fastapi_app))
    st = d["summary"]
    assert st["total_enclaves"] == 6
    assert (st["fail_count"], st["warn_count"], st["pass_count"]) == (2, 2, 2)
    by_name = {x["enclave_name"]: x["status"] for x in d["enclaves"]}
    assert by_name["Cascadia Public Safety Portal"] == "fail"
    assert by_name["Heartland Revenue FTI Vault"] == "fail"
    assert by_name["Summit State Benefits Cloud"] == "warn"
    assert by_name["Sierra Municipal Justice Grid"] == "warn"
    assert by_name["Prairie Tax Modernization Enclave"] == "pass"
    assert by_name["Alpine SLED Analytics Platform"] == "pass"
    main_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    main_src = main_src[main_src.index("def main(argv=None):"):]
    assert "seed_1180_cjis_irs1075_stateramp_demo(s, org, A)" in main_src
    assert main_src.index("seed_1150_cmmc_sprs_cui_enclave_demo(s, org, A)") < main_src.index("seed_1180_cjis_irs1075_stateramp_demo(s, org, A)")
    td.cleanup()


def test_registered_in_apispec_and_sources_scrubbed():
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert key in apispec.SINGLE_OBJECTS
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index("CJIS_IRS_SR_SCHEMA = "):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1180_cjis_irs1075_stateramp_demo"):seed_src.index("def main(argv=None):")]
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines() if "cjis-irs1075" in l or "CjisIrs1075" in l)
    test_src = (ROOT / "tests/test_v1180_cjis_irs1075_stateramp_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
    assert "cjis-irs1075-stateramp-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "cjis-irs1075-stateramp-audit" in (ROOT / "docs/api/README.md").read_text()
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):src.index("def migrate():") + 6000]
    assert "c.executescript(CJIS_IRS_SR_SCHEMA)" in mig
