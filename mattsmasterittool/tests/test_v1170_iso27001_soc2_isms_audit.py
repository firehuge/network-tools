"""Tests for v11.70 ISO/IEC 27001:2022 ISMS & SOC 2 Type II Continuous Control, Surveillance Audit, SoA & Bridge-Letter Readiness Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1170_iso27001_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

URL = "/api/v1/contracts/iso27001-soc2-isms-audit"
ROOT = Path(__file__).resolve().parent.parent
BANNED = "c" + "ov"
COLUMNS = (
    "id", "org_id", "contract_id", "program_code", "program_name", "business_unit", "framework_scope", "iso_standard_edition",
    "certification_body", "certificate_id", "cert_issued_date", "cert_expiry_date", "last_surveillance_date", "next_surveillance_due",
    "soa_version", "soa_approved_date", "soa_controls_applicable", "soa_controls_excluded", "soc2_opinion", "soc2_period_end_date",
    "bridge_letter_valid_until", "tsc_criteria", "open_major_ncrs", "open_minor_ncrs", "overdue_ncrs", "last_internal_audit_date",
    "last_mgmt_review_date", "isms_owner", "notes", "created_at", "updated_at",
)
SUMMARY_KEYS = (
    "total_programs", "pass_count", "warn_count", "fail_count", "avg_score", "total_open_major_ncrs", "total_open_minor_ncrs",
    "total_overdue_ncrs", "legacy_iso2013_count", "bridge_gap_count", "expiring_within_60d_count", "framework_breakdown",
)
CROSSWALK = ["ISO/IEC 27001:2022", "AICPA SOC 2 TSC", "NIST SP 800-53 Rev 5", "FedRAMP Rev 5", "CMMC 2.0"]


def _auth(monkeypatch):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": 1, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _shift(n):
    return (dt.date.today() + dt.timedelta(days=n)).isoformat()


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _reset(c):
    kcontracts.ensure_iso27001_soc2_isms_table()
    c.execute("DELETE FROM k_iso27001_soc2_isms_programs")


def _pg(c, code, name="Generic Enterprise ISMS", **kw):
    row = dict(
        org_id=1, contract_id=None, program_code=code, program_name=name, business_unit="Generic Business Unit",
        framework_scope="iso27001", iso_standard_edition="2022", certification_body="Generic Certification Ltd",
        certificate_id="CERT-0001", cert_issued_date=_shift(-400), cert_expiry_date=_shift(600),
        last_surveillance_date=_shift(-120), next_surveillance_due=_shift(240), soa_version="3.0", soa_approved_date=_shift(-90),
        soa_controls_applicable=85, soa_controls_excluded=8, soc2_opinion="n/a", soc2_period_end_date=None,
        bridge_letter_valid_until=None, tsc_criteria="", open_major_ncrs=0, open_minor_ncrs=0, overdue_ncrs=0,
        last_internal_audit_date=_shift(-100), last_mgmt_review_date=_shift(-80), isms_owner="Generic ISMS Owner", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_iso27001_soc2_isms_programs(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _soc2(**kw):
    base = dict(framework_scope="soc2_type2", iso_standard_edition="n/a", soc2_opinion="unqualified",
                soc2_period_end_date=_shift(-30), tsc_criteria="Security,Availability")
    base.update(kw)
    return base


def _portfolio(c):
    _reset(c)
    _pg(c, "G-01", contract_id=801)
    # fail triggers
    _pg(c, "G-02", cert_expiry_date=_shift(-1), contract_id=801)
    _pg(c, "G-03", cert_expiry_date=_shift(0))
    _pg(c, "G-04", iso_standard_edition="2013")
    _pg(c, "G-05", last_surveillance_date=_shift(-366))
    _pg(c, "G-06", last_surveillance_date=_shift(-365))
    _pg(c, "G-07", next_surveillance_due=_shift(-1))
    _pg(c, "G-08", last_surveillance_date=None, next_surveillance_due=None)
    _pg(c, "G-09", open_major_ncrs=1, contract_id=802)
    _pg(c, "G-10", overdue_ncrs=2)
    _pg(c, "G-11", **_soc2(soc2_opinion="qualified"))
    _pg(c, "G-12", **_soc2(soc2_opinion="adverse", soc2_period_end_date=_shift(-91)))
    _pg(c, "G-13", **_soc2(soc2_period_end_date=_shift(-91), bridge_letter_valid_until=_shift(-1)))
    _pg(c, "G-14", **_soc2(soc2_period_end_date=_shift(-91), bridge_letter_valid_until=_shift(0)))
    _pg(c, "G-15", **_soc2(soc2_period_end_date=_shift(-90)))
    _pg(c, "G-16", last_internal_audit_date=_shift(-366))
    _pg(c, "G-17", last_mgmt_review_date=None)
    _pg(c, "G-18", last_internal_audit_date=_shift(-365), last_mgmt_review_date=_shift(-365))
    # warn triggers
    _pg(c, "G-19", cert_expiry_date=_shift(60))
    _pg(c, "G-20", cert_expiry_date=_shift(61))
    _pg(c, "G-21", next_surveillance_due=_shift(45))
    _pg(c, "G-22", next_surveillance_due=_shift(46))
    _pg(c, "G-23", soa_approved_date=_shift(-366))
    _pg(c, "G-24", soa_approved_date=None)
    _pg(c, "G-25", soa_approved_date=_shift(-365))
    _pg(c, "G-26", open_minor_ncrs=2, contract_id=802)
    _pg(c, "G-27", **_soc2(soc2_period_end_date=_shift(-70), bridge_letter_valid_until=_shift(30)))
    _pg(c, "G-28", **_soc2(soc2_period_end_date=_shift(-70), bridge_letter_valid_until=_shift(31)))
    _pg(c, "G-29", last_internal_audit_date=_shift(-301))
    _pg(c, "G-30", last_mgmt_review_date=_shift(-300))
    _pg(c, "G-31", framework_scope="dual_iso_soc2", soc2_opinion="unqualified", soc2_period_end_date=_shift(-20),
        tsc_criteria="Security,Confidentiality", contract_id=801)
    _pg(c, "G-32", **_soc2())


def _by(d):
    return {x["program_code"]: x for x in d["programs"]}


def test_table_migration_columns_and_empty_org(monkeypatch):
    seen = _auth(monkeypatch)
    with TestClient(fastapi_app):
        pass
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_iso27001_soc2_isms_programs")
    kcontracts.migrate()
    with conn() as c:
        cols = [r[1] for r in c.execute("PRAGMA table_info(k_iso27001_soc2_isms_programs)").fetchall()]
    assert cols == list(COLUMNS)
    kcontracts.migrate()
    with conn() as c:
        cols = [r[1] for r in c.execute("PRAGMA table_info(k_iso27001_soc2_isms_programs)").fetchall()]
    assert cols == list(COLUMNS)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_iso27001_soc2_isms_programs")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    assert s["total_programs"] == 0 and s["avg_score"] == 100.0
    assert s["pass_count"] == s["warn_count"] == s["fail_count"] == 0
    assert s["total_open_major_ncrs"] == s["bridge_gap_count"] == s["legacy_iso2013_count"] == 0
    assert d["programs"] == [] and d["findings"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    for k in SUMMARY_KEYS:
        assert k in s, k
    with conn() as c:
        cols = [r[1] for r in c.execute("PRAGMA table_info(k_iso27001_soc2_isms_programs)").fetchall()]
    assert cols == list(COLUMNS)


def test_fail_warn_pass_scoring_accuracy(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _portfolio(c)
    d = _get(TestClient(fastapi_app))
    assert d["as_of_date"] == dt.date.today().isoformat()
    b = _by(d)
    assert len(b) == 32
    expected = {
        "G-01": ("pass", []),
        "G-02": ("fail", ["iso_cert_expired"]),
        "G-03": ("warn", ["iso_cert_expiring_soon"]),
        "G-04": ("fail", ["legacy_iso_2013_edition"]),
        "G-05": ("fail", ["surveillance_overdue"]),
        "G-06": ("pass", []),
        "G-07": ("fail", ["surveillance_overdue"]),
        "G-08": ("fail", ["surveillance_overdue"]),
        "G-09": ("fail", ["open_major_ncrs"]),
        "G-10": ("fail", ["overdue_ncrs"]),
        "G-11": ("fail", ["soc2_opinion_qualified_or_adverse"]),
        "G-12": ("fail", ["soc2_opinion_qualified_or_adverse", "soc2_bridge_letter_gap"]),
        "G-13": ("fail", ["soc2_bridge_letter_gap"]),
        "G-14": ("pass", []),
        "G-15": ("pass", []),
        "G-16": ("fail", ["internal_audit_overdue"]),
        "G-17": ("fail", ["mgmt_review_overdue"]),
        "G-18": ("warn", ["internal_audit_aging", "mgmt_review_aging"]),
        "G-19": ("warn", ["iso_cert_expiring_soon"]),
        "G-20": ("pass", []),
        "G-21": ("warn", ["surveillance_due_soon"]),
        "G-22": ("pass", []),
        "G-23": ("warn", ["soa_stale_or_unapproved"]),
        "G-24": ("warn", ["soa_stale_or_unapproved"]),
        "G-25": ("pass", []),
        "G-26": ("warn", ["open_minor_ncrs"]),
        "G-27": ("warn", ["soc2_bridge_letter_expiring"]),
        "G-28": ("pass", []),
        "G-29": ("warn", ["internal_audit_aging"]),
        "G-30": ("pass", []),
        "G-31": ("pass", []),
        "G-32": ("pass", []),
    }
    for code, (st, codes) in expected.items():
        assert b[code]["status"] == st, (code, b[code]["status"], b[code]["finding_codes"])
        assert b[code]["finding_codes"] == codes, (code, b[code]["finding_codes"])
    for x in d["programs"]:
        exp = round(max(0.0, 100.0 - 25.0 * x["fail_findings"] - 8.0 * x["warn_findings"]), 1)
        assert x["score"] == exp and 0.0 <= x["score"] <= 100.0, x["program_code"]
        assert len(x["findings"]) == len(x["finding_codes"])
        for f in x["findings"]:
            assert f["detail"] and f["action"]
    assert b["G-02"]["days_to_cert_expiry"] == -1 and b["G-02"]["score"] == 75.0
    assert b["G-05"]["days_since_surveillance"] == 366
    assert b["G-12"]["bridge_gap"] is True and b["G-12"]["bridge_gap_days"] == 91 and b["G-12"]["score"] == 50.0
    assert b["G-14"]["bridge_letter_active"] is True and b["G-14"]["bridge_gap_days"] == 0
    assert b["G-32"]["iso_in_scope"] is False and b["G-32"]["soc2_in_scope"] is True
    s = d["summary"]
    counts = [v[0] for v in expected.values()]
    assert (s["pass_count"], s["warn_count"], s["fail_count"]) == (counts.count("pass"), counts.count("warn"), counts.count("fail"))
    assert s["total_programs"] == 32
    assert s["avg_score"] == round(sum(x["score"] for x in d["programs"]) / 32, 1)
    assert s["total_open_major_ncrs"] == 1 and s["total_open_minor_ncrs"] == 2 and s["total_overdue_ncrs"] == 2
    assert s["legacy_iso2013_count"] == 1
    assert s["bridge_gap_count"] == 2
    assert s["expiring_within_60d_count"] == 2
    fb = s["framework_breakdown"]
    assert fb["iso27001"]["total"] + fb["soc2_type2"]["total"] + fb["dual_iso_soc2"]["total"] == 32
    assert fb["dual_iso_soc2"]["total"] == 1
    assert d["crosswalk_ids"] == CROSSWALK
    pri = [x["priority"] for x in d["prioritized_remediation"]]
    assert pri == list(range(1, len(pri) + 1))


def test_soc2_only_ignores_iso_certificate_checks(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _pg(c, "S-01", **_soc2(iso_standard_edition="2013", cert_expiry_date=_shift(-50), last_surveillance_date=None,
                               next_surveillance_due=None, soa_approved_date=None))
        _pg(c, "S-02", framework_scope="iso27001", soc2_opinion="adverse", soc2_period_end_date=_shift(-400))
    b = _by(_get(TestClient(fastapi_app)))
    assert b["S-01"]["status"] == "pass" and b["S-01"]["finding_codes"] == []
    assert b["S-02"]["status"] == "pass" and b["S-02"]["finding_codes"] == []


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _portfolio(c)
    client = TestClient(fastapi_app)
    d = _get(client, framework_scope="SOC2-Type2")
    assert d["filters"]["framework_scope"] == "soc2_type2"
    assert sorted(x["program_code"] for x in d["programs"]) == ["G-11", "G-12", "G-13", "G-14", "G-15", "G-27", "G-28", "G-32"]
    d = _get(client, framework_scope="dual iso soc2")
    assert [x["program_code"] for x in d["programs"]] == ["G-31"]
    d = _get(client, status="FAIL")
    assert d["filters"]["status"] == "fail"
    assert all(x["status"] == "fail" for x in d["programs"]) and d["summary"]["total_programs"] == 12
    assert {f["program_code"] for f in d["findings"]} == {x["program_code"] for x in d["programs"]}
    d = _get(client, status="warn")
    assert d["summary"]["total_programs"] == 9 and all(x["status"] == "warn" for x in d["programs"])
    d = _get(client, major_ncr_only="1")
    assert d["filters"]["major_ncr_only"] is True
    assert [x["program_code"] for x in d["programs"]] == ["G-09"]
    d = _get(client, major_ncr_only="false")
    assert d["summary"]["total_programs"] == 32
    d = _get(client, bridge_gap_only="true")
    assert d["filters"]["bridge_gap_only"] is True
    assert sorted(x["program_code"] for x in d["programs"]) == ["G-12", "G-13"]
    assert d["summary"]["bridge_gap_count"] == 2
    d = _get(client, bridge_gap_only="0")
    assert d["summary"]["total_programs"] == 32
    d = _get(client, contract_id=801)
    assert d["filters"]["contract_id"] == 801
    assert sorted(x["program_code"] for x in d["programs"]) == ["G-01", "G-02", "G-31"]
    d = _get(client, contract_id=802, status="warn")
    assert [x["program_code"] for x in d["programs"]] == ["G-26"]
    d = _get(client, framework_scope="bogus", status="bogus", contract_id="abc")
    assert d["summary"]["total_programs"] == 32


def test_markdown_executive_brief(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _portfolio(c)
    client = TestClient(fastapi_app)
    for fmt in ("md", "markdown"):
        r = client.get(URL, params={"format": fmt})
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("text/markdown")
        body = r.text
        assert body.startswith("# Executive ISO/IEC 27001:2022 ISMS & SOC 2 Type II")
        for h in ("## Summary", "### Framework Breakdown", "## Programs", "## Findings", "## Prioritized Remediation", "## Crosswalk"):
            assert h in body, h
        assert "G-02" in body and "iso_cert_expired" in body and "soc2_bridge_letter_gap" in body
        for x in CROSSWALK:
            assert x in body, x
        assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "status": "pass", "framework_scope": "dual_iso_soc2"})
    assert "G-31" in r.text and "iso_cert_expired" not in r.text


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1170", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_db(mod, runs=1):
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    c = sqlite3.connect(db)
    c.execute("CREATE TABLE fin_customer_contracts (id INTEGER PRIMARY KEY, name TEXT)")
    c.executemany("INSERT INTO fin_customer_contracts(id, name) VALUES(?, ?)", [(1, "Demo A"), (2, "Demo B")])
    c.commit()
    c.close()
    s = mod.Seeder(db)
    for _ in range(runs):
        mod.seed_1170_iso27001_soc2_isms_demo(s, 1, {})
    s.db.commit()
    s.db.row_factory = sqlite3.Row
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_iso27001_soc2_isms_programs ORDER BY program_code").fetchall()]
    s.db.close()
    return td, rows


def test_demo_seed_six_programs_and_idempotent(monkeypatch):
    _auth(monkeypatch)
    mod = _load_seed()
    main_src = inspect.getsource(mod.main)
    assert "seed_1170_iso27001_soc2_isms_demo(s, org, A)" in main_src
    assert main_src.index("seed_1150_cmmc_sprs_cui_enclave_demo(s, org, A)") < main_src.index("seed_1170_iso27001_soc2_isms_demo(s, org, A)")
    assert list(inspect.signature(mod.seed_1170_iso27001_soc2_isms_demo).parameters) == ["s", "org", "A"]
    assert BANNED not in inspect.getsource(mod.seed_1170_iso27001_soc2_isms_demo).lower()
    td, rows = _seed_demo_db(mod, runs=2)
    with td:
        assert len(rows) == 6
        assert {r["org_id"] for r in rows} == {1}
        assert {r["framework_scope"] for r in rows} == {"iso27001", "soc2_type2", "dual_iso_soc2"}
        assert all(r["contract_id"] in (1, 2) for r in rows)
        for r in rows:
            blob = " ".join(str(x) for x in r.values())
            assert BANNED not in blob.lower()

    with conn() as c:
        _reset(c)
        for row in rows:
            cols = [k for k in row if k != "id"]
            c.execute("INSERT INTO k_iso27001_soc2_isms_programs(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(row[k] for k in cols))
    d = _get(TestClient(fastapi_app))
    s = d["summary"]
    assert (s["pass_count"], s["warn_count"], s["fail_count"]) == (2, 2, 2)
    assert s["legacy_iso2013_count"] == 1 and s["bridge_gap_count"] == 1 and s["expiring_within_60d_count"] == 1
    assert s["total_open_major_ncrs"] == 2


def _added_sources():
    kt = (ROOT / "app/p4/kcontracts.py").read_text()
    kt = kt[kt.index("ISO27001_SOC2_ISMS_SCHEMA = "):]
    seed = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed = seed[seed.index("def seed_1170_iso27001_soc2_isms_demo"):seed.index("def main(argv=None):")]
    spec = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines() if "iso27001-soc2-isms-audit" in l and "/contracts/" in l)
    test = (ROOT / "tests/test_v1170_iso27001_soc2_isms_audit.py").read_text()
    return {"kcontracts": kt, "seed": seed, "apispec": spec, "test": test}


def test_registered_in_apispec_and_sources_scrubbed():
    import re
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert key in apispec.SINGLE_OBJECTS
    assert "iso27001-soc2-isms-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "iso27001-soc2-isms-audit" in (ROOT / "docs/api/README.md").read_text()
    sys.path.insert(0, str(ROOT / "tests"))
    from public_scrub import find_terms
    plural_auth = "AT" + "Os"
    for name, txt in _added_sources().items():
        if name != "test":
            assert BANNED not in txt.lower(), name
        assert find_terms(txt) == [], name
        if name != "test":
            assert not re.search(r"\bRS-\d", txt), name
            assert plural_auth not in txt, name
    mig = (ROOT / "app/p4/kcontracts.py").read_text()
    assert "        c.executescript(ISO27001_SOC2_ISMS_SCHEMA)\n" in mig
