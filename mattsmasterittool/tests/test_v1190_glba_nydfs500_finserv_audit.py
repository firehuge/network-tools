"""Tests for v11.90 GLBA Safeguards Rule (16 CFR Part 314) and NYDFS 23 NYCRR Part 500 Financial Services Cybersecurity Auditor."""
import datetime as dt
import importlib.util
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1190_glba_nydfs_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/glba-nydfs500-finserv-audit"
TABLE = "k_glba_nydfs500_programs"
BANNED = "c" + "ov"
COLUMNS = (
    "id", "org_id", "contract_id", "program_code", "entity_name", "entity_tier", "regime_scope",
    "qualified_individual_named", "last_board_report_date", "ciso_annual_cert_date", "ciso_cert_status",
    "mfa_enforced_pct", "npi_encrypted_at_rest_transit", "last_pentest_date", "last_vuln_scan_date",
    "edr_siem_active", "pam_vault_active", "incident_notify_sla_hours", "extortion_notify_sla_hours",
    "third_party_vendor_review_date", "open_audit_gaps", "program_owner", "notes", "created_at", "updated_at",
)
SUMMARY_KEYS = (
    "total_programs", "pass_count", "warn_count", "fail_count", "avg_score", "class_a_count",
    "cert_overdue_count", "mfa_gap_count", "sla_breach_count", "total_open_gaps", "regime_breakdown",
)
CROSSWALK = ["GLBA 16 CFR Part 314", "NYDFS 23 NYCRR Part 500", "NIST CSF 2.0", "NIST SP 800-53 Rev 5", "FFIEC CAT"]
SEED_NAMES = [
    "Beacon Commercial Lending", "Harbor Institutional Custody", "Redwood Wealth Advisory",
    "Granite Consumer Payments", "Meridian Auto Finance", "Keystone Insurance Holdings",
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
    kcontracts.ensure_glba_nydfs500_table()
    c.execute("DELETE FROM k_glba_nydfs500_programs")


def _prog(c, code, name="Generic Financial Program", **kw):
    row = dict(
        org_id=1, contract_id=None, program_code=code, entity_name=name,
        entity_tier="nydfs_standard", regime_scope="nydfs500",
        qualified_individual_named=1, last_board_report_date=_shift(-100),
        ciso_annual_cert_date=_shift(-100), ciso_cert_status="compliant",
        mfa_enforced_pct=100.0, npi_encrypted_at_rest_transit=1,
        last_pentest_date=_shift(-90), last_vuln_scan_date=_shift(-40),
        edr_siem_active=1, pam_vault_active=1,
        incident_notify_sla_hours=72, extortion_notify_sla_hours=24,
        third_party_vendor_review_date=_shift(-80), open_audit_gaps=0,
        program_owner="Example Owner", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_glba_nydfs500_programs(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _seed_portfolio(c):
    _reset(c)
    _prog(c, "G-01")
    _prog(c, "G-02", qualified_individual_named=0)
    _prog(c, "G-03", last_board_report_date=None)
    _prog(c, "G-04", last_board_report_date=_shift(-366))
    _prog(c, "G-05", last_board_report_date=_shift(-365))
    _prog(c, "G-06", last_board_report_date=_shift(-301))
    _prog(c, "G-07", last_board_report_date=_shift(-300))
    _prog(c, "G-08", ciso_cert_status="ack_noncompliance")
    _prog(c, "G-09", ciso_cert_status="overdue")
    _prog(c, "G-10", ciso_annual_cert_date=None)
    _prog(c, "G-11", ciso_annual_cert_date=_shift(-366))
    _prog(c, "G-12", ciso_annual_cert_date=_shift(-301))
    _prog(c, "G-13", ciso_annual_cert_date=_shift(-300))
    _prog(c, "G-14", regime_scope="glba", entity_tier="glba_nonbank_fi", ciso_annual_cert_date=None,
          ciso_cert_status="overdue", incident_notify_sla_hours=720, extortion_notify_sla_hours=720)
    _prog(c, "G-15", mfa_enforced_pct=99.5)
    _prog(c, "G-16", npi_encrypted_at_rest_transit=0)
    _prog(c, "G-17", last_pentest_date=None)
    _prog(c, "G-18", last_pentest_date=_shift(-366))
    _prog(c, "G-19", last_pentest_date=_shift(-301))
    _prog(c, "G-20", last_pentest_date=_shift(-300))
    _prog(c, "G-21", last_vuln_scan_date=None)
    _prog(c, "G-22", last_vuln_scan_date=_shift(-181))
    _prog(c, "G-23", last_vuln_scan_date=_shift(-180))
    _prog(c, "G-24", last_vuln_scan_date=_shift(-151))
    _prog(c, "G-25", last_vuln_scan_date=_shift(-150))
    _prog(c, "G-26", entity_tier="nydfs_class_a", regime_scope="dual_glba_nydfs", edr_siem_active=0)
    _prog(c, "G-27", entity_tier="nydfs_class_a", regime_scope="dual_glba_nydfs", pam_vault_active=0)
    _prog(c, "G-28", entity_tier="nydfs_class_a", regime_scope="dual_glba_nydfs")
    _prog(c, "G-29", edr_siem_active=0, pam_vault_active=0)
    _prog(c, "G-30", incident_notify_sla_hours=73)
    _prog(c, "G-31", extortion_notify_sla_hours=25)
    _prog(c, "G-32", incident_notify_sla_hours=72, extortion_notify_sla_hours=24)
    _prog(c, "G-33", third_party_vendor_review_date=None)
    _prog(c, "G-34", third_party_vendor_review_date=_shift(-366))
    _prog(c, "G-35", third_party_vendor_review_date=_shift(-365))
    _prog(c, "G-36", open_audit_gaps=3)
    _prog(c, "G-37", contract_id=91190, regime_scope="dual_glba_nydfs", entity_tier="dual_glba_nydfs")
    _prog(c, "G-38", contract_id=91191, qualified_individual_named=0, mfa_enforced_pct=50.0,
          npi_encrypted_at_rest_transit=0, last_pentest_date=None, last_vuln_scan_date=None,
          last_board_report_date=None)


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _codes(d, code):
    x = next(p for p in d["programs"] if p["program_code"] == code)
    return {f["code"]: f["severity"] for f in x["findings"]}


def test_migration_creates_table_and_schema_is_static():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(GLBA_NYDFS_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.GLBA_NYDFS_SCHEMA)
    scratch.executescript(kcontracts.GLBA_NYDFS_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_glba_nydfs500_programs)").fetchall()]
    scratch.close()
    assert cols == list(COLUMNS)
    block = src[src.index("GLBA_NYDFS_SCHEMA = "):]
    assert "f\"SELECT" not in block and "f\"INSERT" not in block and "f\"CREATE" not in block


def test_empty_org(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_glba_nydfs500_programs")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_programs"] == 0 and s["avg_score"] == 100.0
    assert s["pass_count"] == s["warn_count"] == s["fail_count"] == 0
    assert s["class_a_count"] == s["cert_overdue_count"] == s["mfa_gap_count"] == s["sla_breach_count"] == 0
    assert s["total_open_gaps"] == 0
    assert d["programs"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_glba_nydfs500_programs)").fetchall()}
    assert cols == set(COLUMNS)


def test_scoring_fail_warn_pass(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    d = _get(TestClient(fastapi_app))
    m = {x["program_code"]: x for x in d["programs"]}
    assert d["summary"]["total_programs"] == len(m) == 38
    assert m["G-01"]["status"] == "pass" and m["G-01"]["score"] == 100 and m["G-01"]["findings"] == []
    assert _codes(d, "G-02") == {"qualified_individual_not_named": "fail"}
    assert _codes(d, "G-03") == {"board_report_overdue": "fail"} and m["G-03"]["days_since_board_report"] is None
    assert _codes(d, "G-04") == {"board_report_overdue": "fail"} and m["G-04"]["days_since_board_report"] == 366
    assert _codes(d, "G-05") == {"board_report_due_soon": "warn"}
    assert _codes(d, "G-06") == {"board_report_due_soon": "warn"}
    assert _codes(d, "G-07") == {}
    assert _codes(d, "G-08") == {"ciso_certification_noncompliant": "fail"}
    assert _codes(d, "G-09") == {"ciso_certification_noncompliant": "fail"}
    assert _codes(d, "G-10") == {"ciso_annual_certification_overdue": "fail"}
    assert _codes(d, "G-11") == {"ciso_annual_certification_overdue": "fail"} and m["G-11"]["days_since_ciso_cert"] == 366
    assert _codes(d, "G-12") == {"ciso_annual_certification_due_soon": "warn"}
    assert _codes(d, "G-13") == {}
    # GLBA-only program: NYDFS certification and NYDFS notification SLA checks do not apply
    assert _codes(d, "G-14") == {} and m["G-14"]["nydfs_in_scope"] is False
    assert _codes(d, "G-15") == {"mfa_not_universal": "fail"}
    assert _codes(d, "G-16") == {"npi_encryption_gap": "fail"}
    assert _codes(d, "G-17") == {"pentest_overdue": "fail"}
    assert _codes(d, "G-18") == {"pentest_overdue": "fail"} and m["G-18"]["days_since_pentest"] == 366
    assert _codes(d, "G-19") == {"pentest_due_soon": "warn"}
    assert _codes(d, "G-20") == {}
    assert _codes(d, "G-21") == {"vuln_scan_overdue": "fail"}
    assert _codes(d, "G-22") == {"vuln_scan_overdue": "fail"} and m["G-22"]["days_since_vuln_scan"] == 181
    assert _codes(d, "G-23") == {"vuln_scan_due_soon": "warn"}
    assert _codes(d, "G-24") == {"vuln_scan_due_soon": "warn"}
    assert _codes(d, "G-25") == {}
    # NYDFS Class A enhanced controls
    assert _codes(d, "G-26") == {"class_a_edr_siem_inactive": "fail"}
    assert _codes(d, "G-27") == {"class_a_pam_vault_inactive": "fail"}
    assert _codes(d, "G-28") == {} and m["G-28"]["class_a"] is True
    assert _codes(d, "G-29") == {}
    # 72-hour incident and 24-hour extortion notification SLAs
    assert _codes(d, "G-30") == {"incident_notify_sla_breach": "fail"} and m["G-30"]["sla_breach"] is True
    assert _codes(d, "G-31") == {"extortion_notify_sla_breach": "fail"}
    assert _codes(d, "G-32") == {}
    assert _codes(d, "G-33") == {"third_party_review_stale": "warn"}
    assert _codes(d, "G-34") == {"third_party_review_stale": "warn"}
    assert _codes(d, "G-35") == {}
    assert _codes(d, "G-36") == {"open_audit_gaps": "warn"}
    assert _codes(d, "G-37") == {}
    assert len(_codes(d, "G-38")) == 6
    for code in ("G-02", "G-04", "G-08", "G-15", "G-16", "G-22", "G-26", "G-30", "G-31"):
        assert m[code]["status"] == "fail" and m[code]["score"] == 75, code
    for code in ("G-05", "G-06", "G-12", "G-19", "G-23", "G-33", "G-36"):
        assert m[code]["status"] == "warn" and m[code]["score"] == 92, code
    assert m["G-38"]["status"] == "fail" and m["G-38"]["score"] == 0
    for x in d["programs"]:
        exp = max(0, 100 - 25 * x["fail_findings"] - 8 * x["warn_findings"])
        assert x["score"] == exp, x["program_code"]
        assert x["status"] == ("fail" if x["fail_findings"] else "warn" if x["warn_findings"] else "pass")
    s = d["summary"]
    assert s["pass_count"] + s["warn_count"] + s["fail_count"] == 38
    assert s["fail_count"] == sum(1 for x in d["programs"] if x["status"] == "fail")
    assert s["avg_score"] == round(sum(x["score"] for x in d["programs"]) / 38, 1)
    assert s["class_a_count"] == 3
    assert s["cert_overdue_count"] == 4
    assert s["mfa_gap_count"] == 2
    assert s["sla_breach_count"] == 2
    assert s["total_open_gaps"] == 3
    assert sum(s["regime_breakdown"].values()) == 38
    assert d["crosswalk_ids"] == CROSSWALK


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    client = TestClient(fastapi_app)
    d = _get(client, regime_scope="GLBA")
    assert d["filters"]["regime_scope"] == "glba"
    assert [x["program_code"] for x in d["programs"]] == ["G-14"]
    d = _get(client, regime_scope="dual-glba-nydfs")
    assert sorted(x["program_code"] for x in d["programs"]) == ["G-26", "G-27", "G-28", "G-37"]
    d = _get(client, entity_tier="nydfs-class-a")
    assert d["filters"]["entity_tier"] == "nydfs_class_a"
    assert sorted(x["program_code"] for x in d["programs"]) == ["G-26", "G-27", "G-28"]
    d = _get(client, entity_tier="dual_glba_nydfs")
    assert [x["program_code"] for x in d["programs"]] == ["G-37"]
    d = _get(client, status="WARN")
    assert d["filters"]["status"] == "warn" and d["programs"]
    assert all(x["status"] == "warn" for x in d["programs"])
    assert d["summary"]["warn_count"] == d["summary"]["total_programs"]
    d = _get(client, status="fail")
    assert d["summary"]["fail_count"] == d["summary"]["total_programs"] > 0
    d = _get(client, status="pass")
    assert d["programs"] and all(x["status"] == "pass" for x in d["programs"])
    d = _get(client, class_a_only="1")
    assert d["filters"]["class_a_only"] is True
    assert sorted(x["program_code"] for x in d["programs"]) == ["G-26", "G-27", "G-28"]
    d = _get(client, class_a_only="false")
    assert d["summary"]["total_programs"] == 38
    d = _get(client, cert_overdue_only="true")
    assert d["filters"]["cert_overdue_only"] is True
    assert sorted(x["program_code"] for x in d["programs"]) == ["G-08", "G-09", "G-10", "G-11"]
    d = _get(client, contract_id=91190)
    assert d["filters"]["contract_id"] == 91190
    assert [x["program_code"] for x in d["programs"]] == ["G-37"]
    d = _get(client, regime_scope="bogus", entity_tier="bogus", status="bogus", contract_id="abc")
    assert d["summary"]["total_programs"] == 38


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
        assert body.startswith("# Executive GLBA Safeguards Rule")
        for h in ("## Summary", "## Programs", "## Findings", "## Crosswalk"):
            assert h in body
        assert "G-02" in body and "qualified_individual_not_named" in body
        for cid in CROSSWALK:
            assert cid in body
        assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "status": "pass"})
    assert "qualified_individual_not_named" not in r.text and "G-01" in r.text


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1190", ROOT / "scripts" / "seed_full_demo.py")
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
    mod.seed_1190_glba_nydfs500_finserv_demo(s, 1, {})
    mod.seed_1190_glba_nydfs500_finserv_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_glba_nydfs500_programs ORDER BY program_code").fetchall()]
    assert len(rows) == 6
    assert sorted(r["entity_name"] for r in rows) == sorted(SEED_NAMES)
    assert {r["regime_scope"] for r in rows} <= set(kcontracts.GLBA_NYDFS_REGIMES)
    assert {r["entity_tier"] for r in rows} <= set(kcontracts.GLBA_NYDFS_TIERS)
    assert all(r["contract_id"] in (1, 2) for r in rows)
    assert not any(str(r["program_code"]).startswith("RS-") for r in rows)
    with conn() as app_c:
        _reset(app_c)
        cols = [k for k in rows[0] if k != "id"]
        for r in rows:
            app_c.execute("INSERT INTO k_glba_nydfs500_programs(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                          tuple(r[k] for k in cols))
    d = _get(TestClient(fastapi_app))
    st = d["summary"]
    assert st["total_programs"] == 6
    assert (st["fail_count"], st["warn_count"], st["pass_count"]) == (2, 2, 2)
    by_name = {x["entity_name"]: x["status"] for x in d["programs"]}
    assert by_name["Beacon Commercial Lending"] == "fail"
    assert by_name["Harbor Institutional Custody"] == "fail"
    assert by_name["Redwood Wealth Advisory"] == "warn"
    assert by_name["Granite Consumer Payments"] == "warn"
    assert by_name["Meridian Auto Finance"] == "pass"
    assert by_name["Keystone Insurance Holdings"] == "pass"
    main_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    main_src = main_src[main_src.index("def main(argv=None):"):]
    assert "seed_1190_glba_nydfs500_finserv_demo(s, org, A)" in main_src
    assert main_src.index("seed_1150_cmmc_sprs_cui_enclave_demo(s, org, A)") < main_src.index("seed_1190_glba_nydfs500_finserv_demo(s, org, A)")
    td.cleanup()


def test_registered_in_apispec_and_sources_scrubbed():
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert key in apispec.SINGLE_OBJECTS
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index("GLBA_NYDFS_SCHEMA = "):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1190_glba_nydfs500_finserv_demo"):seed_src.index("def main(argv=None):")]
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines() if "glba-nydfs" in l or "GlbaNydfs" in l)
    test_src = (ROOT / "tests/test_v1190_glba_nydfs500_finserv_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
    assert "glba-nydfs500-finserv-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "glba-nydfs500-finserv-audit" in (ROOT / "docs/api/README.md").read_text()
