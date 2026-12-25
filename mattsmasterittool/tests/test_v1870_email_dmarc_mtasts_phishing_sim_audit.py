"""Tests for v18.70 Enterprise Email Authentication (CISA BOD 18-01 DMARC p=reject / SPF / DKIM / MTA-STS / DANE) & Phishing-Simulation Click-Rate Governance Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1870_email_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/email-dmarc-mtasts-phishing-sim-audit"
TABLE = "k_email_dmarc_phishing_domains"
BANNED = "c" + "ov"
MARKER = "# ---------------- v18.70 enterprise email authentication"
COLUMNS = (
    "id", "org_id", "domain_code", "domain_name", "domain_owner", "domain_tier", "dmarc_policy", "dmarc_pct",
    "spf_hardfail_enforced", "dkim_2048_rotated", "mtasts_enforcing", "dane_tlsa_enabled",
    "phishing_sim_click_rate_pct", "repeat_clicker_training_pct", "spoofed_lookalike_alerts_open",
    "last_phishing_sim_date", "status", "notes", "created_at", "updated_at",
)
SUMMARY_KEYS = (
    "total_domains", "pass_count", "warn_count", "fail_count", "dmarc_reject_gap_count",
    "spf_dkim_gap_count", "mtasts_gap_count", "dane_gap_count", "phishing_click_breach_count",
    "sim_overdue_count", "spoofed_lookalike_alerts_total", "avg_phishing_click_rate_pct",
    "avg_repeat_clicker_training_pct", "compliance_score_pct", "crosswalk_ids",
)
CROSSWALK = [
    "CISA-BOD-18-01", "NIST-SP-800-177r1", "RFC-7489-DMARC", "RFC-8461-MTA-STS",
    "RFC-7672-DANE-SMTP", "NIST-SP-800-53-AT-2", "NIST-SP-800-53-SC-8",
]
SEED_CODES = ["EML-01", "EML-02", "EML-03", "EML-04", "EML-05", "EML-06"]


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
    kcontracts.ensure_email_dmarc_phishing_domains_table()
    c.execute("DELETE FROM k_email_dmarc_phishing_domains")


def _domain(c, code, name="mail.example.com", **kw):
    row = dict(
        org_id=1, domain_code=code, domain_name=name, domain_owner="Example Mail Owner",
        domain_tier="primary-corporate", dmarc_policy="reject", dmarc_pct=100,
        spf_hardfail_enforced=1, dkim_2048_rotated=1, mtasts_enforcing=1, dane_tlsa_enabled=1,
        phishing_sim_click_rate_pct=2.0, repeat_clicker_training_pct=98.0,
        spoofed_lookalike_alerts_open=0, last_phishing_sim_date=_ago(30), status="active", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_email_dmarc_phishing_domains(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(z for z in d["domains"] if z["domain_code"] == code)


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1870", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows():
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    mod.seed_1870_email_dmarc_phishing_demo(s, 1, {})
    mod.seed_1870_email_dmarc_phishing_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute(
        "SELECT * FROM k_email_dmarc_phishing_domains ORDER BY domain_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_email_dmarc_phishing_domains(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td


def test_schema_created_in_migrate_idempotently_and_static_sql():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(EMAIL_DMARC_PHISHING_DOMAINS_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.EMAIL_DMARC_PHISHING_DOMAINS_SCHEMA)
    scratch.executescript(kcontracts.EMAIL_DMARC_PHISHING_DOMAINS_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_email_dmarc_phishing_domains)").fetchall()]
    scratch.execute("INSERT INTO k_email_dmarc_phishing_domains(org_id, domain_code, domain_name) VALUES(1, 'U-1', 'Unique One')")
    scratch.execute("INSERT INTO k_email_dmarc_phishing_domains(org_id, domain_code, domain_name) VALUES(2, 'U-1', 'Other Org')")
    try:
        scratch.execute("INSERT INTO k_email_dmarc_phishing_domains(org_id, domain_code, domain_name) VALUES(1, 'U-1', 'Unique Two')")
        dup = False
    except sqlite3.IntegrityError:
        dup = True
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    block = src[src.index(MARKER):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block and 'f"ALTER' not in block
    assert "{TABLE" not in block and "{table" not in block


def test_seeded_demo_six_domains_two_fail_two_warn_two_pass(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        assert [r["domain_code"] for r in rows] == SEED_CODES
        assert len(rows) == 6
        assert [r["domain_name"] for r in rows][:2] == ["corp.example.com", "federal-bid.example.org"]
        assert rows[5]["domain_name"] == "parked-brand.example.net"
        main_src = inspect.getsource(mod.main)
        assert "seed_1870_email_dmarc_phishing_demo(s, org, A)" in main_src
        assert main_src.index("seed_1850_db_security_tde_demo(s, org, A)") < main_src.index("seed_1870_email_dmarc_phishing_demo(s, org, A)")
    d = _get(TestClient(fastapi_app))
    m = {x["domain_code"]: x for x in d["domains"]}
    s = d["summary"]
    assert s["total_domains"] == 6
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["EML-01"]["verdict"] == "fail" and m["EML-02"]["verdict"] == "fail"
    assert m["EML-03"]["verdict"] == "warn" and m["EML-04"]["verdict"] == "warn"
    assert m["EML-05"]["verdict"] == "pass" and m["EML-06"]["verdict"] == "pass"
    assert m["EML-01"]["dmarc_reject_gap"] and m["EML-01"]["spf_dkim_gap"] and m["EML-01"]["mtasts_gap"]
    assert m["EML-01"]["spoofed_lookalike_alerts_open"] == 3 and m["EML-01"]["days_since_phishing_sim"] == 200
    assert m["EML-02"]["dmarc_policy"] == "quarantine" and m["EML-02"]["dmarc_pct"] == 50
    assert m["EML-02"]["dmarc_reject_gap"] and m["EML-02"]["spf_dkim_gap"] and not m["EML-02"]["mtasts_gap"]
    assert m["EML-03"]["mtasts_gap"] and not m["EML-03"]["dmarc_reject_gap"]
    assert m["EML-04"]["phishing_click_breach"] and m["EML-04"]["sim_overdue"] and m["EML-04"]["days_since_phishing_sim"] == 120
    assert not m["EML-06"]["sim_overdue"] and m["EML-06"]["days_since_phishing_sim"] == 90
    assert m["EML-06"]["dane_gap"] and m["EML-06"]["verdict"] == "pass"
    assert m["EML-05"]["findings"] == []


def test_summary_kpis_and_crosswalk_ids(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    d = _get(TestClient(fastapi_app))
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["dmarc_reject_gap_count"] == 2
    assert s["spf_dkim_gap_count"] == 2
    assert s["mtasts_gap_count"] == 2
    assert s["dane_gap_count"] == 4
    assert s["phishing_click_breach_count"] == 2
    assert s["sim_overdue_count"] == 2
    assert s["spoofed_lookalike_alerts_total"] == 4
    assert s["avg_phishing_click_rate_pct"] == round((12.5 + 3.2 + 2.1 + 5.6 + 1.4 + 4.0) / 6, 1)
    assert s["avg_repeat_clicker_training_pct"] == round((62.0 + 91.0 + 97.0 + 90.0 + 99.0 + 95.0) / 6, 1)
    assert s["compliance_score_pct"] == 50.0
    assert s["crosswalk_ids"] == CROSSWALK
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()
    assert set(d) >= {"generated_at", "as_of_date", "filters", "summary", "domains", "crosswalk_ids", "calculation_notes"}


def test_query_filters(monkeypatch):
    seen = _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    client = TestClient(fastapi_app)
    d = _get(client, domain_tier="primary-corporate")
    assert [x["domain_code"] for x in d["domains"]] == ["EML-01", "EML-05"]
    assert d["filters"]["domain_tier"] == "primary-corporate"
    d = _get(client, domain_tier="GOV-PROGRAM")
    assert [x["domain_code"] for x in d["domains"]] == ["EML-02", "EML-04"]
    d = _get(client, domain_tier="transactional")
    assert [x["domain_code"] for x in d["domains"]] == ["EML-03"]
    d = _get(client, domain_tier="parked-defensive")
    assert [x["domain_code"] for x in d["domains"]] == ["EML-06"]
    d = _get(client, status="remediation")
    assert [x["domain_code"] for x in d["domains"]] == ["EML-01", "EML-02"]
    d = _get(client, status="active")
    assert [x["domain_code"] for x in d["domains"]] == ["EML-03", "EML-04", "EML-05", "EML-06"]
    d = _get(client, status="archived")
    assert d["domains"] == [] and d["summary"]["total_domains"] == 0
    d = _get(client, dmarc_reject_gap="true")
    assert [x["domain_code"] for x in d["domains"]] == ["EML-01", "EML-02"]
    d = _get(client, dmarc_reject_gap="false")
    assert len(d["domains"]) == 4
    d = _get(client, spf_dkim_gap="true")
    assert [x["domain_code"] for x in d["domains"]] == ["EML-01", "EML-02"]
    d = _get(client, spf_dkim_gap="false")
    assert len(d["domains"]) == 4
    d = _get(client, mtasts_gap="true")
    assert [x["domain_code"] for x in d["domains"]] == ["EML-01", "EML-03"]
    d = _get(client, mtasts_gap="false")
    assert len(d["domains"]) == 4
    d = _get(client, phishing_click_breach="true")
    assert [x["domain_code"] for x in d["domains"]] == ["EML-01", "EML-04"]
    d = _get(client, phishing_click_breach="false")
    assert [x["domain_code"] for x in d["domains"]] == ["EML-02", "EML-03", "EML-05", "EML-06"]
    d = _get(client, domain_tier="bogus", status="bogus", dmarc_reject_gap="maybe")
    assert d["filters"] == {"domain_tier": None, "status": None, "dmarc_reject_gap": None,
                            "spf_dkim_gap": None, "mtasts_gap": None, "phishing_click_breach": None}
    assert d["summary"]["total_domains"] == 6
    assert seen and seen[-1] == "compliance:read"


def test_verdict_rules_boundaries(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _domain(c, "D-OK")
        _domain(c, "D-NONE", dmarc_policy="none")
        _domain(c, "D-QUAR", dmarc_policy="quarantine")
        _domain(c, "D-PCT", dmarc_pct=99)
        _domain(c, "D-SPF", spf_hardfail_enforced=0)
        _domain(c, "D-DKIM", dkim_2048_rotated=0)
        _domain(c, "D-CLICK8", phishing_sim_click_rate_pct=8.0)
        _domain(c, "D-CLICK81", phishing_sim_click_rate_pct=8.1)
        _domain(c, "D-CLICK4", phishing_sim_click_rate_pct=4.0)
        _domain(c, "D-CLICK41", phishing_sim_click_rate_pct=4.1)
        _domain(c, "D-TRAIN79", repeat_clicker_training_pct=79.9)
        _domain(c, "D-TRAIN80", repeat_clicker_training_pct=80.0)
        _domain(c, "D-TRAIN95", repeat_clicker_training_pct=95.0)
        _domain(c, "D-LOOK", spoofed_lookalike_alerts_open=1)
        _domain(c, "D-MTA", mtasts_enforcing=0)
        _domain(c, "D-DANE", dane_tlsa_enabled=0)
        _domain(c, "D-SIM90", last_phishing_sim_date=_ago(90))
        _domain(c, "D-SIM91", last_phishing_sim_date=_ago(91))
        _domain(c, "D-SIM-NONE", last_phishing_sim_date=None)
    d = _get(TestClient(fastapi_app))
    v = {x["domain_code"]: x["verdict"] for x in d["domains"]}
    for code in ("D-OK", "D-CLICK4", "D-TRAIN95", "D-DANE", "D-SIM90"):
        assert v[code] == "pass", code
    for code in ("D-NONE", "D-QUAR", "D-PCT", "D-SPF", "D-DKIM", "D-CLICK81", "D-TRAIN79", "D-LOOK"):
        assert v[code] == "fail", code
    for code in ("D-CLICK8", "D-CLICK41", "D-TRAIN80", "D-MTA", "D-SIM91", "D-SIM-NONE"):
        assert v[code] == "warn", code
    assert _one(d, "D-SIM-NONE")["days_since_phishing_sim"] is None
    assert _one(d, "D-PCT")["dmarc_reject_gap"] is True
    assert _one(d, "D-DKIM")["spf_dkim_gap"] is True
    assert _one(d, "D-CLICK4")["phishing_click_breach"] is False


def test_markdown_report(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "mmit-email-dmarc-mtasts-phishing-sim-audit.md" in r.headers.get("content-disposition", "")
    txt = r.text
    assert txt.startswith("# Enterprise Email Authentication (CISA BOD 18-01 DMARC p=reject")
    assert "Mail domains audited: 6 (pass 2, warn 2, fail 2)" in txt
    for code in SEED_CODES:
        assert code in txt
    assert "## Findings" in txt and "email_dmarc_policy_not_reject" in txt
    for cid in CROSSWALK:
        assert cid in txt


def test_empty_org_zero_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_email_dmarc_phishing_domains_table()
        c.execute("DROP TABLE IF EXISTS k_email_dmarc_phishing_domains")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_domains"] == 0 and s["compliance_score_pct"] == 100.0
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k not in ("compliance_score_pct", "crosswalk_ids"))
    assert d["domains"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_email_dmarc_phishing_domains)").fetchall()}
    assert cols == set(COLUMNS)
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "No findings." in r.text and "Mail domains audited: 0" in r.text


def test_openapi_spec_and_single_objects_registration(monkeypatch):
    _auth(monkeypatch)
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert apispec.PUBLIC[key]["kind"] == "object"
    assert key in apispec.SINGLE_OBJECTS
    assert key in apispec._EXTRA_TREES
    assert "email-dmarc-mtasts-phishing-sim-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "email-dmarc-mtasts-phishing-sim-audit" in (ROOT / "docs/api/README.md").read_text()


def test_new_sources_scrubbed(monkeypatch):
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index(MARKER):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1870_email_dmarc_phishing_demo"):seed_src.index("\ndef main(argv=None):")]
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines()
                         if "contracts/email-dmarc-mtasts-phishing-sim-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = (ROOT / "tests/test_v1870_email_dmarc_mtasts_phishing_sim_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
