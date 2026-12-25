"""Tests for v21.70 Enterprise CISA KEV / BOD 22-01 & Ransomware-Linked CVE Remediation SLA, Compensating-Control & Patch-Exception Auditor."""
import datetime as dt
import importlib.util
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2170_cisa_kev_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/cisa-kev-bod2201-cve-sla-remediation-audit"
TABLE = "k_cisa_kev_remediation_sla"
BANNED = "c" + "ov"
MARKER = "# ---------------- v21.70 enterprise CISA KEV / BOD 22-01"
COLUMNS = (
    "id", "org_id", "kev_code", "cve_id", "vendor_product", "affected_system",
    "internet_facing", "known_ransomware_campaign", "kev_date_added", "bod_due_date",
    "remediation_status", "remediation_verified_date", "scanner_retest_passed",
    "compensating_control_verified", "ciso_exception_signed", "exception_expiry_date",
    "affected_asset_count", "notes", "created_at",
)
SUMMARY_KEYS = (
    "total_kev_items", "critical_findings", "high_findings", "medium_findings", "compliant_items",
    "overdue_open_kev", "ransomware_open_kev", "internet_facing_open_kev",
    "expired_or_unsigned_exceptions", "unverified_remediations", "bod_sla_compliance_pct", "overall_status",
)
FRAMEWORK_REFS = [
    "CISA BOD 22-01 (Reducing Significant Risk of Known Exploited Vulnerabilities)",
    "CISA KEV Catalog",
    "FedRAMP Vulnerability Scanning & 15/30-Day SLA",
    "NIST SP 800-40 Rev. 4 Enterprise Patch Management",
    "OMB M-22-09 / CISA CDM",
]
SEED_CODES = ["KEV-01", "KEV-02", "KEV-03", "KEV-04", "KEV-05", "KEV-06"]
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = (
    "INSERT INTO k_cisa_kev_remediation_sla(" + ", ".join(INSERT_COLS) + ") VALUES("
    + ",".join("?" for _ in INSERT_COLS) + ")"
)


def _auth(monkeypatch, org=1):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": org, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _ago(n):
    return (dt.date.today() - dt.timedelta(days=n)).isoformat()


def _ahead(n):
    return (dt.date.today() + dt.timedelta(days=n)).isoformat()


def _reset(c):
    kcontracts.ensure_cisa_kev_remediation_sla_table()
    c.execute("DELETE FROM k_cisa_kev_remediation_sla")


def _kev(c, code, **kw):
    row = dict(
        org_id=1, kev_code=code, cve_id="CVE-2024-0001", vendor_product="Generic Vendor Product",
        affected_system="generic-host-01", internet_facing=0, known_ransomware_campaign=0,
        kev_date_added=_ago(40), bod_due_date=_ahead(20), remediation_status="patched",
        remediation_verified_date=_ago(5), scanner_retest_passed=1, compensating_control_verified=0,
        ciso_exception_signed=0, exception_expiry_date="", affected_asset_count=1, notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["kev_items"] if p["kev_code"] == code)


def _rules(p):
    return {f["rule_id"] for f in p["findings"]}


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2170_cisa_kev", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows(runs=2):
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    for _ in range(runs):
        mod.seed_2170_cisa_kev_remediation_sla_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_cisa_kev_remediation_sla ORDER BY kev_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            c.execute(INSERT_SQL, tuple(r[k] for k in INSERT_COLS))
    return mod, rows, td


def test_empty_org_baseline(monkeypatch):
    assert TestClient(fastapi_app).get(URL).status_code in (401, 403)
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_cisa_kev_remediation_sla_table()
        c.execute("DROP TABLE IF EXISTS k_cisa_kev_remediation_sla")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_kev_items"] == 0 and s["overall_status"] == "pass"
    assert s["bod_sla_compliance_pct"] == 0.0
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k not in ("overall_status", "bod_sla_compliance_pct"))
    assert d["kev_items"] == [] and d["findings"] == []
    assert d["framework_refs"] == FRAMEWORK_REFS
    with conn() as c:
        cols = tuple(r[1] for r in c.execute("PRAGMA table_info(k_cisa_kev_remediation_sla)").fetchall())
    assert cols == COLUMNS
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\ndef ")]
    assert "ensure_cisa_kev_remediation_sla_table()" in mig
    block = src[src.index(MARKER):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block
    assert "WHERE org_id = ?" in block
    assert "date.today()" in block and "utcnow" not in block


def test_patched_verified_compliant_kev(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _kev(c, "OK-PATCH", bod_due_date=_ago(10), remediation_verified_date=_ago(12))
        _kev(c, "OK-MIT", remediation_status="mitigated", compensating_control_verified=1, scanner_retest_passed=0,
             remediation_verified_date="")
    d = _get(TestClient(fastapi_app))
    s = d["summary"]
    assert s["total_kev_items"] == 2 and s["compliant_items"] == 2
    assert s["critical_findings"] == 0 and s["high_findings"] == 0 and s["medium_findings"] == 0
    assert s["overall_status"] == "pass" and d["findings"] == []
    assert s["bod_sla_compliance_pct"] == 100.0
    for code in ("OK-PATCH", "OK-MIT"):
        p = _one(d, code)
        assert p["status"] == "pass" and p["severity"] == "none" and p["findings"] == []
        assert p["sla_met"] is True and p["days_past_due"] == 0 or code == "OK-PATCH"
    assert _one(d, "OK-PATCH")["days_past_due"] == 10


def test_overdue_open_kev_critical_finding(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _kev(c, "LATE", remediation_status="open", bod_due_date=_ago(3), remediation_verified_date="",
             scanner_retest_passed=0)
    d = _get(TestClient(fastapi_app))
    p = _one(d, "LATE")
    assert p["status"] == "fail" and p["severity"] == "critical"
    assert "KEV-CRIT-OPEN" in _rules(p)
    assert p["days_past_due"] == 3 and p["overdue"] is True and p["sla_met"] is False
    s = d["summary"]
    assert s["overdue_open_kev"] == 1 and s["critical_findings"] == 1 and s["overall_status"] == "fail"
    assert s["bod_sla_compliance_pct"] == 0.0


def test_ransomware_internet_facing_open_kev_critical(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _kev(c, "RANSOM", remediation_status="open", known_ransomware_campaign=1, internet_facing=0,
             bod_due_date=_ahead(30), remediation_verified_date="", scanner_retest_passed=0)
        _kev(c, "EDGE", remediation_status="open", internet_facing=1, bod_due_date=_ahead(30),
             remediation_verified_date="", scanner_retest_passed=0)
    d = _get(TestClient(fastapi_app))
    for code in ("RANSOM", "EDGE"):
        p = _one(d, code)
        assert p["status"] == "fail" and p["severity"] == "critical"
        assert "KEV-CRIT-OPEN" in _rules(p)
        assert p["days_past_due"] == 0
    s = d["summary"]
    assert s["ransomware_open_kev"] == 1 and s["internet_facing_open_kev"] == 1
    assert s["overdue_open_kev"] == 0 and s["critical_findings"] == 2 and s["overall_status"] == "fail"


def test_expired_or_unsigned_risk_acceptance_critical(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _kev(c, "UNSIGNED", remediation_status="risk_accepted", ciso_exception_signed=0,
             exception_expiry_date=_ahead(60), scanner_retest_passed=0)
        _kev(c, "EXPIRED", remediation_status="risk_accepted", ciso_exception_signed=1,
             exception_expiry_date=_ago(1), scanner_retest_passed=0)
        _kev(c, "NOEXPIRY", remediation_status="risk_accepted", ciso_exception_signed=1,
             exception_expiry_date="", scanner_retest_passed=0)
        _kev(c, "SIGNED-OK", remediation_status="risk_accepted", ciso_exception_signed=1,
             exception_expiry_date=_ahead(60), scanner_retest_passed=0)
    d = _get(TestClient(fastapi_app))
    for code in ("UNSIGNED", "EXPIRED", "NOEXPIRY"):
        p = _one(d, code)
        assert p["status"] == "fail" and p["severity"] == "critical", code
        assert "KEV-CRIT-EXCEPTION" in _rules(p)
        assert p["sla_met"] is False
    ok = _one(d, "SIGNED-OK")
    assert ok["status"] == "pass" and ok["sla_met"] is True
    s = d["summary"]
    assert s["expired_or_unsigned_exceptions"] == 3 and s["compliant_items"] == 1
    assert s["overall_status"] == "fail"


def test_mitigated_unverified_and_patched_no_retest_high(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _kev(c, "MIT-UNVER", remediation_status="mitigated", compensating_control_verified=0,
             scanner_retest_passed=0, remediation_verified_date="")
        _kev(c, "PATCH-NORETEST", remediation_status="patched", scanner_retest_passed=0,
             remediation_verified_date=_ago(2))
        _kev(c, "RA-EXPOSED", remediation_status="risk_accepted", ciso_exception_signed=1,
             exception_expiry_date=_ahead(90), known_ransomware_campaign=1, internet_facing=1,
             scanner_retest_passed=0)
    d = _get(TestClient(fastapi_app))
    m = _one(d, "MIT-UNVER")
    assert m["severity"] == "high" and m["status"] == "warn"
    assert "KEV-HIGH-COMPENSATING-UNVERIFIED" in _rules(m)
    p = _one(d, "PATCH-NORETEST")
    assert p["severity"] == "high" and p["status"] == "warn"
    assert "KEV-HIGH-SCANNER-RETEST" in _rules(p)
    ra = _one(d, "RA-EXPOSED")
    assert ra["severity"] == "high" and "KEV-HIGH-RANSOM-INTERNET-EXCEPTION" in _rules(ra)
    assert "KEV-CRIT-EXCEPTION" not in _rules(ra)
    s = d["summary"]
    assert s["high_findings"] == 3 and s["critical_findings"] == 0
    assert s["unverified_remediations"] == 2 and s["overall_status"] == "warn"


def test_upcoming_bod_deadline_medium_warning(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _kev(c, "SOON", remediation_status="open", bod_due_date=_ahead(5), remediation_verified_date="",
             scanner_retest_passed=0)
        _kev(c, "DUE-TODAY", remediation_status="open", bod_due_date=dt.date.today().isoformat(),
             remediation_verified_date="", scanner_retest_passed=0)
        _kev(c, "FAR", remediation_status="open", bod_due_date=_ahead(8), remediation_verified_date="",
             scanner_retest_passed=0)
        _kev(c, "PATCH-NODATE", remediation_status="patched", scanner_retest_passed=1, remediation_verified_date="")
        _kev(c, "RA-EXPIRING", remediation_status="risk_accepted", ciso_exception_signed=1,
             exception_expiry_date=_ahead(14), scanner_retest_passed=0)
    d = _get(TestClient(fastapi_app))
    for code, rule in (("SOON", "KEV-MED-DUE-SOON"), ("DUE-TODAY", "KEV-MED-DUE-SOON"),
                       ("PATCH-NODATE", "KEV-MED-VERIFIED-DATE-MISSING"), ("RA-EXPIRING", "KEV-MED-EXCEPTION-EXPIRING")):
        p = _one(d, code)
        assert p["severity"] == "medium" and p["status"] == "warn", code
        assert rule in _rules(p)
    assert _one(d, "SOON")["days_until_due"] == 5
    far = _one(d, "FAR")
    assert far["status"] == "pass" and far["findings"] == []
    s = d["summary"]
    assert s["medium_findings"] == 4 and s["critical_findings"] == 0 and s["high_findings"] == 0
    assert s["overall_status"] == "warn"


def test_strict_org_id_multi_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _kev(c, "ORG1")
        _kev(c, "ORG2-A", org_id=2, remediation_status="open", bod_due_date=_ago(4), scanner_retest_passed=0)
        _kev(c, "ORG2-B", org_id=2, remediation_status="mitigated", compensating_control_verified=0)
    _auth(monkeypatch, org=1)
    d1 = _get(TestClient(fastapi_app))
    assert [p["kev_code"] for p in d1["kev_items"]] == ["ORG1"]
    assert d1["summary"]["overall_status"] == "pass" and d1["org_id"] == 1
    _auth(monkeypatch, org=2)
    d2 = _get(TestClient(fastapi_app))
    assert [p["kev_code"] for p in d2["kev_items"]] == ["ORG2-A", "ORG2-B"]
    assert all(p["org_id"] == 2 for p in d2["kev_items"])
    assert all(f["kev_code"].startswith("ORG2") for f in d2["findings"])
    assert d2["summary"]["overall_status"] == "fail"
    _auth(monkeypatch, org=3)
    d3 = _get(TestClient(fastapi_app))
    assert d3["kev_items"] == [] and d3["summary"]["total_kev_items"] == 0
    assert kcontracts.build_cisa_kev_bod2201_cve_sla_remediation_audit(org_id=None)["kev_items"] == []
    assert kcontracts.build_cisa_kev_bod2201_cve_sla_remediation_audit(org_id="2")["summary"]["total_kev_items"] == 2


def test_demo_seeder_idempotent_and_findings_mix(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows(runs=2)
    try:
        assert [r["kev_code"] for r in rows] == SEED_CODES
        main_src = (ROOT / "scripts/seed_full_demo.py").read_text()
        assert "seed_2170_cisa_kev_remediation_sla_demo(s, org, A)" in main_src
    finally:
        td.cleanup()
    d = _get(TestClient(fastapi_app))
    assert _one(d, "KEV-01")["status"] == "pass"
    assert _one(d, "KEV-02")["status"] == "pass"
    k3 = _one(d, "KEV-03")
    assert k3["status"] == "fail" and "KEV-CRIT-OPEN" in _rules(k3)
    assert k3["internet_facing"] == 1 and k3["known_ransomware_campaign"] == 1 and k3["days_past_due"] == 19
    k4 = _one(d, "KEV-04")
    assert k4["status"] == "fail" and "KEV-CRIT-EXCEPTION" in _rules(k4)
    k5 = _one(d, "KEV-05")
    assert k5["severity"] == "high" and _rules(k5) == {"KEV-HIGH-SCANNER-RETEST"}
    k6 = _one(d, "KEV-06")
    assert k6["severity"] == "medium" and _rules(k6) == {"KEV-MED-DUE-SOON"}
    assert k6["days_until_due"] == 5
    s = d["summary"]
    assert s["total_kev_items"] == 6 and s["compliant_items"] == 2
    assert s["critical_findings"] == 2 and s["high_findings"] == 1 and s["medium_findings"] == 1
    assert s["overdue_open_kev"] == 1 and s["ransomware_open_kev"] == 1 and s["internet_facing_open_kev"] == 1
    assert s["expired_or_unsigned_exceptions"] == 1 and s["unverified_remediations"] == 1
    assert s["overall_status"] == "fail"
    for f in d["findings"]:
        assert set(f) == {"kev_code", "cve_id", "rule_id", "severity", "message", "directive_ref"}
        assert f["directive_ref"] in FRAMEWORK_REFS


def test_apispec_and_openapi_registration(monkeypatch):
    _auth(monkeypatch)
    d = _get(TestClient(fastapi_app))
    assert d["framework_refs"] == FRAMEWORK_REFS
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert apispec.PUBLIC[key]["kind"] == "object"
    assert key in apispec.SINGLE_OBJECTS
    assert key in apispec._EXTRA_TREES
    spec_src = (ROOT / "app/p4/apispec.py").read_text()
    assert spec_src.count("SINGLE_OBJECTS = ") == 1
    assert "cisa-kev-bod2201-cve-sla-remediation-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "cisa-kev-bod2201-cve-sla-remediation-audit" in (ROOT / "docs/api/README.md").read_text()
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index(MARKER):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_2170_cisa_kev_remediation_sla_demo"):seed_src.index("\ndef main(argv=None):")]
    spec_lines = "\n".join(l for l in spec_src.splitlines()
                            if "contracts/cisa-kev-bod2201-cve-sla-remediation-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = Path(__file__).read_text()
    for blob in (txt, seed_src, spec_lines, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
