"""Tests for v19.00 Enterprise Non-Human Identity (NHI) Secrets Vault Management, Dynamic Short-TTL Credentials, Secret Hygiene & Ownership, Git Pre-Commit Secret Scanning & Vault Audit Streaming Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1900_nhi_vault_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/nhi-secrets-vault-scanning-audit"
TABLE = "k_nhi_secret_vault_domains"
BANNED = "c" + "ov"
MARKER = "# ---------------- v19.00 enterprise non-human identity (NHI)"
COLUMNS = (
    "id", "org_id", "domain_code", "domain_name", "environment_tier", "status",
    "total_nhi_identities", "vault_managed_pct", "dynamic_short_ttl_pct", "static_secrets_over_90d",
    "orphan_unowned_nhi_count", "overprivileged_wildcard_nhi_count", "git_precommit_secret_scan_enabled",
    "open_leaked_secret_alerts", "vault_audit_siem_stream_enabled", "auto_rotation_enabled",
    "last_attestation_date", "notes",
)
SUMMARY_KEYS = (
    "total_domains", "total_nhi_identities", "pass_count", "warn_count", "fail_count",
    "vault_ttl_gap_count", "hygiene_ownership_gap_count", "leak_scan_gap_count", "audit_rotation_gap_count",
    "total_static_secrets_over_90d", "total_orphan_nhi", "total_open_leaked_secret_alerts",
    "weighted_vault_managed_pct", "weighted_dynamic_ttl_pct", "overall_readiness_status",
)
CROSSWALK = [
    "NIST-SP-800-53-IA-2", "NIST-SP-800-53-IA-5", "NIST-SP-800-53-SC-12", "NIST-SP-800-53-AU-2", "NIST-SP-800-53-AC-6",
    "NIST-SP-800-171-IA.L2-3.5.10", "CMMC-L2-IA.L2-3.5.10", "NIST-SP-800-171-AC.L2-3.1.5", "CMMC-L2-AC.L2-3.1.5",
    "OWASP-NHI-Top-10-NHI1", "OWASP-NHI-Top-10-NHI2", "OWASP-NHI-Top-10-NHI3", "OWASP-NHI-Top-10-NHI4",
    "OWASP-NHI-Top-10-NHI5", "OWASP-NHI-Top-10-NHI6", "OWASP-NHI-Top-10-NHI7", "OWASP-NHI-Top-10-NHI8",
    "OWASP-NHI-Top-10-NHI9", "OWASP-NHI-Top-10-NHI10",
    "SOC2-CC6.1", "SOC2-CC6.2", "SOC2-CC6.6", "ISO-27001-A.5.17", "ISO-27001-A.8.24",
    "CIS-Controls-v8-Control-5", "CIS-Controls-v8-Control-6", "CIS-Controls-v8-Control-16",
]
SEED_CODES = ["NHI-01", "NHI-02", "NHI-03", "NHI-04", "NHI-05", "NHI-06"]
SEED_NHI = {"NHI-01": 420, "NHI-02": 180, "NHI-03": 260, "NHI-04": 140, "NHI-05": 310, "NHI-06": 90}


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
    kcontracts.ensure_nhi_secret_vault_domains_table()
    c.execute("DELETE FROM k_nhi_secret_vault_domains")


def _domain(c, code, name="Generic NHI Domain", **kw):
    row = dict(
        org_id=1, domain_code=code, domain_name=name, environment_tier="production", status="active",
        total_nhi_identities=100, vault_managed_pct=99.0, dynamic_short_ttl_pct=95.0, static_secrets_over_90d=0,
        orphan_unowned_nhi_count=0, overprivileged_wildcard_nhi_count=0, git_precommit_secret_scan_enabled=1,
        open_leaked_secret_alerts=0, vault_audit_siem_stream_enabled=1, auto_rotation_enabled=1,
        last_attestation_date=_ago(30), notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_nhi_secret_vault_domains(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(z for z in d["domains"] if z["domain_code"] == code)


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1900", ROOT / "scripts" / "seed_full_demo.py")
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
        mod.seed_1900_nhi_secrets_vault_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute(
        "SELECT * FROM k_nhi_secret_vault_domains ORDER BY domain_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_nhi_secret_vault_domains(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td


def test_auth_scope_schema_in_migrate_and_static_sql(monkeypatch):
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403), r.status_code
    seen = _auth(monkeypatch)
    _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(NHI_SECRET_VAULT_DOMAINS_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.NHI_SECRET_VAULT_DOMAINS_SCHEMA)
    scratch.executescript(kcontracts.NHI_SECRET_VAULT_DOMAINS_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_nhi_secret_vault_domains)").fetchall()]
    scratch.execute("INSERT INTO k_nhi_secret_vault_domains(org_id, domain_code, domain_name) VALUES(1, 'U-1', 'Unique One')")
    scratch.execute("INSERT INTO k_nhi_secret_vault_domains(org_id, domain_code, domain_name) VALUES(2, 'U-1', 'Other Org')")
    try:
        scratch.execute("INSERT INTO k_nhi_secret_vault_domains(org_id, domain_code, domain_name) VALUES(1, 'U-1', 'Unique Two')")
        dup = False
    except sqlite3.IntegrityError:
        dup = True
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    block = src[src.index(MARKER):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block and 'f"ALTER' not in block
    assert "{TABLE" not in block and "{table" not in block
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert apispec.PUBLIC[key]["kind"] == "object"
    assert key in apispec.SINGLE_OBJECTS
    assert key in apispec._EXTRA_TREES
    spec_src = (ROOT / "app/p4/apispec.py").read_text()
    assert sum(1 for l in spec_src.splitlines() if l.startswith("SINGLE_OBJECTS")) == 1
    assert "nhi-secrets-vault-scanning-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "nhi-secrets-vault-scanning-audit" in (ROOT / "docs/api/README.md").read_text()


def test_empty_org_zero_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_nhi_secret_vault_domains_table()
        c.execute("DROP TABLE IF EXISTS k_nhi_secret_vault_domains")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_domains"] == 0 and s["overall_readiness_status"] == "pass"
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k != "overall_readiness_status")
    assert d["domains"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_nhi_secret_vault_domains)").fetchall()}
    assert cols == set(COLUMNS)
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "No findings." in r.text and "NHI secret vault domains audited: 0" in r.text


def test_seeded_demo_summary_weighted_pct_and_verdicts(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        assert [r["domain_code"] for r in rows] == SEED_CODES
        assert {r["environment_tier"] for r in rows} == {"production", "cui_govcloud", "cicd_pipeline", "staging_dev"}
    d = _get(TestClient(fastapi_app))
    m = {x["domain_code"]: x for x in d["domains"]}
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_domains"] == 6
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["NHI-01"]["verdict"] == "fail" and m["NHI-02"]["verdict"] == "fail"
    assert m["NHI-03"]["verdict"] == "warn" and m["NHI-04"]["verdict"] == "warn"
    assert m["NHI-05"]["verdict"] == "pass" and m["NHI-06"]["verdict"] == "pass"
    assert m["NHI-05"]["findings"] == [] and m["NHI-06"]["findings"] == []
    assert m["NHI-01"]["vault_ttl_gap"] and m["NHI-01"]["hygiene_ownership_gap"]
    assert m["NHI-01"]["leak_scan_gap"] and m["NHI-01"]["audit_rotation_gap"]
    assert m["NHI-01"]["attestation_age_days"] == 210
    assert m["NHI-03"]["vault_ttl_gap"] and not m["NHI-03"]["hygiene_ownership_gap"]
    assert m["NHI-04"]["hygiene_ownership_gap"] and m["NHI-04"]["attestation_overdue"]
    assert m["NHI-04"]["attestation_age_days"] == 110
    assert not m["NHI-06"]["attestation_overdue"] and m["NHI-06"]["attestation_age_days"] == 90
    total = sum(SEED_NHI.values())
    assert s["total_nhi_identities"] == total
    wv = sum(r["vault_managed_pct"] * r["total_nhi_identities"] for r in rows) / total
    wd = sum(r["dynamic_short_ttl_pct"] * r["total_nhi_identities"] for r in rows) / total
    assert s["weighted_vault_managed_pct"] == round(wv, 1)
    assert s["weighted_dynamic_ttl_pct"] == round(wd, 1)
    assert s["vault_ttl_gap_count"] == 3
    assert s["hygiene_ownership_gap_count"] == 3
    assert s["leak_scan_gap_count"] == 2
    assert s["audit_rotation_gap_count"] == 3
    assert s["total_static_secrets_over_90d"] == 12
    assert s["total_orphan_nhi"] == 7
    assert s["total_open_leaked_secret_alerts"] == 5
    assert s["overall_readiness_status"] == "fail"
    assert d["as_of_date"] == dt.date.today().isoformat()


def test_gap_tier_and_status_filters(monkeypatch):
    seen = _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    client = TestClient(fastapi_app)
    d = _get(client, environment_tier="production")
    assert [x["domain_code"] for x in d["domains"]] == ["NHI-01", "NHI-05"]
    assert d["filters"]["environment_tier"] == "production"
    d = _get(client, environment_tier="CUI_GOVCLOUD")
    assert [x["domain_code"] for x in d["domains"]] == ["NHI-02", "NHI-06"]
    d = _get(client, environment_tier="cicd_pipeline")
    assert [x["domain_code"] for x in d["domains"]] == ["NHI-03"]
    d = _get(client, environment_tier="staging_dev")
    assert [x["domain_code"] for x in d["domains"]] == ["NHI-04"]
    d = _get(client, status="remediating")
    assert [x["domain_code"] for x in d["domains"]] == ["NHI-01", "NHI-02"]
    d = _get(client, status="active")
    assert [x["domain_code"] for x in d["domains"]] == ["NHI-03", "NHI-04", "NHI-05"]
    d = _get(client, status="decommissioning")
    assert [x["domain_code"] for x in d["domains"]] == ["NHI-06"]
    d = _get(client, vault_ttl_gap="true")
    assert [x["domain_code"] for x in d["domains"]] == ["NHI-01", "NHI-02", "NHI-03"]
    d = _get(client, vault_ttl_gap="false")
    assert [x["domain_code"] for x in d["domains"]] == ["NHI-04", "NHI-05", "NHI-06"]
    d = _get(client, hygiene_ownership_gap="1")
    assert [x["domain_code"] for x in d["domains"]] == ["NHI-01", "NHI-02", "NHI-04"]
    d = _get(client, hygiene_ownership_gap="no")
    assert len(d["domains"]) == 3
    d = _get(client, leak_scan_gap="yes")
    assert [x["domain_code"] for x in d["domains"]] == ["NHI-01", "NHI-02"]
    d = _get(client, leak_scan_gap="false")
    assert len(d["domains"]) == 4
    d = _get(client, audit_rotation_gap="true")
    assert [x["domain_code"] for x in d["domains"]] == ["NHI-01", "NHI-02", "NHI-04"]
    d = _get(client, audit_rotation_gap="0")
    assert [x["domain_code"] for x in d["domains"]] == ["NHI-03", "NHI-05", "NHI-06"]
    d = _get(client, environment_tier="bogus", status="bogus", vault_ttl_gap="maybe")
    assert d["filters"] == {"environment_tier": None, "status": None, "vault_ttl_gap": None,
                            "hygiene_ownership_gap": None, "leak_scan_gap": None, "audit_rotation_gap": None}
    assert d["summary"]["total_domains"] == 6
    assert seen and seen[-1] == "compliance:read"


def test_markdown_report(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "mmit-nhi-secrets-vault-scanning-audit.md" in r.headers.get("content-disposition", "")
    txt = r.text
    assert txt.startswith("# Enterprise Non-Human Identity (NHI)")
    assert "NHI secret vault domains audited: 6 (pass 2, warn 2, fail 2)" in txt
    assert "Overall readiness status: fail" in txt
    for code in SEED_CODES:
        assert code in txt
    assert "## Findings" in txt and "nhi_git_precommit_secret_scan_disabled" in txt
    assert "## Crosswalk" in txt
    for cid in CROSSWALK:
        assert cid in txt


def test_open_leaked_secret_and_missing_precommit_scan_fail(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _domain(c, "L-OK")
        _domain(c, "L-LEAK1", open_leaked_secret_alerts=1)
        _domain(c, "L-NOSCAN", git_precommit_secret_scan_enabled=0)
        _domain(c, "L-DEV-NOROT", environment_tier="staging_dev", auto_rotation_enabled=0)
        _domain(c, "L-CI-NOROT", environment_tier="cicd_pipeline", auto_rotation_enabled=0)
    d = _get(TestClient(fastapi_app))
    ok = _one(d, "L-OK")
    assert ok["verdict"] == "pass" and not ok["leak_scan_gap"]
    for code in ("L-LEAK1", "L-NOSCAN"):
        x = _one(d, code)
        assert x["verdict"] == "fail", code
        assert x["leak_scan_gap"] is True
    assert "nhi_open_leaked_secret_alerts" in {f["code"] for f in _one(d, "L-LEAK1")["findings"]}
    assert "nhi_git_precommit_secret_scan_disabled" in {f["code"] for f in _one(d, "L-NOSCAN")["findings"]}
    for code in ("L-DEV-NOROT", "L-CI-NOROT"):
        x = _one(d, code)
        assert x["verdict"] == "pass", code
        assert x["auto_rotation_required"] is False


def test_production_cui_auto_rotation_and_overdue_attestation(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _domain(c, "R-PROD-NOROT", auto_rotation_enabled=0)
        _domain(c, "R-CUI-NOROT", environment_tier="cui_govcloud", auto_rotation_enabled=0)
        _domain(c, "R-ATT90", last_attestation_date=_ago(90))
        _domain(c, "R-ATT91", last_attestation_date=_ago(91))
        _domain(c, "R-ATT180", last_attestation_date=_ago(180))
        _domain(c, "R-ATT181", last_attestation_date=_ago(181))
        _domain(c, "R-ATT-NONE", last_attestation_date="")
        _domain(c, "R-VAULT84", vault_managed_pct=84.9)
        _domain(c, "R-VAULT85", vault_managed_pct=85.0)
        _domain(c, "R-DYN59", dynamic_short_ttl_pct=59.9)
        _domain(c, "R-DYN60", dynamic_short_ttl_pct=60.0)
        _domain(c, "R-STATIC5", static_secrets_over_90d=5)
        _domain(c, "R-STATIC6", static_secrets_over_90d=6)
        _domain(c, "R-ORPH3", orphan_unowned_nhi_count=3)
        _domain(c, "R-ORPH4", orphan_unowned_nhi_count=4)
        _domain(c, "R-WILD2", overprivileged_wildcard_nhi_count=2)
        _domain(c, "R-WILD3", overprivileged_wildcard_nhi_count=3)
        _domain(c, "R-NOSIEM", vault_audit_siem_stream_enabled=0)
    d = _get(TestClient(fastapi_app))
    v = {x["domain_code"]: x["verdict"] for x in d["domains"]}
    assert v["R-ATT90"] == "pass"
    for code in ("R-PROD-NOROT", "R-CUI-NOROT", "R-ATT181", "R-ATT-NONE", "R-VAULT84", "R-DYN59",
                 "R-STATIC6", "R-ORPH4", "R-WILD3", "R-NOSIEM"):
        assert v[code] == "fail", code
    for code in ("R-ATT91", "R-ATT180", "R-VAULT85", "R-DYN60", "R-STATIC5", "R-ORPH3", "R-WILD2"):
        assert v[code] == "warn", code
    assert _one(d, "R-ATT-NONE")["attestation_age_days"] is None
    assert _one(d, "R-PROD-NOROT")["audit_rotation_gap"] is True
    assert _one(d, "R-ATT91")["audit_rotation_gap"] is True
    assert _one(d, "R-WILD2")["hygiene_ownership_gap"] is True


def test_idempotent_seeder_rerun():
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    with td:
        db = os.path.join(td.name, "demo.db")
        sqlite3.connect(db).close()
        s = mod.Seeder(db)
        mod.seed_1900_nhi_secrets_vault_demo(s, 1, {})
        first = s.db.execute("SELECT COUNT(*) FROM k_nhi_secret_vault_domains").fetchone()[0]
        mod.seed_1900_nhi_secrets_vault_demo(s, 1, {})
        mod.seed_1900_nhi_secrets_vault_demo(s, 1, {})
        second = s.db.execute("SELECT COUNT(*) FROM k_nhi_secret_vault_domains").fetchone()[0]
        codes = [r[0] for r in s.db.execute("SELECT domain_code FROM k_nhi_secret_vault_domains ORDER BY domain_code")]
        s.db.close()
    assert first == 6 and second == 6
    assert codes == SEED_CODES
    main_src = inspect.getsource(mod.main)
    assert "seed_1900_nhi_secrets_vault_demo(s, org, A)" in main_src
    assert main_src.index("seed_1880_saas_sspm_demo(s, org, A)") < main_src.index("seed_1900_nhi_secrets_vault_demo(s, org, A)")


def test_crosswalk_ids_and_new_sources_scrubbed(monkeypatch):
    _auth(monkeypatch)
    d = _get(TestClient(fastapi_app))
    assert d["crosswalk_ids"] == CROSSWALK
    frameworks = {c["framework"]: c["ids"] for c in d["crosswalk"]}
    assert frameworks["NIST SP 800-53"] == ["IA-2", "IA-5", "SC-12", "AU-2", "AC-6"]
    assert frameworks["NIST SP 800-171 / CMMC L2"] == ["IA.L2-3.5.10", "AC.L2-3.1.5"]
    assert frameworks["OWASP NHI Top 10"] == ["NHI%d" % i for i in range(1, 11)]
    assert frameworks["SOC 2"] == ["CC6.1", "CC6.2", "CC6.6"]
    assert frameworks["ISO 27001"] == ["A.5.17", "A.8.24"]
    assert frameworks["CIS Controls v8"] == ["Control 5", "Control 6", "Control 16"]
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index(MARKER):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1900_nhi_secrets_vault_demo"):seed_src.index("\ndef main(argv=None):")]
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines()
                         if "contracts/nhi-secrets-vault-scanning-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = (ROOT / "tests/test_v1900_nhi_secrets_vault_scanning_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
