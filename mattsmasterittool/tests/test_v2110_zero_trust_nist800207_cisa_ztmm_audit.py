"""Tests for v21.10 Enterprise Zero-Trust Architecture (NIST SP 800-207 / CISA ZTMM v2.0 / OMB M-22-09 / DoD ZT Strategy) Phishing-Resistant FIDO2 MFA, Micro-Segmentation, Continuous Device-Posture & mTLS PEP Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2110_ztmm_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/zero-trust-nist800207-cisa-ztmm-audit"
TABLE = "k_zero_trust_ztmm_domains"
BANNED = "c" + "ov"
MARKER = "# ---------------- v21.10 enterprise Zero-Trust Architecture"
COLUMNS = (
    "id", "org_id", "domain_code", "domain_name", "ztmm_pillar", "maturity_stage", "protected_workloads",
    "fido2_phishing_resistant_mfa", "device_posture_pep_enforced", "microsegmentation_default_deny",
    "mtls_east_west_enforced", "legacy_vpn_bypass_paths", "unmanaged_device_exceptions",
    "pdp_policy_enforcement_pct", "last_zt_redteam_date", "owner_team", "notes", "created_at", "updated_at",
)
SUMMARY_KEYS = (
    "total_domains", "total_protected_workloads", "pass_count", "warn_count", "fail_count", "traditional_stage_count",
    "fido2_missing_count", "device_pep_missing_count", "microseg_missing_count", "mtls_missing_count",
    "domains_with_vpn_bypass", "total_legacy_vpn_bypass_paths", "total_unmanaged_device_exceptions",
    "avg_pdp_enforcement_pct", "overall_status", "compliance_crosswalk",
)
CROSSWALK = [
    "NIST-SP-800-207-ZTA", "CISA-ZTMM-V2.0", "OMB-M-22-09", "DOD-ZT-STRATEGY-2027",
    "EO-14028-SEC3-ZTA", "NIST-SP-800-63B-AAL3-FIDO2",
]
SEED_CODES = ["ZTA-01", "ZTA-02", "ZTA-03", "ZTA-04", "ZTA-05", "ZTA-06"]
PILLARS = {"identity", "devices", "networks", "applications_workloads", "data"}
INSERT_SQL = (
    "INSERT INTO k_zero_trust_ztmm_domains(org_id, domain_code, domain_name, ztmm_pillar, maturity_stage, "
    "protected_workloads, fido2_phishing_resistant_mfa, device_posture_pep_enforced, microsegmentation_default_deny, "
    "mtls_east_west_enforced, legacy_vpn_bypass_paths, unmanaged_device_exceptions, pdp_policy_enforcement_pct, "
    "last_zt_redteam_date, owner_team, notes, created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
)
INSERT_COLS = (
    "org_id", "domain_code", "domain_name", "ztmm_pillar", "maturity_stage", "protected_workloads",
    "fido2_phishing_resistant_mfa", "device_posture_pep_enforced", "microsegmentation_default_deny",
    "mtls_east_west_enforced", "legacy_vpn_bypass_paths", "unmanaged_device_exceptions", "pdp_policy_enforcement_pct",
    "last_zt_redteam_date", "owner_team", "notes", "created_at", "updated_at",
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


def _reset(c):
    kcontracts.ensure_zero_trust_ztmm_domains_table()
    c.execute("DELETE FROM k_zero_trust_ztmm_domains")


def _domain(c, code, name="Generic Zero-Trust Domain", **kw):
    row = dict(
        org_id=1, domain_code=code, domain_name=name, ztmm_pillar="data", maturity_stage="optimal",
        protected_workloads=10, fido2_phishing_resistant_mfa=1, device_posture_pep_enforced=1,
        microsegmentation_default_deny=1, mtls_east_west_enforced=1, legacy_vpn_bypass_paths=0,
        unmanaged_device_exceptions=0, pdp_policy_enforcement_pct=99.0, last_zt_redteam_date=_ago(10),
        owner_team="Zero Trust Office", notes="",
    )
    row.update(kw)
    c.execute(
        "INSERT INTO k_zero_trust_ztmm_domains(org_id, domain_code, domain_name, ztmm_pillar, maturity_stage, "
        "protected_workloads, fido2_phishing_resistant_mfa, device_posture_pep_enforced, microsegmentation_default_deny, "
        "mtls_east_west_enforced, legacy_vpn_bypass_paths, unmanaged_device_exceptions, pdp_policy_enforcement_pct, "
        "last_zt_redteam_date, owner_team, notes) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        tuple(row[k] for k in INSERT_COLS[:16]),
    )


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(z for z in d["domains"] if z["domain_code"] == code)


def _codes(d):
    return [x["domain_code"] for x in d["domains"]]


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2110_ztmm", ROOT / "scripts" / "seed_full_demo.py")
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
        mod.seed_2110_zero_trust_ztmm_domains_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_zero_trust_ztmm_domains ORDER BY domain_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            c.execute(INSERT_SQL, tuple(r[k] for k in INSERT_COLS))
    return mod, rows, td


def test_auth_scope_and_schema_in_migrate(monkeypatch):
    assert TestClient(fastapi_app).get(URL).status_code in (401, 403)
    seen = _auth(monkeypatch)
    _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "ensure_zero_trust_ztmm_domains_table()" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.ZERO_TRUST_ZTMM_DOMAINS_SCHEMA)
    scratch.executescript(kcontracts.ZERO_TRUST_ZTMM_DOMAINS_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_zero_trust_ztmm_domains)").fetchall()]
    scratch.execute("INSERT INTO k_zero_trust_ztmm_domains(org_id, domain_code, domain_name, ztmm_pillar, maturity_stage) VALUES(1, 'U-1', 'Unique One', 'data', 'optimal')")
    scratch.execute("INSERT INTO k_zero_trust_ztmm_domains(org_id, domain_code, domain_name, ztmm_pillar, maturity_stage) VALUES(2, 'U-1', 'Other Org', 'data', 'optimal')")
    try:
        scratch.execute("INSERT INTO k_zero_trust_ztmm_domains(org_id, domain_code, domain_name, ztmm_pillar, maturity_stage) VALUES(1, 'U-1', 'Unique Two', 'data', 'optimal')")
        dup = False
    except sqlite3.IntegrityError:
        dup = True
    defaults = scratch.execute("SELECT protected_workloads, fido2_phishing_resistant_mfa, pdp_policy_enforcement_pct, owner_team FROM k_zero_trust_ztmm_domains WHERE org_id=1").fetchone()
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    assert tuple(defaults) == (0, 0, 0.0, "")
    block = src[src.index(MARKER):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block and 'f"ALTER' not in block
    assert 'authenticate(request, "compliance:read")' in block
    assert "date.today()" in block and "utcnow" not in block


def test_empty_org_zero_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_zero_trust_ztmm_domains_table()
        c.execute("DROP TABLE IF EXISTS k_zero_trust_ztmm_domains")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_domains"] == 0 and s["overall_status"] == "pass"
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k not in ("overall_status", "compliance_crosswalk"))
    assert s["compliance_crosswalk"] == CROSSWALK
    assert d["domains"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_zero_trust_ztmm_domains)").fetchall()}
    assert cols == set(COLUMNS)
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "No findings." in r.text and "Domains audited: 0" in r.text


def test_seeded_demo_idempotent_and_verdicts(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows(runs=3)
    with td:
        assert [r["domain_code"] for r in rows] == SEED_CODES
        assert {r["ztmm_pillar"] for r in rows} == PILLARS
        main_src = inspect.getsource(mod.main)
        assert "seed_2110_zero_trust_ztmm_domains_demo(s, org, A)" in main_src
        assert main_src.index("seed_2090_privacy_ropa_dsar_systems_demo(s, org, A)") < main_src.index("seed_2110_zero_trust_ztmm_domains_demo(s, org, A)")
        assert list(inspect.signature(mod.seed_2110_zero_trust_ztmm_domains_demo).parameters) == ["s", "org", "A"]
    d = _get(TestClient(fastapi_app))
    m = {x["domain_code"]: x for x in d["domains"]}
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_domains"] == 6
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["ZTA-01"]["status"] == "fail" and m["ZTA-01"]["ztmm_pillar"] == "identity"
    assert m["ZTA-01"]["maturity_stage"] == "traditional"
    assert m["ZTA-01"]["fido2_phishing_resistant_mfa"] == 0 and m["ZTA-01"]["legacy_vpn_bypass_paths"] == 3
    assert m["ZTA-02"]["status"] == "fail" and m["ZTA-02"]["ztmm_pillar"] == "networks"
    assert m["ZTA-02"]["maturity_stage"] == "initial"
    assert m["ZTA-02"]["microsegmentation_default_deny"] == 0 and m["ZTA-02"]["mtls_east_west_enforced"] == 0
    assert m["ZTA-02"]["redteam_age_days"] == 400 and m["ZTA-02"]["pdp_policy_enforcement_pct"] == 79.0
    assert m["ZTA-03"]["status"] == "warn" and m["ZTA-03"]["ztmm_pillar"] == "devices"
    assert m["ZTA-03"]["maturity_stage"] == "initial"
    assert m["ZTA-03"]["unmanaged_device_exceptions"] == 4 and m["ZTA-03"]["pdp_policy_enforcement_pct"] == 91.5
    assert m["ZTA-04"]["status"] == "warn" and m["ZTA-04"]["ztmm_pillar"] == "applications_workloads"
    assert m["ZTA-04"]["maturity_stage"] == "advanced" and m["ZTA-04"]["redteam_age_days"] == 345
    assert m["ZTA-05"]["status"] == "pass" and m["ZTA-05"]["ztmm_pillar"] == "data"
    assert m["ZTA-05"]["maturity_stage"] == "optimal"
    assert m["ZTA-05"]["pdp_policy_enforcement_pct"] == 99.5 and m["ZTA-05"]["redteam_age_days"] == 40
    assert m["ZTA-06"]["status"] == "pass" and m["ZTA-06"]["ztmm_pillar"] == "identity"
    assert m["ZTA-06"]["maturity_stage"] == "advanced"
    assert s["overall_status"] == "fail"
    assert set(m["ZTA-01"]["gaps"]) == {"ztmm_stage_traditional_legacy", "phishing_resistant_fido2_missing", "legacy_vpn_bypass_exposed"}
    assert set(m["ZTA-02"]["gaps"]) == {"microsegmentation_default_deny_missing", "east_west_mtls_missing",
                                        "pdp_enforcement_critical", "zt_redteam_assessment_overdue", "ztmm_stage_initial_only"}
    assert set(m["ZTA-03"]["gaps"]) == {"pdp_enforcement_partial", "ztmm_stage_initial_only", "unmanaged_device_exceptions_open"}
    assert m["ZTA-04"]["gaps"] == ["zt_redteam_assessment_due_soon"]
    assert m["ZTA-05"]["gaps"] == [] and m["ZTA-06"]["gaps"] == []
    assert m["ZTA-06"]["pdp_policy_enforcement_pct"] == 95.0 and m["ZTA-06"]["redteam_age_days"] == 330
    assert all(m["ZTA-06"][k] == 1 for k in ("fido2_phishing_resistant_mfa", "device_posture_pep_enforced",
                                             "microsegmentation_default_deny", "mtls_east_west_enforced"))
    assert m["ZTA-06"]["legacy_vpn_bypass_paths"] == 0 and m["ZTA-06"]["unmanaged_device_exceptions"] == 0
    assert s["traditional_stage_count"] == 1 and s["fido2_missing_count"] == 1
    assert s["device_pep_missing_count"] == 0 and s["microseg_missing_count"] == 1 and s["mtls_missing_count"] == 1
    assert s["domains_with_vpn_bypass"] == 1 and s["total_legacy_vpn_bypass_paths"] == 3
    assert s["total_unmanaged_device_exceptions"] == 4
    assert s["total_protected_workloads"] == 140 + 320 + 2100 + 260 + 85 + 45
    assert s["avg_pdp_enforcement_pct"] == round((96.0 + 79.0 + 91.5 + 97.0 + 99.5 + 95.0) / 6, 1)


def test_filters(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    c = TestClient(fastapi_app)
    assert _codes(_get(c, ztmm_pillar="identity")) == ["ZTA-01", "ZTA-06"]
    assert _codes(_get(c, ztmm_pillar="applications_workloads")) == ["ZTA-04"]
    assert _codes(_get(c, ztmm_pillar="not-a-pillar")) == SEED_CODES
    assert _codes(_get(c, maturity_stage="initial")) == ["ZTA-02", "ZTA-03"]
    assert _codes(_get(c, maturity_stage="advanced")) == ["ZTA-04", "ZTA-06"]
    assert _codes(_get(c, maturity_stage="traditional")) == ["ZTA-01"]
    assert _codes(_get(c, status="fail")) == ["ZTA-01", "ZTA-02"]
    assert _codes(_get(c, status="warn")) == ["ZTA-03", "ZTA-04"]
    assert _codes(_get(c, status="pass")) == ["ZTA-05", "ZTA-06"]
    for v in ("1", "true", "yes"):
        assert _codes(_get(c, fido2_only=v)) == ["ZTA-02", "ZTA-03", "ZTA-04", "ZTA-05", "ZTA-06"]
        assert _codes(_get(c, vpn_bypass_only=v)) == ["ZTA-01"]
        assert _codes(_get(c, unmanaged_exceptions_only=v)) == ["ZTA-03"]
    assert _codes(_get(c, fido2_only="0")) == SEED_CODES
    d = _get(c, status="pass", format="json")
    assert d["summary"]["total_domains"] == 2 and d["summary"]["overall_status"] == "pass"
    assert d["filters"]["status"] == "pass"
    d = _get(c, vpn_bypass_only="yes")
    assert d["filters"]["vpn_bypass_only"] is True and d["summary"]["total_legacy_vpn_bypass_paths"] == 3
    r = c.get(URL, params={"format": "md", "status": "warn"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/markdown")
    assert "ZTA-03" in r.text and "ZTA-04" in r.text and "ZTA-01" not in r.text


def test_exact_boundaries(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _domain(c, "B-EXACT", maturity_stage="advanced", pdp_policy_enforcement_pct=95.0, last_zt_redteam_date=_ago(330))
        _domain(c, "B-OPT", maturity_stage="optimal", pdp_policy_enforcement_pct=95.0, last_zt_redteam_date=_ago(330))
        _domain(c, "B-PDP949", pdp_policy_enforcement_pct=94.9)
        _domain(c, "B-PDP85", pdp_policy_enforcement_pct=85.0)
        _domain(c, "B-PDP849", pdp_policy_enforcement_pct=84.9)
        _domain(c, "B-AGE331", last_zt_redteam_date=_ago(331))
        _domain(c, "B-AGE365", last_zt_redteam_date=_ago(365))
        _domain(c, "B-AGE366", last_zt_redteam_date=_ago(366))
        _domain(c, "B-NODATE", last_zt_redteam_date=None)
        _domain(c, "B-BADDATE", last_zt_redteam_date="not-a-date")
        _domain(c, "B-INIT", maturity_stage="initial")
    d = _get(TestClient(fastapi_app))
    for code in ("B-EXACT", "B-OPT"):
        x = _one(d, code)
        assert x["status"] == "pass" and x["gaps"] == [] and x["pdp_policy_enforcement_pct"] == 95.0
        assert x["redteam_age_days"] == 330
    assert _one(d, "B-PDP949")["status"] == "warn" and _one(d, "B-PDP949")["gaps"] == ["pdp_enforcement_partial"]
    assert _one(d, "B-PDP85")["status"] == "warn" and _one(d, "B-PDP85")["gaps"] == ["pdp_enforcement_partial"]
    assert _one(d, "B-PDP849")["status"] == "fail" and _one(d, "B-PDP849")["gaps"] == ["pdp_enforcement_critical"]
    assert _one(d, "B-AGE331")["status"] == "warn" and _one(d, "B-AGE331")["gaps"] == ["zt_redteam_assessment_due_soon"]
    assert _one(d, "B-AGE365")["status"] == "warn" and _one(d, "B-AGE365")["redteam_age_days"] == 365
    assert _one(d, "B-AGE365")["gaps"] == ["zt_redteam_assessment_due_soon"]
    assert _one(d, "B-AGE366")["status"] == "fail" and "zt_redteam_assessment_overdue" in _one(d, "B-AGE366")["gaps"]
    assert _one(d, "B-NODATE")["status"] == "fail" and _one(d, "B-NODATE")["redteam_age_days"] is None
    assert "zt_redteam_assessment_overdue" in _one(d, "B-NODATE")["gaps"]
    assert _one(d, "B-BADDATE")["status"] == "fail" and _one(d, "B-BADDATE")["redteam_age_days"] is None
    assert _one(d, "B-INIT")["status"] == "warn" and _one(d, "B-INIT")["gaps"] == ["ztmm_stage_initial_only"]


def test_gap_flags_for_zero_trust_failures(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _domain(c, "G-TRAD", maturity_stage="traditional")
        _domain(c, "G-FIDO", fido2_phishing_resistant_mfa=0)
        _domain(c, "G-PEP", device_posture_pep_enforced=0)
        _domain(c, "G-SEG", microsegmentation_default_deny=0)
        _domain(c, "G-MTLS", mtls_east_west_enforced=0)
        _domain(c, "G-VPN", legacy_vpn_bypass_paths=2)
        _domain(c, "G-UNM", unmanaged_device_exceptions=1)
    d = _get(TestClient(fastapi_app))
    expect = {
        "G-TRAD": ("fail", ["ztmm_stage_traditional_legacy"]),
        "G-FIDO": ("fail", ["phishing_resistant_fido2_missing"]),
        "G-PEP": ("fail", ["device_posture_pep_unenforced"]),
        "G-SEG": ("fail", ["microsegmentation_default_deny_missing"]),
        "G-MTLS": ("fail", ["east_west_mtls_missing"]),
        "G-VPN": ("fail", ["legacy_vpn_bypass_exposed"]),
        "G-UNM": ("warn", ["unmanaged_device_exceptions_open"]),
    }
    for code, (st, gaps) in expect.items():
        x = _one(d, code)
        assert x["status"] == st and x["verdict"] == st, code
        assert x["gaps"] == gaps, code
        assert [f["code"] for f in x["findings"]] == gaps
    s = d["summary"]
    assert s["traditional_stage_count"] == 1 and s["fido2_missing_count"] == 1
    assert s["device_pep_missing_count"] == 1 and s["microseg_missing_count"] == 1 and s["mtls_missing_count"] == 1
    assert s["domains_with_vpn_bypass"] == 1 and s["total_legacy_vpn_bypass_paths"] == 2
    assert s["total_unmanaged_device_exceptions"] == 1
    assert s["overall_status"] == "fail"


def test_overall_status_warn_when_no_fail(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _domain(c, "W-01", unmanaged_device_exceptions=3)
        _domain(c, "W-02")
    d = _get(TestClient(fastapi_app))
    assert d["summary"]["overall_status"] == "warn"
    assert (d["summary"]["fail_count"], d["summary"]["warn_count"], d["summary"]["pass_count"]) == (0, 1, 1)


def test_multi_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _domain(c, "A-01", org_id=1)
        _domain(c, "A-02", org_id=1, legacy_vpn_bypass_paths=1)
        _domain(c, "B-01", org_id=2, fido2_phishing_resistant_mfa=0)
        _domain(c, "B-02", org_id=2)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert _codes(d) == ["B-01", "B-02"]
    assert d["summary"]["total_domains"] == 2 and d["summary"]["domains_with_vpn_bypass"] == 0
    assert d["summary"]["fido2_missing_count"] == 1
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert "B-01" in r.text and "A-01" not in r.text and "A-02" not in r.text
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _codes(d) == ["A-01", "A-02"]
    assert d["summary"]["domains_with_vpn_bypass"] == 1


def test_markdown_report(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "mmit-zero-trust-nist800207-cisa-ztmm-audit.md" in r.headers.get("content-disposition", "")
    txt = r.text
    assert txt.startswith("# Enterprise Zero-Trust Architecture (NIST SP 800-207 / CISA ZTMM v2.0")
    assert "## Summary" in txt and "## Domains" in txt and "| Domain | Name |" in txt
    assert "Domains audited: 6 (pass 2, warn 2, fail 2)" in txt
    for code in SEED_CODES:
        assert code in txt
    assert "## Findings" in txt and "legacy_vpn_bypass_exposed" in txt
    assert "## Crosswalk" in txt
    for cid in CROSSWALK:
        assert cid in txt


def test_openapi_spec_and_single_objects(monkeypatch):
    _auth(monkeypatch)
    d = _get(TestClient(fastapi_app))
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["summary"]["compliance_crosswalk"] == CROSSWALK
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert apispec.PUBLIC[key]["kind"] == "object"
    assert key in apispec.SINGLE_OBJECTS
    assert key in apispec._EXTRA_TREES
    spec_src = (ROOT / "app/p4/apispec.py").read_text()
    assert spec_src.count("SINGLE_OBJECTS = ") == 1
    assert "zero-trust-nist800207-cisa-ztmm-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "zero-trust-nist800207-cisa-ztmm-audit" in (ROOT / "docs/api/README.md").read_text()
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index(MARKER):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_2110_zero_trust_ztmm_domains_demo"):seed_src.index("\ndef main(argv=None):")]
    spec_lines = "\n".join(l for l in spec_src.splitlines()
                            if "contracts/zero-trust-nist800207-cisa-ztmm-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = Path(__file__).read_text()
    for blob in (txt, seed_src, spec_lines, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
