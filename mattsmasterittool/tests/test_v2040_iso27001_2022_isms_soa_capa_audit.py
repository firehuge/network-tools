"""Tests for v20.40 Enterprise ISO/IEC 27001:2022 ISMS Statement of Applicability, Annex A Control Maturity, Internal Audit, Management Review & Nonconformity CAPA Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2040_iso27001_isms_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/iso27001-2022-isms-soa-capa-audit"
TABLE = "k_iso27001_isms_scopes"
BANNED = "c" + "ov"
MARKER = "# ---------------- v20.40 enterprise ISO/IEC 27001:2022 ISMS"
COLUMNS = (
    "id", "org_id", "scope_code", "scope_name", "cert_body_stage", "business_unit", "standard_edition",
    "in_scope_headcount", "soa_signed_current", "risk_treatment_plan_approved", "mgmt_review_completed",
    "open_major_nonconformities", "overdue_minor_capas", "annex_a_implemented_pct",
    "last_internal_audit_date", "owner_team", "notes", "created_at", "updated_at",
)
SUMMARY_KEYS = (
    "total_scopes", "total_in_scope_headcount", "pass_count", "warn_count", "fail_count", "soa_unsigned_count",
    "rtp_unapproved_count", "mgmt_review_missing_count", "scopes_with_major_nc", "total_open_major_nonconformities",
    "total_overdue_minor_capas", "avg_annex_a_implemented_pct", "overall_status", "compliance_crosswalk",
)
CROSSWALK = [
    "ISO-27001-2022-CL6-RISK", "ISO-27001-2022-CL6.1.3-SOA", "ISO-27001-2022-CL9.2-INTAUDIT",
    "ISO-27001-2022-CL9.3-MGMTREV", "ISO-27001-2022-CL10.2-CAPA", "ISO-27001-2022-ANNEX-A",
    "ISO-27017-CLOUD", "ISO-27701-PIMS",
]
SEED_CODES = ["ISO-01", "ISO-02", "ISO-03", "ISO-04", "ISO-05", "ISO-06"]
STAGES = {"stage_1_readiness", "stage_2_cert", "surveillance_y1", "surveillance_y2", "recert_y3"}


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
    kcontracts.ensure_iso27001_isms_scopes_table()
    c.execute("DELETE FROM k_iso27001_isms_scopes")


def _scope(c, code, name="Generic ISMS Scope", **kw):
    row = dict(
        org_id=1, scope_code=code, scope_name=name, cert_body_stage="surveillance_y1", business_unit="Corporate IT",
        standard_edition="iso27001_2022", in_scope_headcount=100, soa_signed_current=1,
        risk_treatment_plan_approved=1, mgmt_review_completed=1, open_major_nonconformities=0,
        overdue_minor_capas=0, annex_a_implemented_pct=99.0,
        last_internal_audit_date=_ago(10), owner_team="Information Security", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_iso27001_isms_scopes(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(z for z in d["scopes"] if z["scope_code"] == code)


def _codes(d):
    return [x["scope_code"] for x in d["scopes"]]


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2040_iso27001", ROOT / "scripts" / "seed_full_demo.py")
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
        mod.seed_2040_iso27001_isms_scopes_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_iso27001_isms_scopes ORDER BY scope_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_iso27001_isms_scopes(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td


def test_auth_scope_and_schema_in_migrate(monkeypatch):
    assert TestClient(fastapi_app).get(URL).status_code in (401, 403)
    seen = _auth(monkeypatch)
    _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "ensure_iso27001_isms_scopes_table()" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.ISO27001_ISMS_SCOPES_SCHEMA)
    scratch.executescript(kcontracts.ISO27001_ISMS_SCOPES_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_iso27001_isms_scopes)").fetchall()]
    scratch.execute("INSERT INTO k_iso27001_isms_scopes(org_id, scope_code, scope_name, cert_body_stage, business_unit, standard_edition) VALUES(1, 'U-1', 'Unique One', 'stage_1_readiness', 'Corporate IT', 'iso27001_2022')")
    scratch.execute("INSERT INTO k_iso27001_isms_scopes(org_id, scope_code, scope_name, cert_body_stage, business_unit, standard_edition) VALUES(2, 'U-1', 'Other Org', 'stage_1_readiness', 'Corporate IT', 'iso27001_2022')")
    try:
        scratch.execute("INSERT INTO k_iso27001_isms_scopes(org_id, scope_code, scope_name, cert_body_stage, business_unit, standard_edition) VALUES(1, 'U-1', 'Unique Two', 'stage_1_readiness', 'Corporate IT', 'iso27001_2022')")
        dup = False
    except sqlite3.IntegrityError:
        dup = True
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    block = src[src.index(MARKER):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block and 'f"ALTER' not in block
    assert 'authenticate(request, "compliance:read")' in block
    assert "date.today()" in block and "utcnow" not in block


def test_empty_org_zero_state(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_iso27001_isms_scopes_table()
        c.execute("DROP TABLE IF EXISTS k_iso27001_isms_scopes")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_scopes"] == 0 and s["overall_status"] == "pass"
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k not in ("overall_status", "compliance_crosswalk"))
    assert s["compliance_crosswalk"] == CROSSWALK
    assert d["scopes"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_iso27001_isms_scopes)").fetchall()}
    assert cols == set(COLUMNS)
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "No findings." in r.text and "Scopes audited: 0" in r.text


def test_seeded_demo_idempotent_and_verdicts(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows(runs=3)
    with td:
        assert [r["scope_code"] for r in rows] == SEED_CODES
        assert {r["cert_body_stage"] for r in rows} == STAGES
        main_src = inspect.getsource(mod.main)
        assert "seed_2040_iso27001_isms_scopes_demo(s, org, A)" in main_src
        assert main_src.index("seed_2010_fedramp_conmon_packages_demo(s, org, A)") < main_src.index("seed_2040_iso27001_isms_scopes_demo(s, org, A)")
    d = _get(TestClient(fastapi_app))
    m = {x["scope_code"]: x for x in d["scopes"]}
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_scopes"] == 6
    assert s["total_in_scope_headcount"] == sum(r["in_scope_headcount"] for r in rows)
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["ISO-01"]["status"] == "fail" and m["ISO-01"]["cert_body_stage"] == "stage_2_cert"
    assert m["ISO-02"]["status"] == "fail" and m["ISO-02"]["cert_body_stage"] == "recert_y3"
    assert m["ISO-03"]["status"] == "warn" and m["ISO-03"]["cert_body_stage"] == "surveillance_y1"
    assert m["ISO-04"]["status"] == "warn" and m["ISO-04"]["cert_body_stage"] == "surveillance_y2"
    assert m["ISO-05"]["status"] == "pass" and m["ISO-05"]["cert_body_stage"] == "stage_1_readiness"
    assert m["ISO-06"]["status"] == "pass"
    assert s["overall_status"] == "fail"
    assert "soa_unsigned_or_stale" in m["ISO-01"]["gaps"]
    assert "major_nonconformity_open" in m["ISO-01"]["gaps"]
    assert "risk_treatment_plan_unapproved" in m["ISO-02"]["gaps"]
    assert "management_review_missing" in m["ISO-02"]["gaps"]
    assert "internal_audit_overdue" in m["ISO-02"]["gaps"]
    assert m["ISO-02"]["audit_age_days"] == 400
    assert m["ISO-03"]["gaps"] == ["annex_a_implementation_partial", "minor_capa_overdue"]
    assert m["ISO-03"]["annex_a_implemented_pct"] == 91.5
    assert m["ISO-04"]["gaps"] == ["internal_audit_expiring"]
    assert m["ISO-04"]["audit_age_days"] == 345
    assert m["ISO-05"]["gaps"] == [] and m["ISO-06"]["gaps"] == []
    assert m["ISO-06"]["annex_a_implemented_pct"] == 95.0 and m["ISO-06"]["audit_age_days"] == 330
    assert s["soa_unsigned_count"] == 1 and s["rtp_unapproved_count"] == 1
    assert s["mgmt_review_missing_count"] == 1
    assert s["scopes_with_major_nc"] == 1 and s["total_open_major_nonconformities"] == 2
    assert s["total_overdue_minor_capas"] == 2
    exp = round(sum(r["annex_a_implemented_pct"] for r in rows) / 6, 1)
    assert s["avg_annex_a_implemented_pct"] == exp
    assert d["as_of_date"] == dt.date.today().isoformat()

    mod2 = _load_seed()
    with tempfile.TemporaryDirectory() as t2:
        db = os.path.join(t2, "demo.db")
        sqlite3.connect(db).close()
        sd = mod2.Seeder(db)
        mod2.seed_2040_iso27001_isms_scopes_demo(sd, 1, {})
        first = [tuple(r) for r in sd.db.execute("SELECT * FROM k_iso27001_isms_scopes ORDER BY scope_code").fetchall()]
        mod2.seed_2040_iso27001_isms_scopes_demo(sd, 1, {})
        mod2.seed_2040_iso27001_isms_scopes_demo(sd, 1, {})
        again = [tuple(r) for r in sd.db.execute("SELECT * FROM k_iso27001_isms_scopes ORDER BY scope_code").fetchall()]
        sd.db.close()
    assert len(first) == 6 and first == again


def test_all_seven_filters(monkeypatch):
    seen = _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    client = TestClient(fastapi_app)
    assert _codes(_get(client, cert_body_stage="stage_2_cert")) == ["ISO-01"]
    assert _codes(_get(client, cert_body_stage="RECERT_Y3")) == ["ISO-02"]
    assert _codes(_get(client, cert_body_stage="surveillance_y1")) == ["ISO-03", "ISO-06"]
    assert _codes(_get(client, cert_body_stage="surveillance_y2")) == ["ISO-04"]
    assert _codes(_get(client, cert_body_stage="stage_1_readiness")) == ["ISO-05"]
    assert _codes(_get(client, business_unit="Shared Services")) == ["ISO-06"]
    assert _codes(_get(client, business_unit="cloud hosting")) == ["ISO-02"]
    assert _codes(_get(client, standard_edition="iso27001_27017_cloud")) == ["ISO-02"]
    assert _codes(_get(client, standard_edition="ISO27001_2022")) == ["ISO-01", "ISO-05", "ISO-06"]
    assert _codes(_get(client, standard_edition="iso27001_27018_pii")) == ["ISO-03"]
    assert _codes(_get(client, standard_edition="iso27001_27701_pims")) == ["ISO-04"]
    assert _codes(_get(client, status="fail")) == ["ISO-01", "ISO-02"]
    assert _codes(_get(client, status="warn")) == ["ISO-03", "ISO-04"]
    assert _codes(_get(client, status="pass")) == ["ISO-05", "ISO-06"]
    for v in ("1", "true", "yes"):
        d = _get(client, soa_signed_only=v)
        assert _codes(d) == ["ISO-02", "ISO-03", "ISO-04", "ISO-05", "ISO-06"], v
        assert d["filters"]["soa_signed_only"] is True
    for v in ("1", "true", "yes"):
        d = _get(client, major_nc_only=v)
        assert _codes(d) == ["ISO-01"], v
        assert d["filters"]["major_nc_only"] is True
    d = _get(client, cert_body_stage="bogus", standard_edition="bogus", status="bogus", soa_signed_only="0", major_nc_only="no")
    assert d["summary"]["total_scopes"] == 6
    assert d["filters"]["cert_body_stage"] is None and d["filters"]["soa_signed_only"] is None
    d = _get(client, status="pass", cert_body_stage="stage_1_readiness")
    assert _codes(d) == ["ISO-05"]
    r = client.get(URL, params={"format": "md", "status": "pass"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/markdown")
    assert "ISO-05" in r.text and "ISO-06" in r.text and "ISO-01" not in r.text
    r = client.get(URL, params={"format": "json"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/json")
    assert seen and seen[-1] == "compliance:read"


def test_exact_boundary_conditions(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _scope(c, "B-EXACT", annex_a_implemented_pct=95.0, last_internal_audit_date=_ago(330))
        _scope(c, "B-ANNEX951", annex_a_implemented_pct=95.1)
        _scope(c, "B-ANNEX949", annex_a_implemented_pct=94.9)
        _scope(c, "B-ANNEX85", annex_a_implemented_pct=85.0)
        _scope(c, "B-ANNEX849", annex_a_implemented_pct=84.9)
        _scope(c, "B-AGE331", last_internal_audit_date=_ago(331))
        _scope(c, "B-AGE365", last_internal_audit_date=_ago(365))
        _scope(c, "B-AGE366", last_internal_audit_date=_ago(366))
        _scope(c, "B-NODATE", last_internal_audit_date=None)
        _scope(c, "B-BADDATE", last_internal_audit_date="not-a-date")
    d = _get(TestClient(fastapi_app))
    x = _one(d, "B-EXACT")
    assert x["status"] == "pass" and x["gaps"] == [] and x["audit_age_days"] == 330
    assert _one(d, "B-ANNEX951")["status"] == "pass" and _one(d, "B-ANNEX951")["gaps"] == []
    assert _one(d, "B-ANNEX949")["status"] == "warn" and _one(d, "B-ANNEX949")["gaps"] == ["annex_a_implementation_partial"]
    assert _one(d, "B-ANNEX85")["status"] == "warn" and _one(d, "B-ANNEX85")["gaps"] == ["annex_a_implementation_partial"]
    assert _one(d, "B-ANNEX849")["status"] == "fail" and "annex_a_implementation_critical" in _one(d, "B-ANNEX849")["gaps"]
    assert _one(d, "B-AGE331")["status"] == "warn" and _one(d, "B-AGE331")["gaps"] == ["internal_audit_expiring"]
    assert _one(d, "B-AGE365")["status"] == "warn" and _one(d, "B-AGE365")["audit_age_days"] == 365
    assert _one(d, "B-AGE365")["gaps"] == ["internal_audit_expiring"]
    assert _one(d, "B-AGE366")["status"] == "fail" and "internal_audit_overdue" in _one(d, "B-AGE366")["gaps"]
    assert _one(d, "B-NODATE")["status"] == "fail" and _one(d, "B-NODATE")["audit_age_days"] is None
    assert "internal_audit_overdue" in _one(d, "B-NODATE")["gaps"]
    assert _one(d, "B-BADDATE")["status"] == "fail" and _one(d, "B-BADDATE")["audit_age_days"] is None


def test_gap_flags_for_isms_failures(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _scope(c, "G-OK")
        _scope(c, "G-SOA", soa_signed_current=0)
        _scope(c, "G-RTP", risk_treatment_plan_approved=0)
        _scope(c, "G-MGMT", mgmt_review_completed=0)
        _scope(c, "G-MAJOR", open_major_nonconformities=2)
        _scope(c, "G-MINOR", overdue_minor_capas=3)
        _scope(c, "G-ANNEX", annex_a_implemented_pct=50.0)
        _scope(c, "G-AUDIT", last_internal_audit_date=_ago(400))
        _scope(c, "G-MIXED", soa_signed_current=0, annex_a_implemented_pct=90.0, last_internal_audit_date=_ago(340), overdue_minor_capas=1)
    d = _get(TestClient(fastapi_app))
    assert _one(d, "G-OK")["status"] == "pass" and _one(d, "G-OK")["gaps"] == []
    for code, gap in (("G-SOA", "soa_unsigned_or_stale"), ("G-RTP", "risk_treatment_plan_unapproved"),
                      ("G-MGMT", "management_review_missing"), ("G-MAJOR", "major_nonconformity_open"),
                      ("G-ANNEX", "annex_a_implementation_critical"), ("G-AUDIT", "internal_audit_overdue")):
        x = _one(d, code)
        assert x["status"] == "fail" and gap in x["gaps"], code
    minor = _one(d, "G-MINOR")
    assert minor["status"] == "warn" and minor["gaps"] == ["minor_capa_overdue"]
    mixed = _one(d, "G-MIXED")
    assert mixed["status"] == "fail"
    assert "soa_unsigned_or_stale" in mixed["gaps"]
    assert "annex_a_implementation_partial" in mixed["gaps"]
    assert "internal_audit_expiring" in mixed["gaps"]
    assert "minor_capa_overdue" in mixed["gaps"]
    s = d["summary"]
    assert s["soa_unsigned_count"] == 2 and s["rtp_unapproved_count"] == 1
    assert s["mgmt_review_missing_count"] == 1
    assert s["scopes_with_major_nc"] == 1 and s["total_open_major_nonconformities"] == 2
    assert s["total_overdue_minor_capas"] == 4
    assert s["overall_status"] == "fail"
    client = TestClient(fastapi_app)
    assert "G-SOA" not in _codes(_get(client, soa_signed_only="1"))
    assert "G-OK" in _codes(_get(client, soa_signed_only="yes"))
    assert _codes(_get(client, major_nc_only="true")) == ["G-MAJOR"]


def test_warn_only_overall_status(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _scope(c, "W-01", overdue_minor_capas=1)
        _scope(c, "W-02")
    d = _get(TestClient(fastapi_app))
    assert d["summary"]["overall_status"] == "warn"
    assert (d["summary"]["fail_count"], d["summary"]["warn_count"], d["summary"]["pass_count"]) == (0, 1, 1)


def test_multi_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _scope(c, "A-01", org_id=1)
        _scope(c, "A-02", org_id=1, open_major_nonconformities=1)
        _scope(c, "B-01", org_id=2, soa_signed_current=0)
        _scope(c, "B-02", org_id=2)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert _codes(d) == ["B-01", "B-02"]
    assert d["summary"]["total_scopes"] == 2 and d["summary"]["total_open_major_nonconformities"] == 0
    assert d["summary"]["soa_unsigned_count"] == 1
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert "B-01" in r.text and "A-01" not in r.text and "A-02" not in r.text
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _codes(d) == ["A-01", "A-02"]
    assert d["summary"]["total_open_major_nonconformities"] == 1


def test_markdown_report(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        pass
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "mmit-iso27001-2022-isms-soa-capa-audit.md" in r.headers.get("content-disposition", "")
    txt = r.text
    assert txt.startswith("# Enterprise ISO/IEC 27001:2022 ISMS Statement of Applicability")
    assert "## Summary" in txt and "## Scopes" in txt and "| Scope | Name |" in txt
    assert "Scopes audited: 6 (pass 2, warn 2, fail 2)" in txt
    for code in SEED_CODES:
        assert code in txt
    assert "## Findings" in txt and "soa_unsigned_or_stale" in txt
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
    assert "iso27001-2022-isms-soa-capa-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "iso27001-2022-isms-soa-capa-audit" in (ROOT / "docs/api/README.md").read_text()
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index(MARKER):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_2040_iso27001_isms_scopes_demo"):seed_src.index("\ndef main(argv=None):")]
    spec_lines = "\n".join(l for l in spec_src.splitlines()
                            if "contracts/iso27001-2022-isms-soa-capa-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = Path(__file__).read_text()
    for blob in (txt, seed_src, spec_lines, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
