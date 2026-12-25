"""Tests for v16.80 SOX ITGC Change Management, Emergency CAB / Separation-of-Duties & Production Release-Gate Compliance Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1680_itgc_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/itgc-change-cab-sod-audit"
TABLE = "k_itgc_change_cab_systems"
BANNED = "c" + "ov"
MARKER = "# ---------------- v16.80 SOX ITGC change management"
COLUMNS = (
    "id", "org_id", "system_code", "system_name", "audit_scope", "dev_prod_sod_enforced",
    "unapproved_prod_changes", "emergency_retro_review_missing", "test_rollback_evidence_pct",
    "freeze_window_enforced", "signed_release_provenance", "last_itgc_walkthrough_date",
    "change_manager", "notes", "created_at",
)
SUMMARY_KEYS = (
    "total_systems", "pass_count", "warn_count", "fail_count", "unapproved_change_systems_count",
    "total_unapproved_prod_changes", "sod_gap_count", "emergency_retro_gap_systems_count",
    "total_missing_emergency_reviews", "test_evidence_gap_count", "provenance_gap_count",
    "walkthrough_overdue_count", "freeze_gap_count", "avg_itgc_score",
)
CROSSWALK = [
    "SOX-404-ITGC-Change", "SOC2-CC8-1", "COBIT-2019-BAI06", "NIST-SP-800-53-CM-3",
    "PCI-DSS-v4-Req-6-5", "ITIL-v4-ChangeEnablement",
]
SEED_CODES = ["CAB-01", "CAB-02", "CAB-03", "CAB-04", "CAB-05", "CAB-06"]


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
    kcontracts.ensure_itgc_change_cab_systems_table()
    c.execute("DELETE FROM k_itgc_change_cab_systems")


def _system(c, code, name="Generic Production System", **kw):
    row = dict(
        org_id=1, system_code=code, system_name=name, audit_scope="sox_financial",
        dev_prod_sod_enforced=1, unapproved_prod_changes=0, emergency_retro_review_missing=0,
        test_rollback_evidence_pct=99.0, freeze_window_enforced=1, signed_release_provenance=1,
        last_itgc_walkthrough_date=_ago(30), change_manager="Example Change Manager", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_itgc_change_cab_systems(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["systems"] if p["system_code"] == code)


def _codes(d, code):
    return {f["code"]: f["severity"] for f in _one(d, code)["findings"]}


def _penalties(d, code):
    return {f["code"]: f["penalty"] for f in _one(d, code)["findings"]}


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1680", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows():
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    mod.seed_1680_itgc_change_cab_sod_demo(s, 1, {})
    mod.seed_1680_itgc_change_cab_sod_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute(
        "SELECT * FROM k_itgc_change_cab_systems ORDER BY system_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_itgc_change_cab_systems(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td


def test_table_created_in_migrate_idempotently_and_static_sql():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(ITGC_CHANGE_CAB_SYSTEMS_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.ITGC_CHANGE_CAB_SYSTEMS_SCHEMA)
    scratch.executescript(kcontracts.ITGC_CHANGE_CAB_SYSTEMS_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_itgc_change_cab_systems)").fetchall()]
    scratch.execute("INSERT INTO k_itgc_change_cab_systems(org_id, system_code, system_name) VALUES(1, 'S-1', 'Unique One')")
    scratch.execute("INSERT INTO k_itgc_change_cab_systems(org_id, system_code, system_name) VALUES(2, 'S-1', 'Other Org')")
    try:
        scratch.execute("INSERT INTO k_itgc_change_cab_systems(org_id, system_code, system_name) VALUES(1, 'S-1', 'Unique Two')")
        dup = False
    except sqlite3.IntegrityError:
        dup = True
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    block = src[src.index(MARKER):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block and 'f"ALTER' not in block
    assert "{TABLE" not in block and "{table" not in block


def test_empty_org(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_itgc_change_cab_systems_table()
        c.execute("DROP TABLE IF EXISTS k_itgc_change_cab_systems")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_systems"] == 0 and s["avg_itgc_score"] == 100.0
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k != "avg_itgc_score")
    assert d["systems"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_itgc_change_cab_systems)").fetchall()}
    assert cols == set(COLUMNS)
    r = TestClient(fastapi_app).get(URL, params={"format": "markdown"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "No findings." in r.text and "Systems audited: 0" in r.text
    d = _get(TestClient(fastapi_app), status="bogus", audit_scope="bogus", dev_prod_sod_enforced="maybe")
    assert d["filters"] == {"audit_scope": None, "status": None, "dev_prod_sod_enforced": None,
                            "signed_release_provenance": None, "has_unapproved_changes": None, "q": None}
    assert d["summary"]["total_systems"] == 0


def test_seeded_demo_six_systems(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        assert [r["system_code"] for r in rows] == SEED_CODES
        assert len(rows) == 6
        assert all(not str(r["system_code"]).startswith("RS-") for r in rows)
        main_src = inspect.getsource(mod.main)
        assert "seed_1680_itgc_change_cab_sod_demo(s, org, A)" in main_src
        assert main_src.index("seed_1650_insider_threat_dlp_ueba_demo(s, org, A)") < main_src.index("seed_1680_itgc_change_cab_sod_demo(s, org, A)")
    d = _get(TestClient(fastapi_app))
    m = {x["system_code"]: x for x in d["systems"]}
    s = d["summary"]
    assert s["total_systems"] == 6
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["CAB-01"]["status"] == "fail" and m["CAB-02"]["status"] == "fail"
    assert m["CAB-03"]["status"] == "warn" and m["CAB-04"]["status"] == "warn"
    assert m["CAB-05"]["status"] == "pass" and m["CAB-06"]["status"] == "pass"

    e1 = m["CAB-01"]
    assert e1["system_name"] == "Legacy Revenue & General Ledger ERP" and e1["audit_scope"] == "sox_financial"
    assert e1["dev_prod_sod_enforced"] == 0 and e1["unapproved_prod_changes"] == 3
    assert e1["emergency_retro_review_missing"] == 2 and e1["test_rollback_evidence_pct"] == 78.0
    assert e1["days_since_itgc_walkthrough"] == 135 and e1["score"] == 0
    assert _codes(d, "CAB-01") == {
        "itgc_unapproved_prod_changes": "critical",
        "itgc_dev_prod_sod_not_enforced": "critical",
        "itgc_emergency_retro_review_missing": "critical",
        "itgc_test_rollback_evidence_below_95_pct": "high",
        "itgc_signed_release_provenance_unverified": "high",
        "itgc_walkthrough_overdue_90d": "high",
        "itgc_freeze_window_not_enforced": "medium",
    }
    assert _penalties(d, "CAB-01") == {
        "itgc_unapproved_prod_changes": 35,
        "itgc_dev_prod_sod_not_enforced": 30,
        "itgc_emergency_retro_review_missing": 25,
        "itgc_test_rollback_evidence_below_95_pct": 20,
        "itgc_signed_release_provenance_unverified": 15,
        "itgc_walkthrough_overdue_90d": 15,
        "itgc_freeze_window_not_enforced": 10,
    }

    e2 = m["CAB-02"]
    assert e2["system_name"] == "Cardholder Settlement Gateway" and e2["audit_scope"] == "pci_cardholder"
    assert e2["unapproved_prod_changes"] == 1 and e2["emergency_retro_review_missing"] == 1
    assert e2["days_since_itgc_walkthrough"] == 40 and e2["score"] == 40
    assert _codes(d, "CAB-02") == {
        "itgc_unapproved_prod_changes": "critical",
        "itgc_emergency_retro_review_missing": "critical",
    }

    e3 = m["CAB-03"]
    assert e3["system_name"] == "Enterprise Contract Billing Engine" and e3["audit_scope"] == "erp_billing"
    assert e3["test_rollback_evidence_pct"] == 89.5 and e3["freeze_window_enforced"] == 0
    assert e3["days_since_itgc_walkthrough"] == 50 and e3["score"] == 70
    assert _codes(d, "CAB-03") == {
        "itgc_test_rollback_evidence_below_95_pct": "high",
        "itgc_freeze_window_not_enforced": "medium",
    }

    e4 = m["CAB-04"]
    assert e4["system_name"] == "Multi-Tenant SaaS Control Plane" and e4["audit_scope"] == "soc2_core_saas"
    assert e4["signed_release_provenance"] == 0 and e4["days_since_itgc_walkthrough"] == 115 and e4["score"] == 70
    assert _codes(d, "CAB-04") == {
        "itgc_signed_release_provenance_unverified": "high",
        "itgc_walkthrough_overdue_90d": "high",
    }

    for code, pct, days in (("CAB-05", 99.6, 25), ("CAB-06", 99.1, 30)):
        assert m[code]["score"] == 100 and m[code]["findings"] == []
        assert m[code]["test_rollback_evidence_pct"] == pct and m[code]["days_since_itgc_walkthrough"] == days
    assert m["CAB-05"]["system_name"] == "FedRAMP High Mission Portal" and m["CAB-05"]["audit_scope"] == "fedramp_prod"
    assert m["CAB-06"]["system_name"] == "Core SOX Financial Reporting Hub" and m["CAB-06"]["audit_scope"] == "sox_financial"

    assert s["unapproved_change_systems_count"] == 2 and s["total_unapproved_prod_changes"] == 4
    assert s["sod_gap_count"] == 1
    assert s["emergency_retro_gap_systems_count"] == 2 and s["total_missing_emergency_reviews"] == 3
    assert s["test_evidence_gap_count"] == 2
    assert s["provenance_gap_count"] == 2
    assert s["walkthrough_overdue_count"] == 2
    assert s["freeze_gap_count"] == 2
    assert s["avg_itgc_score"] == round((0 + 40 + 70 + 70 + 100 + 100) / 6, 1)


def test_filters(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    td.cleanup()
    client = TestClient(fastapi_app)

    def codes(**params):
        return sorted(x["system_code"] for x in _get(client, **params)["systems"])

    assert codes(audit_scope="sox_financial") == ["CAB-01", "CAB-06"]
    assert codes(audit_scope="pci_cardholder") == ["CAB-02"]
    assert codes(audit_scope="erp_billing") == ["CAB-03"]
    assert codes(audit_scope="soc2_core_saas") == ["CAB-04"]
    assert codes(audit_scope="fedramp_prod") == ["CAB-05"]
    assert codes(audit_scope="bogus") == SEED_CODES
    assert codes(status="fail") == ["CAB-01", "CAB-02"]
    assert codes(status="warn") == ["CAB-03", "CAB-04"]
    assert codes(status="pass") == ["CAB-05", "CAB-06"]
    assert codes(dev_prod_sod_enforced="false") == ["CAB-01"]
    assert codes(dev_prod_sod_enforced="true") == ["CAB-02", "CAB-03", "CAB-04", "CAB-05", "CAB-06"]
    assert codes(signed_release_provenance="false") == ["CAB-01", "CAB-04"]
    assert codes(signed_release_provenance="true") == ["CAB-02", "CAB-03", "CAB-05", "CAB-06"]
    assert codes(has_unapproved_changes="true") == ["CAB-01", "CAB-02"]
    assert codes(has_unapproved_changes="false") == ["CAB-03", "CAB-04", "CAB-05", "CAB-06"]
    assert codes(q="settlement") == ["CAB-02"]
    assert codes(q="BILLING") == ["CAB-03"]
    assert codes(q="fedramp mission portal change manager") == ["CAB-05"]
    assert codes(q="cab-0") == SEED_CODES
    d = _get(client, status="fail", has_unapproved_changes="true")
    assert d["filters"]["status"] == "fail" and d["filters"]["has_unapproved_changes"] is True
    assert d["summary"]["total_systems"] == 2


def test_markdown_rendering(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    td.cleanup()
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# SOX ITGC Change Management, Emergency CAB / Separation-of-Duties & Production Release-Gate Compliance Audit")
    for code in SEED_CODES:
        assert "| " + code + " |" in body
    assert "itgc_unapproved_prod_changes" in body
    assert "itgc_dev_prod_sod_not_enforced" in body
    assert "Days since walkthrough" in body
    for cid in CROSSWALK:
        assert "- " + cid in body


def test_scoring_rules_and_boundaries(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _system(c, "R-UNAPP", unapproved_prod_changes=2)
        _system(c, "R-SOD", dev_prod_sod_enforced=0)
        _system(c, "R-EMERG", emergency_retro_review_missing=1)
        _system(c, "R-TEST949", test_rollback_evidence_pct=94.9)
        _system(c, "R-TEST95", test_rollback_evidence_pct=95.0)
        _system(c, "R-PROV", signed_release_provenance=0)
        _system(c, "R-WT90", last_itgc_walkthrough_date=_ago(90))
        _system(c, "R-WT91", last_itgc_walkthrough_date=_ago(91))
        _system(c, "R-WT-MISS", last_itgc_walkthrough_date=None)
        _system(c, "R-WT-BAD", last_itgc_walkthrough_date="not-a-date")
        _system(c, "R-FREEZE", freeze_window_enforced=0)
        _system(c, "R-WARN85", test_rollback_evidence_pct=90.0, freeze_window_enforced=0)
        _system(c, "R-LOW", test_rollback_evidence_pct=80.0, signed_release_provenance=0,
                last_itgc_walkthrough_date=_ago(120), freeze_window_enforced=0)
        _system(c, "R-CLEAN")
    d = _get(TestClient(fastapi_app))

    o = _one(d, "R-UNAPP")
    assert _penalties(d, "R-UNAPP") == {"itgc_unapproved_prod_changes": 35}
    assert o["score"] == 65 and o["status"] == "fail" and o["has_unapproved_changes"] is True

    o = _one(d, "R-SOD")
    assert _penalties(d, "R-SOD") == {"itgc_dev_prod_sod_not_enforced": 30}
    assert _codes(d, "R-SOD") == {"itgc_dev_prod_sod_not_enforced": "critical"}
    assert o["score"] == 70 and o["status"] == "fail"

    o = _one(d, "R-EMERG")
    assert _penalties(d, "R-EMERG") == {"itgc_emergency_retro_review_missing": 25}
    assert o["score"] == 75 and o["status"] == "fail" and o["has_missing_emergency_reviews"] is True

    o = _one(d, "R-TEST949")
    assert _penalties(d, "R-TEST949") == {"itgc_test_rollback_evidence_below_95_pct": 20}
    assert o["score"] == 80 and o["status"] == "warn"
    o = _one(d, "R-TEST95")
    assert o["score"] == 100 and o["status"] == "pass" and o["findings"] == []

    o = _one(d, "R-PROV")
    assert _penalties(d, "R-PROV") == {"itgc_signed_release_provenance_unverified": 15}
    assert o["score"] == 85 and o["status"] == "warn"

    o = _one(d, "R-WT90")
    assert o["score"] == 100 and o["status"] == "pass" and o["walkthrough_overdue"] is False
    for code in ("R-WT91", "R-WT-MISS", "R-WT-BAD"):
        o = _one(d, code)
        assert _penalties(d, code) == {"itgc_walkthrough_overdue_90d": 15}, code
        assert _codes(d, code) == {"itgc_walkthrough_overdue_90d": "high"}, code
        assert o["score"] == 85 and o["status"] == "warn" and o["walkthrough_overdue"] is True
    assert _one(d, "R-WT91")["days_since_itgc_walkthrough"] == 91
    assert _one(d, "R-WT-MISS")["days_since_itgc_walkthrough"] is None

    o = _one(d, "R-FREEZE")
    assert _penalties(d, "R-FREEZE") == {"itgc_freeze_window_not_enforced": 10}
    assert _codes(d, "R-FREEZE") == {"itgc_freeze_window_not_enforced": "medium"}
    assert o["score"] == 90 and o["status"] == "warn"

    o = _one(d, "R-WARN85")
    assert o["score"] == 70 and o["status"] == "warn"

    o = _one(d, "R-LOW")
    assert o["score"] == 40 and o["status"] == "fail" and o["critical_findings"] == 0

    o = _one(d, "R-CLEAN")
    assert o["score"] == 100 and o["status"] == "pass" and o["findings"] == []


def test_finding_details_and_markdown_alias(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    td.cleanup()
    client = TestClient(fastapi_app)
    d = _get(client)
    details = {f["code"]: f["detail"] for f in _one(d, "CAB-01")["findings"]}
    assert "unapproved or out-of-band direct production changes detected" in details["itgc_unapproved_prod_changes"]
    assert "developer-to-production Separation of Duties not enforced" in details["itgc_dev_prod_sod_not_enforced"]
    assert "missing retroactive 72-hour CAB sign-off" in details["itgc_emergency_retro_review_missing"]
    assert "below 95% threshold" in details["itgc_test_rollback_evidence_below_95_pct"]
    assert "release provenance unverified" in details["itgc_signed_release_provenance_unverified"]
    assert "walkthrough overdue > 90 days" in details["itgc_walkthrough_overdue_90d"]
    assert "change-freeze window not enforced" in details["itgc_freeze_window_not_enforced"]
    for x in d["systems"]:
        for f in x["findings"]:
            assert f["crosswalk_id"] in CROSSWALK
    r = client.get(URL, params={"format": "markdown", "status": "fail"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "mmit-itgc-change-cab-sod-audit.md" in r.headers.get("content-disposition", "")
    assert "| CAB-01 |" in r.text and "| CAB-02 |" in r.text and "| CAB-05 |" not in r.text


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def test_crosswalk_ids_and_registered_in_apispec_and_sources_scrubbed(monkeypatch):
    _auth(monkeypatch)
    d = _get(TestClient(fastapi_app))
    assert d["crosswalk_ids"] == CROSSWALK
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert apispec.PUBLIC[key]["kind"] == "object"
    assert key in apispec.SINGLE_OBJECTS
    assert key in apispec._EXTRA_TREES
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index(MARKER):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1680_itgc_change_cab_sod_demo"):seed_src.index("def main(argv=None):")]
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines()
                         if "contracts/itgc-change-cab-sod-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = (ROOT / "tests/test_v1680_itgc_change_cab_sod_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
    assert "itgc-change-cab-sod-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "itgc-change-cab-sod-audit" in (ROOT / "docs/api/README.md").read_text()
