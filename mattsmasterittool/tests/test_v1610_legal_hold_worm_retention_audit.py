"""Tests for v16.10 Legal-Hold Preservation, Spoliation-Risk & WORM Retention Compliance Auditor (FRCP Rule 37(e) / SEC 17a-4(f) / FINRA 4511 / FAR 4.7)."""
import datetime as dt
import importlib.util
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1610_legal_hold_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/legal-hold-worm-retention-audit"
TABLE = "k_legal_hold_matters"
BANNED = "c" + "ov"
COLUMNS = (
    "id", "org_id", "matter_code", "matter_name", "matter_type", "custodian_count",
    "acknowledged_custodians", "auto_delete_suspended", "worm_immutable_lock_enabled",
    "ephemeral_chat_archived", "last_reminder_date", "spoliation_alerts_open",
    "counsel_owner", "notes", "created_at",
)
SUMMARY_KEYS = (
    "total_matters", "pass_count", "warn_count", "fail_count", "total_custodians",
    "total_unacknowledged_custodians", "spoliation_matters_count", "total_spoliation_alerts",
    "autodelete_risk_count", "worm_gap_count", "ephemeral_gap_count", "reminder_overdue_count",
    "avg_preservation_score",
)
CROSSWALK = [
    "FRCP-Rule-37e-ESI", "SEC-Rule-17a-4f-WORM", "FINRA-Rule-4511",
    "FAR-4.7-Contractor-Records", "DOJ-Ephemeral-Messaging",
]
SEED_CODES = ["LHM-01", "LHM-02", "LHM-03", "LHM-04", "LHM-05", "LHM-06"]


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
    kcontracts.ensure_legal_hold_matters_table()
    c.execute("DELETE FROM k_legal_hold_matters")


def _matter(c, code, name="Generic Hold Matter", **kw):
    row = dict(
        org_id=1, matter_code=code, matter_name=name, matter_type="litigation",
        custodian_count=10, acknowledged_custodians=10, auto_delete_suspended=1,
        worm_immutable_lock_enabled=1, ephemeral_chat_archived=1,
        last_reminder_date=_shift(-30), spoliation_alerts_open=0,
        counsel_owner="Example Counsel Owner", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_legal_hold_matters(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["matters"] if p["matter_code"] == code)


def _codes(d, code):
    return {f["code"]: f["severity"] for f in _one(d, code)["findings"]}


def _penalties(d, code):
    return {f["code"]: f["penalty"] for f in _one(d, code)["findings"]}


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1610", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows():
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    mod.seed_1610_legal_hold_worm_demo(s, 1, {})
    mod.seed_1610_legal_hold_worm_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_legal_hold_matters ORDER BY matter_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_legal_hold_matters(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td


def test_migration_creates_table_and_schema_is_static():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(LEGAL_HOLD_MATTERS_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.LEGAL_HOLD_MATTERS_SCHEMA)
    scratch.executescript(kcontracts.LEGAL_HOLD_MATTERS_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_legal_hold_matters)").fetchall()]
    scratch.execute("INSERT INTO k_legal_hold_matters(org_id, matter_code, matter_name) VALUES(1, 'LHM-X', 'A')")
    scratch.execute("INSERT INTO k_legal_hold_matters(org_id, matter_code, matter_name) VALUES(2, 'LHM-X', 'B')")
    dup = False
    try:
        scratch.execute("INSERT INTO k_legal_hold_matters(org_id, matter_code, matter_name) VALUES(1, 'LHM-X', 'C')")
    except sqlite3.IntegrityError:
        dup = True
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    block = src[src.index("LEGAL_HOLD_MATTERS_SCHEMA = "):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block
    assert "{TABLE" not in block
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    main_src = seed_src[seed_src.index("def main(argv=None):"):]
    assert "seed_1610_legal_hold_worm_demo(s, org, A)" in main_src
    assert main_src.index("seed_1590_sam_license_defense_demo(s, org, A)") < main_src.index("seed_1610_legal_hold_worm_demo(s, org, A)")


def test_empty_org(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_legal_hold_matters")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_matters"] == 0 and s["avg_preservation_score"] == 100.0
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k != "avg_preservation_score")
    assert d["matters"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_legal_hold_matters)").fetchall()}
    assert cols == set(COLUMNS)


def test_seeded_demo_six_matters(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    assert [r["matter_code"] for r in rows] == SEED_CODES
    assert all(not str(r["matter_code"]).startswith("RS-") for r in rows)
    d = _get(TestClient(fastapi_app))
    m = {x["matter_code"]: x for x in d["matters"]}
    assert d["summary"]["total_matters"] == 6
    assert m["LHM-01"]["status"] == "fail" and m["LHM-02"]["status"] == "fail"
    assert m["LHM-03"]["status"] == "warn" and m["LHM-04"]["status"] == "warn"
    assert m["LHM-05"]["status"] == "pass" and m["LHM-06"]["status"] == "pass"
    s = d["summary"]
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)

    f1 = m["LHM-01"]
    assert f1["matter_name"] == "Patent Infringement Defense - Series B Core"
    assert f1["matter_type"] == "litigation"
    assert f1["custodian_count"] == 48 and f1["acknowledged_custodians"] == 39
    assert f1["unacknowledged_custodians"] == 9 and f1["custodian_ack_pct"] == 81.2
    assert f1["days_since_reminder"] == 240 and f1["spoliation_alerts_open"] == 2
    assert f1["score"] == 0
    assert _codes(d, "LHM-01") == {
        "legal_hold_spoliation_alerts_open": "critical",
        "legal_hold_auto_delete_not_suspended": "critical",
        "legal_hold_worm_immutable_lock_missing": "critical",
        "legal_hold_custodians_unacknowledged": "high",
        "legal_hold_ephemeral_chat_not_archived": "high",
        "legal_hold_custodian_reminder_overdue": "medium",
    }
    assert _penalties(d, "LHM-01") == {
        "legal_hold_spoliation_alerts_open": 35,
        "legal_hold_auto_delete_not_suspended": 30,
        "legal_hold_worm_immutable_lock_missing": 25,
        "legal_hold_custodians_unacknowledged": 20,
        "legal_hold_ephemeral_chat_not_archived": 15,
        "legal_hold_custodian_reminder_overdue": 10,
    }
    f2 = m["LHM-02"]
    assert f2["matter_name"] == "Broker-Dealer Off-Channel Comms Inquiry"
    assert f2["matter_type"] == "sec_finra_books"
    assert f2["custodian_count"] == 120 and f2["unacknowledged_custodians"] == 0 and f2["custodian_ack_pct"] == 100.0
    assert f2["days_since_reminder"] == 90 and f2["spoliation_alerts_open"] == 1
    assert f2["score"] == 25 and f2["status"] == "fail"
    assert _penalties(d, "LHM-02") == {
        "legal_hold_spoliation_alerts_open": 35,
        "legal_hold_worm_immutable_lock_missing": 25,
        "legal_hold_ephemeral_chat_not_archived": 15,
    }
    f3 = m["LHM-03"]
    assert f3["matter_name"] == "Subcontractor Cost-Accounting Inquiry"
    assert f3["matter_type"] == "far_contract_records"
    assert f3["unacknowledged_custodians"] == 4 and f3["custodian_ack_pct"] == 84.0
    assert f3["days_since_reminder"] == 210 and f3["score"] == 70
    assert _codes(d, "LHM-03") == {
        "legal_hold_custodians_unacknowledged": "high",
        "legal_hold_custodian_reminder_overdue": "medium",
    }
    f4 = m["LHM-04"]
    assert f4["matter_name"] == "Antitrust Supply-Chain Subpoena"
    assert f4["matter_type"] == "regulatory_inquiry"
    assert f4["days_since_reminder"] == 60 and f4["score"] == 85 and f4["status"] == "warn"
    assert _codes(d, "LHM-04") == {"legal_hold_ephemeral_chat_not_archived": "high"}
    for code, cust, days in (("LHM-05", 85, 35), ("LHM-06", 18, 20)):
        x = m[code]
        assert x["score"] == 100 and x["findings"] == [] and x["status"] == "pass"
        assert x["custodian_count"] == cust and x["days_since_reminder"] == days
        assert x["custodian_ack_pct"] == 100.0 and x["unacknowledged_custodians"] == 0
    assert m["LHM-05"]["matter_name"] == "Annual SEC 17a-4(f) Trading Archive"
    assert m["LHM-05"]["matter_type"] == "sec_finra_books"
    assert m["LHM-06"]["matter_name"] == "Federal Prime Contract Closeout Hold"
    assert m["LHM-06"]["matter_type"] == "far_contract_records"

    assert s["total_custodians"] == 48 + 120 + 25 + 60 + 85 + 18
    assert s["total_unacknowledged_custodians"] == 9 + 4
    assert s["spoliation_matters_count"] == 2
    assert s["total_spoliation_alerts"] == 3
    assert s["autodelete_risk_count"] == 1
    assert s["worm_gap_count"] == 2
    assert s["ephemeral_gap_count"] == 3
    assert s["reminder_overdue_count"] == 2
    assert s["avg_preservation_score"] == round((0 + 25 + 70 + 85 + 100 + 100) / 6, 1)


def test_all_six_filters(monkeypatch):
    _auth(monkeypatch)
    _seed_demo_rows()
    client = TestClient(fastapi_app)
    d = _get(client, matter_type="SEC_FINRA_BOOKS")
    assert d["filters"]["matter_type"] == "sec_finra_books"
    assert [x["matter_code"] for x in d["matters"]] == ["LHM-02", "LHM-05"]
    d = _get(client, matter_type="far-contract-records")
    assert [x["matter_code"] for x in d["matters"]] == ["LHM-03", "LHM-06"]
    d = _get(client, matter_type="litigation")
    assert [x["matter_code"] for x in d["matters"]] == ["LHM-01"]
    d = _get(client, matter_type="regulatory_inquiry")
    assert [x["matter_code"] for x in d["matters"]] == ["LHM-04"]
    d = _get(client, matter_type="internal_investigation")
    assert d["matters"] == []
    for st, codes in (("FAIL", ["LHM-01", "LHM-02"]), ("warn", ["LHM-03", "LHM-04"]), ("pass", ["LHM-05", "LHM-06"])):
        d = _get(client, status=st)
        assert sorted(x["matter_code"] for x in d["matters"]) == codes
    d = _get(client, auto_delete_suspended="true")
    assert d["filters"]["auto_delete_suspended"] is True
    assert sorted(x["matter_code"] for x in d["matters"]) == ["LHM-02", "LHM-03", "LHM-04", "LHM-05", "LHM-06"]
    d = _get(client, auto_delete_suspended="false")
    assert d["filters"]["auto_delete_suspended"] is False
    assert [x["matter_code"] for x in d["matters"]] == ["LHM-01"]
    d = _get(client, worm_immutable_lock_enabled="true")
    assert d["filters"]["worm_immutable_lock_enabled"] is True
    assert sorted(x["matter_code"] for x in d["matters"]) == ["LHM-03", "LHM-04", "LHM-05", "LHM-06"]
    d = _get(client, worm_immutable_lock_enabled="false")
    assert [x["matter_code"] for x in d["matters"]] == ["LHM-01", "LHM-02"]
    d = _get(client, has_spoliation_alerts="true")
    assert d["filters"]["has_spoliation_alerts"] is True
    assert [x["matter_code"] for x in d["matters"]] == ["LHM-01", "LHM-02"]
    d = _get(client, has_spoliation_alerts="false")
    assert sorted(x["matter_code"] for x in d["matters"]) == ["LHM-03", "LHM-04", "LHM-05", "LHM-06"]
    d = _get(client, q="antitrust")
    assert [x["matter_code"] for x in d["matters"]] == ["LHM-04"]
    d = _get(client, q="BROKER-DEALER REGULATORY COUNSEL")
    assert [x["matter_code"] for x in d["matters"]] == ["LHM-02"]
    d = _get(client, q="lhm-0")
    assert d["summary"]["total_matters"] == 6
    d = _get(client, q="federal prime closeout counsel")
    assert [x["matter_code"] for x in d["matters"]] == ["LHM-06"]
    d = _get(client, matter_type="bogus", status="bogus", auto_delete_suspended="maybe")
    assert d["summary"]["total_matters"] == 6
    d = _get(client, status="fail", worm_immutable_lock_enabled="false", auto_delete_suspended="false")
    assert [x["matter_code"] for x in d["matters"]] == ["LHM-01"]


def test_markdown_rendering(monkeypatch):
    _auth(monkeypatch)
    _seed_demo_rows()
    client = TestClient(fastapi_app)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    assert "legal-hold-worm-retention-audit.md" in r.headers.get("content-disposition", "")
    body = r.text
    assert body.startswith("# Legal-Hold Preservation, Spoliation-Risk & WORM Retention Compliance Audit")
    for code in SEED_CODES:
        assert code in body
    assert "## Summary" in body and "## Matters" in body and "## Findings" in body and "## Crosswalk" in body
    assert "[CRITICAL] LHM-01 legal_hold_spoliation_alerts_open" in body
    assert "[CRITICAL] LHM-02 legal_hold_worm_immutable_lock_missing" in body
    assert "[HIGH] LHM-04 legal_hold_ephemeral_chat_not_archived" in body
    assert "[MEDIUM] LHM-03 legal_hold_custodian_reminder_overdue" in body
    for cid in CROSSWALK:
        assert f"- {cid}" in body
    assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "status": "pass"})
    assert "LHM-05" in r.text and "LHM-01" not in r.text
    with conn() as c:
        _reset(c)
    r = client.get(URL, params={"format": "markdown"})
    assert r.status_code == 200
    assert "No findings." in r.text


def test_scoring_rules_each_finding(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _matter(c, "R-OK")
        _matter(c, "R-SPOL", spoliation_alerts_open=3)
        _matter(c, "R-AUTO", auto_delete_suspended=0)
        _matter(c, "R-WORM", worm_immutable_lock_enabled=0)
        _matter(c, "R-ACK", custodian_count=10, acknowledged_custodians=7)
        _matter(c, "R-EPH", ephemeral_chat_archived=0)
        _matter(c, "R-REM", last_reminder_date=_shift(-181))
        _matter(c, "R-REM180", last_reminder_date=_shift(-180))
        _matter(c, "R-NOREM", last_reminder_date=None)
        _matter(c, "R-ZERO", custodian_count=0, acknowledged_custodians=0)
        _matter(c, "R-HIGHPAIR", custodian_count=4, acknowledged_custodians=3, ephemeral_chat_archived=0)
        _matter(c, "R-MEDHIGH", ephemeral_chat_archived=0, last_reminder_date=_shift(-400))
    d = _get(TestClient(fastapi_app))
    m = {x["matter_code"]: x for x in d["matters"]}
    assert m["R-OK"]["score"] == 100 and m["R-OK"]["status"] == "pass" and m["R-OK"]["findings"] == []
    assert m["R-SPOL"]["score"] == 65 and m["R-SPOL"]["status"] == "fail"
    assert _codes(d, "R-SPOL") == {"legal_hold_spoliation_alerts_open": "critical"}
    assert m["R-SPOL"]["has_spoliation_alerts"] is True
    assert m["R-AUTO"]["score"] == 70 and m["R-AUTO"]["status"] == "fail"
    assert _codes(d, "R-AUTO") == {"legal_hold_auto_delete_not_suspended": "critical"}
    assert m["R-WORM"]["score"] == 75 and m["R-WORM"]["status"] == "fail"
    assert _codes(d, "R-WORM") == {"legal_hold_worm_immutable_lock_missing": "critical"}
    assert m["R-ACK"]["score"] == 80 and m["R-ACK"]["status"] == "warn"
    assert m["R-ACK"]["unacknowledged_custodians"] == 3 and m["R-ACK"]["custodian_ack_pct"] == 70.0
    assert _codes(d, "R-ACK") == {"legal_hold_custodians_unacknowledged": "high"}
    assert m["R-EPH"]["score"] == 85 and m["R-EPH"]["status"] == "warn"
    assert _codes(d, "R-EPH") == {"legal_hold_ephemeral_chat_not_archived": "high"}
    assert m["R-REM"]["score"] == 90 and m["R-REM"]["status"] == "warn" and m["R-REM"]["days_since_reminder"] == 181
    assert _codes(d, "R-REM") == {"legal_hold_custodian_reminder_overdue": "medium"}
    assert m["R-REM180"]["score"] == 100 and m["R-REM180"]["status"] == "pass"
    assert m["R-REM180"]["days_since_reminder"] == 180 and m["R-REM180"]["reminder_overdue"] is False
    assert m["R-NOREM"]["score"] == 90 and m["R-NOREM"]["status"] == "warn"
    assert m["R-NOREM"]["days_since_reminder"] is None and m["R-NOREM"]["last_reminder_date"] is None
    assert m["R-ZERO"]["custodian_ack_pct"] == 100.0 and m["R-ZERO"]["status"] == "pass"
    assert m["R-HIGHPAIR"]["score"] == 65 and m["R-HIGHPAIR"]["status"] == "warn"
    assert m["R-MEDHIGH"]["score"] == 75 and m["R-MEDHIGH"]["status"] == "warn"
    for x in d["matters"]:
        for f in x["findings"]:
            assert f["crosswalk_id"] in CROSSWALK
            assert f["severity"] in ("critical", "high", "medium")


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def test_table_recreation_after_drop(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _matter(c, "D-01")
        c.execute("DROP TABLE k_legal_hold_matters")
    d = _get(TestClient(fastapi_app))
    assert d["summary"]["total_matters"] == 0
    kcontracts.ensure_legal_hold_matters_table()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_legal_hold_matters)").fetchall()}
    assert cols == set(COLUMNS)


def test_crosswalk_ids_and_registered_in_apispec_and_sources_scrubbed(monkeypatch):
    _auth(monkeypatch)
    d = _get(TestClient(fastapi_app))
    assert d["crosswalk_ids"] == CROSSWALK
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert apispec.PUBLIC[key]["kind"] == "object"
    assert key in apispec.SINGLE_OBJECTS
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index("LEGAL_HOLD_MATTERS_SCHEMA = "):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1610_legal_hold_worm_demo"):seed_src.index("def main(argv=None):")]
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines() if "contracts/legal-hold-worm-retention-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = (ROOT / "tests/test_v1610_legal_hold_worm_retention_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
    assert "legal-hold-worm-retention-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "legal-hold-worm-retention-audit" in (ROOT / "docs/api/README.md").read_text()
