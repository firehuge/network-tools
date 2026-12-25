"""Tests for v16.50 Insider Threat Program, Privileged UEBA, DLP Egress & Dual-Person Integrity Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1650_itp_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/insider-threat-dlp-ueba-audit"
TABLE = "k_insider_threat_program_units"
BANNED = "c" + "ov"
MARKER = "# ---------------- v16.50 insider threat program"
COLUMNS = (
    "id", "org_id", "unit_code", "unit_name", "program_tier", "itso_designated", "uam_ueba_active",
    "dlp_usb_egress_blocked", "hr_preterm_soc_alerting", "dual_person_integrity", "open_exfil_alerts",
    "annual_training_pct", "last_tabletop_date", "program_lead", "notes", "created_at",
)
SUMMARY_KEYS = (
    "total_units", "pass_count", "warn_count", "fail_count", "exfil_alert_units_count",
    "total_open_exfil_alerts", "uam_gap_count", "dlp_gap_count", "itso_gap_count",
    "dual_person_gap_count", "hr_alert_gap_count", "training_gap_count", "tabletop_overdue_count",
    "avg_itp_score",
)
CROSSWALK = [
    "NIST-SP-800-53-PM-12", "NISPOM-32-CFR-117-12", "CISA-Insider-Threat-Guide",
    "ISO-27001-A6-People", "CMMC-L2-AU-AT-MP",
]
SEED_CODES = ["ITP-01", "ITP-02", "ITP-03", "ITP-04", "ITP-05", "ITP-06"]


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
    kcontracts.ensure_insider_threat_program_units_table()
    c.execute("DELETE FROM k_insider_threat_program_units")


def _unit(c, code, name="Generic Program Unit", **kw):
    row = dict(
        org_id=1, unit_code=code, unit_name=name, program_tier="enterprise_core",
        itso_designated=1, uam_ueba_active=1, dlp_usb_egress_blocked=1, hr_preterm_soc_alerting=1,
        dual_person_integrity=1, open_exfil_alerts=0, annual_training_pct=99.0,
        last_tabletop_date=_ago(30), program_lead="Example Program Lead", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_insider_threat_program_units(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["units"] if p["unit_code"] == code)


def _codes(d, code):
    return {f["code"]: f["severity"] for f in _one(d, code)["findings"]}


def _penalties(d, code):
    return {f["code"]: f["penalty"] for f in _one(d, code)["findings"]}


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1650", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows():
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    mod.seed_1650_insider_threat_dlp_ueba_demo(s, 1, {})
    mod.seed_1650_insider_threat_dlp_ueba_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute(
        "SELECT * FROM k_insider_threat_program_units ORDER BY unit_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_insider_threat_program_units(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td


def test_table_created_in_migrate_idempotently_and_static_sql():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(INSIDER_THREAT_PROGRAM_UNITS_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.INSIDER_THREAT_PROGRAM_UNITS_SCHEMA)
    scratch.executescript(kcontracts.INSIDER_THREAT_PROGRAM_UNITS_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_insider_threat_program_units)").fetchall()]
    scratch.execute("INSERT INTO k_insider_threat_program_units(org_id, unit_code, unit_name) VALUES(1, 'U-1', 'Unique One')")
    scratch.execute("INSERT INTO k_insider_threat_program_units(org_id, unit_code, unit_name) VALUES(2, 'U-1', 'Other Org')")
    try:
        scratch.execute("INSERT INTO k_insider_threat_program_units(org_id, unit_code, unit_name) VALUES(1, 'U-1', 'Unique Two')")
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
        kcontracts.ensure_insider_threat_program_units_table()
        c.execute("DROP TABLE IF EXISTS k_insider_threat_program_units")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_units"] == 0 and s["avg_itp_score"] == 100.0
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k != "avg_itp_score")
    assert d["units"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_insider_threat_program_units)").fetchall()}
    assert cols == set(COLUMNS)


def test_seeded_demo_six_units(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    with td:
        assert [r["unit_code"] for r in rows] == SEED_CODES
        assert len(rows) == 6
        assert all(not str(r["unit_code"]).startswith("RS-") for r in rows)
        main_src = inspect.getsource(mod.main)
        assert "seed_1650_insider_threat_dlp_ueba_demo(s, org, A)" in main_src
        assert main_src.index("seed_1630_physical_facility_pe_demo(s, org, A)") < main_src.index("seed_1650_insider_threat_dlp_ueba_demo(s, org, A)")
    d = _get(TestClient(fastapi_app))
    m = {x["unit_code"]: x for x in d["units"]}
    s = d["summary"]
    assert s["total_units"] == 6
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["ITP-01"]["status"] == "fail" and m["ITP-02"]["status"] == "fail"
    assert m["ITP-03"]["status"] == "warn" and m["ITP-04"]["status"] == "warn"
    assert m["ITP-05"]["status"] == "pass" and m["ITP-06"]["status"] == "pass"

    e1 = m["ITP-01"]
    assert e1["unit_name"] == "Legacy Defense Subcontract Division" and e1["program_tier"] == "cleared_defense"
    assert e1["open_exfil_alerts"] == 3 and e1["annual_training_pct"] == 74.5
    assert e1["days_since_tabletop"] == 480 and e1["score"] == 0
    assert _codes(d, "ITP-01") == {
        "itp_open_exfil_alerts": "critical",
        "itp_uam_ueba_inactive": "critical",
        "itp_dlp_usb_egress_not_blocked": "critical",
        "itp_itso_not_designated": "high",
        "itp_dual_person_integrity_missing": "high",
        "itp_hr_preterm_soc_alerting_missing": "high",
        "itp_annual_training_below_95_pct": "high",
        "itp_tabletop_overdue_365d": "medium",
    }
    assert _penalties(d, "ITP-01") == {
        "itp_open_exfil_alerts": 35,
        "itp_uam_ueba_inactive": 30,
        "itp_dlp_usb_egress_not_blocked": 25,
        "itp_itso_not_designated": 20,
        "itp_dual_person_integrity_missing": 20,
        "itp_hr_preterm_soc_alerting_missing": 15,
        "itp_annual_training_below_95_pct": 15,
        "itp_tabletop_overdue_365d": 10,
    }

    e2 = m["ITP-02"]
    assert e2["unit_name"] == "Proprietary Silicon & Firmware R&D" and e2["program_tier"] == "r_and_d_ip"
    assert e2["open_exfil_alerts"] == 1 and e2["days_since_tabletop"] == 190 and e2["score"] == 20
    assert _codes(d, "ITP-02") == {
        "itp_open_exfil_alerts": "critical",
        "itp_dlp_usb_egress_not_blocked": "critical",
        "itp_dual_person_integrity_missing": "high",
    }

    e3 = m["ITP-03"]
    assert e3["unit_name"] == "Commercial Treasury & Billing Ops" and e3["program_tier"] == "regulated_finance"
    assert e3["annual_training_pct"] == 88.0 and e3["days_since_tabletop"] == 210 and e3["score"] == 70
    assert _codes(d, "ITP-03") == {
        "itp_hr_preterm_soc_alerting_missing": "high",
        "itp_annual_training_below_95_pct": "high",
    }

    e4 = m["ITP-04"]
    assert e4["unit_name"] == "Regional Managed Services Ops" and e4["program_tier"] == "commercial_ops"
    assert e4["days_since_tabletop"] == 410 and e4["score"] == 70
    assert _codes(d, "ITP-04") == {
        "itp_dual_person_integrity_missing": "high",
        "itp_tabletop_overdue_365d": "medium",
    }

    for code, pct, days in (("ITP-05", 99.4, 60), ("ITP-06", 98.2, 95)):
        assert m[code]["score"] == 100 and m[code]["findings"] == []
        assert m[code]["annual_training_pct"] == pct and m[code]["days_since_tabletop"] == days
    assert m["ITP-05"]["unit_name"] == "Cleared Mission Systems Group" and m["ITP-05"]["program_tier"] == "cleared_defense"
    assert m["ITP-06"]["unit_name"] == "Enterprise Core Platform & Cloud" and m["ITP-06"]["program_tier"] == "enterprise_core"

    assert s["exfil_alert_units_count"] == 2 and s["total_open_exfil_alerts"] == 4
    assert s["uam_gap_count"] == 1
    assert s["dlp_gap_count"] == 2
    assert s["itso_gap_count"] == 1
    assert s["dual_person_gap_count"] == 3
    assert s["hr_alert_gap_count"] == 2
    assert s["training_gap_count"] == 2
    assert s["tabletop_overdue_count"] == 2
    assert s["avg_itp_score"] == round((0 + 20 + 70 + 70 + 100 + 100) / 6, 1)


def test_filters(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    td.cleanup()
    client = TestClient(fastapi_app)

    def codes(**params):
        return sorted(x["unit_code"] for x in _get(client, **params)["units"])

    assert codes(program_tier="cleared_defense") == ["ITP-01", "ITP-05"]
    assert codes(program_tier="r_and_d_ip") == ["ITP-02"]
    assert codes(program_tier="regulated_finance") == ["ITP-03"]
    assert codes(program_tier="commercial_ops") == ["ITP-04"]
    assert codes(program_tier="enterprise_core") == ["ITP-06"]
    assert codes(program_tier="bogus") == SEED_CODES
    assert codes(status="fail") == ["ITP-01", "ITP-02"]
    assert codes(status="warn") == ["ITP-03", "ITP-04"]
    assert codes(status="pass") == ["ITP-05", "ITP-06"]
    assert codes(uam_ueba_active="false") == ["ITP-01"]
    assert codes(uam_ueba_active="true") == ["ITP-02", "ITP-03", "ITP-04", "ITP-05", "ITP-06"]
    assert codes(dlp_usb_egress_blocked="false") == ["ITP-01", "ITP-02"]
    assert codes(dlp_usb_egress_blocked="true") == ["ITP-03", "ITP-04", "ITP-05", "ITP-06"]
    assert codes(has_open_exfil_alerts="true") == ["ITP-01", "ITP-02"]
    assert codes(has_open_exfil_alerts="false") == ["ITP-03", "ITP-04", "ITP-05", "ITP-06"]
    assert codes(q="silicon") == ["ITP-02"]
    assert codes(q="TREASURY") == ["ITP-03"]
    assert codes(q="mission systems insider threat senior official") == ["ITP-05"]
    assert codes(q="itp-0") == SEED_CODES
    d = _get(client, status="fail", has_open_exfil_alerts="true")
    assert d["filters"]["status"] == "fail" and d["filters"]["has_open_exfil_alerts"] is True
    assert d["summary"]["total_units"] == 2


def test_markdown_rendering(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    td.cleanup()
    r = TestClient(fastapi_app).get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# Insider Threat Program, Privileged UEBA, DLP Egress & Dual-Person Integrity Audit")
    for code in SEED_CODES:
        assert "| " + code + " |" in body
    assert "itp_open_exfil_alerts" in body
    assert "itp_uam_ueba_inactive" in body
    assert "days" in body.lower() or "Days since tabletop" in body
    for cid in CROSSWALK:
        assert "- " + cid in body


def test_scoring_rules_and_boundaries(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _unit(c, "R-EXFIL", open_exfil_alerts=2)
        _unit(c, "R-UAM", uam_ueba_active=0)
        _unit(c, "R-DLP", dlp_usb_egress_blocked=0)
        _unit(c, "R-ITSO", itso_designated=0)
        _unit(c, "R-DPI", dual_person_integrity=0)
        _unit(c, "R-HR", hr_preterm_soc_alerting=0)
        _unit(c, "R-TR949", annual_training_pct=94.9)
        _unit(c, "R-TR95", annual_training_pct=95.0)
        _unit(c, "R-TT365", last_tabletop_date=_ago(365))
        _unit(c, "R-TT366", last_tabletop_date=_ago(366))
        _unit(c, "R-TT-MISS", last_tabletop_date=None)
        _unit(c, "R-TT-BAD", last_tabletop_date="not-a-date")
        _unit(c, "R-SCORE", itso_designated=0, dual_person_integrity=0, hr_preterm_soc_alerting=0,
              annual_training_pct=50.0)
        _unit(c, "R-CLEAN")
    d = _get(TestClient(fastapi_app))

    o = _one(d, "R-EXFIL")
    assert _penalties(d, "R-EXFIL") == {"itp_open_exfil_alerts": 35}
    assert o["score"] == 65 and o["status"] == "fail" and o["has_open_exfil_alerts"] is True

    assert _penalties(d, "R-UAM") == {"itp_uam_ueba_inactive": 30}
    assert _codes(d, "R-UAM") == {"itp_uam_ueba_inactive": "critical"}
    assert _one(d, "R-UAM")["score"] == 70 and _one(d, "R-UAM")["status"] == "fail"

    assert _penalties(d, "R-DLP") == {"itp_dlp_usb_egress_not_blocked": 25}
    assert _one(d, "R-DLP")["score"] == 75 and _one(d, "R-DLP")["status"] == "fail"

    assert _penalties(d, "R-ITSO") == {"itp_itso_not_designated": 20}
    assert _codes(d, "R-ITSO") == {"itp_itso_not_designated": "high"}
    assert _one(d, "R-ITSO")["score"] == 80 and _one(d, "R-ITSO")["status"] == "warn"

    assert _penalties(d, "R-DPI") == {"itp_dual_person_integrity_missing": 20}
    assert _one(d, "R-DPI")["score"] == 80 and _one(d, "R-DPI")["status"] == "warn"

    assert _penalties(d, "R-HR") == {"itp_hr_preterm_soc_alerting_missing": 15}
    assert _one(d, "R-HR")["score"] == 85 and _one(d, "R-HR")["status"] == "warn"

    assert _penalties(d, "R-TR949") == {"itp_annual_training_below_95_pct": 15}
    assert _one(d, "R-TR949")["score"] == 85 and _one(d, "R-TR949")["status"] == "warn"
    assert _one(d, "R-TR95")["findings"] == [] and _one(d, "R-TR95")["status"] == "pass"

    assert _one(d, "R-TT365")["findings"] == [] and _one(d, "R-TT365")["days_since_tabletop"] == 365
    assert _one(d, "R-TT365")["status"] == "pass"
    assert _penalties(d, "R-TT366") == {"itp_tabletop_overdue_365d": 10}
    assert _codes(d, "R-TT366") == {"itp_tabletop_overdue_365d": "medium"}
    assert _one(d, "R-TT366")["days_since_tabletop"] == 366 and _one(d, "R-TT366")["score"] == 90
    assert _one(d, "R-TT366")["status"] == "warn"
    for code in ("R-TT-MISS", "R-TT-BAD"):
        miss = _one(d, code)
        assert miss["days_since_tabletop"] is None and miss["tabletop_overdue"] is True
        assert _penalties(d, code) == {"itp_tabletop_overdue_365d": 10} and miss["status"] == "warn"
    assert _one(d, "R-TT-MISS")["last_tabletop_date"] is None

    low = _one(d, "R-SCORE")
    assert low["score"] == 30 and low["critical_findings"] == 0 and low["status"] == "fail"
    assert _one(d, "R-CLEAN")["score"] == 100 and _one(d, "R-CLEAN")["status"] == "pass"

    s = d["summary"]
    assert s["total_units"] == 14
    assert s["exfil_alert_units_count"] == 1 and s["total_open_exfil_alerts"] == 2
    assert s["uam_gap_count"] == 1 and s["dlp_gap_count"] == 1
    assert s["itso_gap_count"] == 2 and s["dual_person_gap_count"] == 2
    assert s["hr_alert_gap_count"] == 2 and s["training_gap_count"] == 2
    assert s["tabletop_overdue_count"] == 3


def test_markdown_empty_org_and_unknown_filters(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
    client = TestClient(fastapi_app)
    r = client.get(URL, params={"format": "markdown"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "No findings." in r.text and "Units audited: 0" in r.text
    d = _get(client, status="bogus", program_tier="bogus", uam_ueba_active="maybe")
    assert d["filters"] == {"program_tier": None, "status": None, "uam_ueba_active": None,
                            "dlp_usb_egress_blocked": None, "has_open_exfil_alerts": None, "q": None}
    assert d["summary"]["total_units"] == 0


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
    seed_src = seed_src[seed_src.index("def seed_1650_insider_threat_dlp_ueba_demo"):seed_src.index("def main(argv=None):")]
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines()
                         if "contracts/insider-threat-dlp-ueba-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = (ROOT / "tests/test_v1650_insider_threat_dlp_ueba_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
    assert "insider-threat-dlp-ueba-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "insider-threat-dlp-ueba-audit" in (ROOT / "docs/api/README.md").read_text()
