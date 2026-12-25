"""Tests for v14.20 CISA CIRCIA (72h Substantial Cyber Incident / 24h Ransom Payment) & TSA Critical-Infrastructure Security Directive (CIP/CAP & 2-Year Evidence Preservation) Auditor."""
import datetime as dt
import importlib.util
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1420_circia_tsa_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/circia-tsa-72h-incident-audit"
TABLE = "k_circia_tsa_ci_entities"
BANNED = "c" + "ov"
COLUMNS = (
    "id", "org_id", "entity_code", "entity_name", "ci_sector", "tsa_directive_applicable",
    "cisa_coordinator_designated", "incident_report_sla_hours", "ransom_report_sla_hours",
    "evidence_retention_months", "cip_approved", "cap_last_audit_date", "unreported_substantial_incidents",
    "unreported_ransom_payments", "ot_it_segmentation_verified", "owner_name", "notes", "created_at",
)
SUMMARY_KEYS = (
    "total_entities", "pass_count", "warn_count", "fail_count", "tsa_applicable_count",
    "unreported_incidents_total", "unreported_ransom_total", "incident_sla_breach_count",
    "ransom_sla_breach_count", "retention_shortfall_count", "missing_coordinator_count",
    "unapproved_cip_count", "overdue_cap_count", "ot_it_gap_count", "avg_readiness_score",
)
CROSSWALK = [
    "CIRCIA-6USC681b-72h-Incident", "CIRCIA-6USC681b-24h-Ransom", "CIRCIA-24Mo-Preservation",
    "TSA-SD-Pipeline-Rail-Aviation", "CISA-CPG-v1.0.1-OT-IT",
]
SEED_CODES = ["CIRC-01", "CIRC-02", "CIRC-03", "CIRC-04", "CIRC-05", "CIRC-06"]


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
    kcontracts.ensure_circia_tsa_ci_table()
    c.execute("DELETE FROM k_circia_tsa_ci_entities")


def _ent(c, code, name="Generic Critical Infrastructure Entity", **kw):
    row = dict(
        org_id=1, entity_code=code, entity_name=name, ci_sector="energy_pipeline", tsa_directive_applicable=0,
        cisa_coordinator_designated=1, incident_report_sla_hours=48, ransom_report_sla_hours=24,
        evidence_retention_months=24, cip_approved=1, cap_last_audit_date=_shift(-30),
        unreported_substantial_incidents=0, unreported_ransom_payments=0, ot_it_segmentation_verified=1,
        owner_name="Example Infrastructure Owner", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_circia_tsa_ci_entities(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["entities"] if p["entity_code"] == code)


def _codes(d, code):
    return {f["code"]: f["severity"] for f in _one(d, code)["findings"]}


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1420", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows():
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    mod.seed_1420_circia_tsa_ci_demo(s, 1, {})
    mod.seed_1420_circia_tsa_ci_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_circia_tsa_ci_entities ORDER BY entity_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_circia_tsa_ci_entities(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td


def test_migration_creates_table_and_schema_is_static():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(CIRCIA_TSA_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.CIRCIA_TSA_SCHEMA)
    scratch.executescript(kcontracts.CIRCIA_TSA_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_circia_tsa_ci_entities)").fetchall()]
    scratch.execute("INSERT INTO k_circia_tsa_ci_entities(org_id, entity_code, entity_name) VALUES(1, 'CIRC-X', 'A')")
    scratch.execute("INSERT INTO k_circia_tsa_ci_entities(org_id, entity_code, entity_name) VALUES(2, 'CIRC-X', 'B')")
    dup = False
    try:
        scratch.execute("INSERT INTO k_circia_tsa_ci_entities(org_id, entity_code, entity_name) VALUES(1, 'CIRC-X', 'C')")
    except sqlite3.IntegrityError:
        dup = True
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    block = src[src.index("CIRCIA_TSA_SCHEMA = "):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block
    assert "{TABLE" not in block


def test_empty_org(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_circia_tsa_ci_entities")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_entities"] == 0 and s["avg_readiness_score"] == 100.0
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k != "avg_readiness_score")
    assert d["entities"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_circia_tsa_ci_entities)").fetchall()}
    assert cols == set(COLUMNS)


def test_seeded_demo_six_entities(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    assert [r["entity_code"] for r in rows] == SEED_CODES
    assert all(not str(r["entity_code"]).startswith("RS-") for r in rows)
    d = _get(TestClient(fastapi_app))
    m = {x["entity_code"]: x for x in d["entities"]}
    assert d["summary"]["total_entities"] == 6
    assert m["CIRC-01"]["status"] == "fail" and m["CIRC-02"]["status"] == "fail"
    assert m["CIRC-03"]["status"] == "warn" and m["CIRC-04"]["status"] == "warn"
    assert m["CIRC-05"]["status"] == "pass" and m["CIRC-06"]["status"] == "pass"
    s = d["summary"]
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["CIRC-01"]["entity_name"] == "GulfLine Midstream Pipeline LP"
    assert m["CIRC-01"]["ci_sector"] == "energy_pipeline" and m["CIRC-01"]["tsa_directive_applicable"] == 1
    assert m["CIRC-01"]["unreported_substantial_incidents"] == 1 and m["CIRC-01"]["incident_report_sla_hours"] == 36
    assert m["CIRC-01"]["evidence_retention_months"] == 12 and m["CIRC-01"]["cip_approved"] == 0
    assert m["CIRC-01"]["ot_it_segmentation_verified"] == 0 and m["CIRC-01"]["score"] == 0
    assert _codes(d, "CIRC-01") == {
        "unreported_substantial_cyber_incident": "critical",
        "tsa_incident_reporting_sla_exceeds_24h": "critical",
        "incident_evidence_retention_below_24_months": "high",
        "cybersecurity_implementation_plan_unapproved": "high",
        "ot_it_boundary_segmentation_unverified": "high",
    }
    assert m["CIRC-02"]["entity_name"] == "Heartland Freight Rail Authority"
    assert m["CIRC-02"]["ci_sector"] == "rail_transit" and m["CIRC-02"]["unreported_ransom_payments"] == 1
    assert m["CIRC-02"]["ransom_report_sla_hours"] == 48 and m["CIRC-02"]["cisa_coordinator_designated"] == 0
    assert m["CIRC-02"]["days_since_cap_audit"] == 440 and m["CIRC-02"]["score"] == 15
    assert _codes(d, "CIRC-02") == {
        "unreported_ransom_payment": "critical",
        "circia_ransom_reporting_sla_exceeds_24h": "high",
        "cybersecurity_coordinator_unassigned": "high",
        "cap_annual_audit_overdue": "high",
    }
    assert m["CIRC-03"]["entity_name"] == "Cascade Regional Water District"
    assert m["CIRC-03"]["tsa_directive_applicable"] == 0 and m["CIRC-03"]["incident_report_sla_hours"] == 48
    assert m["CIRC-03"]["days_since_cap_audit"] == 395 and m["CIRC-03"]["score"] == 70
    assert _codes(d, "CIRC-03") == {"cap_annual_audit_overdue": "high", "ot_it_boundary_segmentation_unverified": "high"}
    assert m["CIRC-04"]["entity_name"] == "PacificPort Container Terminal"
    assert m["CIRC-04"]["ci_sector"] == "maritime" and m["CIRC-04"]["evidence_retention_months"] == 18
    assert m["CIRC-04"]["days_since_cap_audit"] == 120 and m["CIRC-04"]["score"] == 80
    assert _codes(d, "CIRC-04") == {"incident_evidence_retention_below_24_months": "high"}
    assert m["CIRC-05"]["entity_name"] == "SkyBridge International Airport Ops"
    assert m["CIRC-05"]["score"] == 100 and m["CIRC-05"]["days_since_cap_audit"] == 60 and m["CIRC-05"]["findings"] == []
    assert m["CIRC-06"]["entity_name"] == "IronForge Defense Fabrication Corp"
    assert m["CIRC-06"]["ci_sector"] == "dib_federal" and m["CIRC-06"]["score"] == 100
    assert m["CIRC-06"]["days_since_cap_audit"] == 45 and m["CIRC-06"]["findings"] == []
    assert s["tsa_applicable_count"] == 4
    assert s["unreported_incidents_total"] == 1 and s["unreported_ransom_total"] == 1
    assert s["incident_sla_breach_count"] == 1 and s["ransom_sla_breach_count"] == 1
    assert s["retention_shortfall_count"] == 2 and s["missing_coordinator_count"] == 1
    assert s["unapproved_cip_count"] == 1 and s["overdue_cap_count"] == 2 and s["ot_it_gap_count"] == 2
    assert s["avg_readiness_score"] == round((0 + 15 + 70 + 80 + 100 + 100) / 6, 1)
    main_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    main_src = main_src[main_src.index("def main(argv=None):"):]
    assert "seed_1420_circia_tsa_ci_demo(s, org, A)" in main_src
    assert main_src.index("seed_1350_gdpr_cpra_privacy_demo(s, org, A)") < main_src.index("seed_1420_circia_tsa_ci_demo(s, org, A)")
    td.cleanup()


def test_scoring_rules(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _ent(c, "E-OK")
        _ent(c, "E-UNREP-INC", unreported_substantial_incidents=1)
        _ent(c, "E-UNREP-RANSOM", unreported_ransom_payments=2)
        _ent(c, "E-TSA-25", tsa_directive_applicable=1, incident_report_sla_hours=25)
        _ent(c, "E-TSA-24", tsa_directive_applicable=1, incident_report_sla_hours=24)
        _ent(c, "E-CIRCIA-73", incident_report_sla_hours=73)
        _ent(c, "E-CIRCIA-72", incident_report_sla_hours=72)
        _ent(c, "E-RANSOM-25", ransom_report_sla_hours=25)
        _ent(c, "E-RET-23", evidence_retention_months=23)
        _ent(c, "E-COORD", cisa_coordinator_designated=0)
        _ent(c, "E-CIP", cip_approved=0)
        _ent(c, "E-CAP-MISS", cap_last_audit_date=None)
        _ent(c, "E-CAP-366", cap_last_audit_date=_shift(-366))
        _ent(c, "E-CAP-365", cap_last_audit_date=_shift(-365))
        _ent(c, "E-OTIT", ot_it_segmentation_verified=0)
    d = _get(TestClient(fastapi_app))
    ok = _one(d, "E-OK")
    assert ok["score"] == 100 and ok["status"] == "pass" and ok["findings"] == []
    x = _one(d, "E-UNREP-INC")
    assert _codes(d, "E-UNREP-INC") == {"unreported_substantial_cyber_incident": "critical"}
    assert x["score"] == 65 and x["status"] == "fail"
    x = _one(d, "E-UNREP-RANSOM")
    assert _codes(d, "E-UNREP-RANSOM") == {"unreported_ransom_payment": "critical"}
    assert x["score"] == 65 and x["status"] == "fail" and x["unreported_ransom_payments"] == 2
    x = _one(d, "E-TSA-25")
    assert _codes(d, "E-TSA-25") == {"tsa_incident_reporting_sla_exceeds_24h": "critical"}
    assert x["score"] == 75 and x["status"] == "fail" and x["incident_sla_target_hours"] == 24
    assert _codes(d, "E-TSA-24") == {}
    x = _one(d, "E-CIRCIA-73")
    assert _codes(d, "E-CIRCIA-73") == {"circia_incident_reporting_sla_exceeds_72h": "critical"}
    assert x["score"] == 75 and x["status"] == "fail" and x["incident_sla_target_hours"] == 72
    assert _codes(d, "E-CIRCIA-72") == {}
    x = _one(d, "E-RANSOM-25")
    assert _codes(d, "E-RANSOM-25") == {"circia_ransom_reporting_sla_exceeds_24h": "high"}
    assert x["score"] == 80 and x["status"] == "warn"
    x = _one(d, "E-RET-23")
    assert _codes(d, "E-RET-23") == {"incident_evidence_retention_below_24_months": "high"}
    assert x["score"] == 80 and x["status"] == "warn"
    x = _one(d, "E-COORD")
    assert _codes(d, "E-COORD") == {"cybersecurity_coordinator_unassigned": "high"}
    assert x["score"] == 85 and x["status"] == "warn"
    x = _one(d, "E-CIP")
    assert _codes(d, "E-CIP") == {"cybersecurity_implementation_plan_unapproved": "high"}
    assert x["score"] == 80 and x["status"] == "warn"
    assert _codes(d, "E-CAP-MISS") == {"cap_annual_audit_overdue": "high"}
    assert _one(d, "E-CAP-MISS")["days_since_cap_audit"] is None
    x = _one(d, "E-CAP-366")
    assert _codes(d, "E-CAP-366") == {"cap_annual_audit_overdue": "high"} and x["days_since_cap_audit"] == 366
    assert x["score"] == 85 and x["status"] == "warn"
    assert _codes(d, "E-CAP-365") == {} and _one(d, "E-CAP-365")["days_since_cap_audit"] == 365
    x = _one(d, "E-OTIT")
    assert _codes(d, "E-OTIT") == {"ot_it_boundary_segmentation_unverified": "high"}
    assert x["score"] == 85 and x["status"] == "warn"
    for p in d["entities"]:
        assert p["score"] == max(0, 100 - sum(f["penalty"] for f in p["findings"]))
        assert 0 <= p["score"] <= 100
        for f in p["findings"]:
            assert f["crosswalk_id"] in CROSSWALK


def test_score_below_60_without_critical_fails(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _ent(c, "E-LOW", ransom_report_sla_hours=48, evidence_retention_months=6, cip_approved=0, cisa_coordinator_designated=0)
    x = _one(_get(TestClient(fastapi_app)), "E-LOW")
    assert x["critical_findings"] == 0 and x["score"] == 25 and x["status"] == "fail"


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    _seed_demo_rows()[2].cleanup()
    client = TestClient(fastapi_app)
    d = _get(client, ci_sector="ENERGY-PIPELINE")
    assert d["filters"]["ci_sector"] == "energy_pipeline"
    assert [x["entity_code"] for x in d["entities"]] == ["CIRC-01"]
    for sec, code in (("aviation", "CIRC-05"), ("rail transit", "CIRC-02"), ("maritime", "CIRC-04"),
                      ("water_wastewater", "CIRC-03"), ("dib_federal", "CIRC-06")):
        d = _get(client, ci_sector=sec)
        assert [x["entity_code"] for x in d["entities"]] == [code]
    for st, codes in (("FAIL", ["CIRC-01", "CIRC-02"]), ("warn", ["CIRC-03", "CIRC-04"]), ("pass", ["CIRC-05", "CIRC-06"])):
        d = _get(client, status=st)
        assert sorted(x["entity_code"] for x in d["entities"]) == codes
    d = _get(client, tsa_directive_applicable="true")
    assert d["filters"]["tsa_directive_applicable"] is True
    assert sorted(x["entity_code"] for x in d["entities"]) == ["CIRC-01", "CIRC-02", "CIRC-04", "CIRC-05"]
    d = _get(client, tsa_directive_applicable="false")
    assert sorted(x["entity_code"] for x in d["entities"]) == ["CIRC-03", "CIRC-06"]
    d = _get(client, cip_approved="true")
    assert d["filters"]["cip_approved"] is True
    assert sorted(x["entity_code"] for x in d["entities"]) == ["CIRC-02", "CIRC-03", "CIRC-04", "CIRC-05", "CIRC-06"]
    d = _get(client, cip_approved="false")
    assert [x["entity_code"] for x in d["entities"]] == ["CIRC-01"]
    d = _get(client, has_unreported_incident="true")
    assert d["filters"]["has_unreported_incident"] is True
    assert [x["entity_code"] for x in d["entities"]] == ["CIRC-01"]
    d = _get(client, has_unreported_incident="false")
    assert sorted(x["entity_code"] for x in d["entities"]) == ["CIRC-02", "CIRC-03", "CIRC-04", "CIRC-05", "CIRC-06"]
    d = _get(client, q="gulfline")
    assert [x["entity_code"] for x in d["entities"]] == ["CIRC-01"]
    d = _get(client, q="HEARTLAND RAIL SECURITY")
    assert [x["entity_code"] for x in d["entities"]] == ["CIRC-02"]
    d = _get(client, q="circ-0")
    assert d["summary"]["total_entities"] == 6
    d = _get(client, q="airport ops")
    assert [x["entity_code"] for x in d["entities"]] == ["CIRC-05"]
    d = _get(client, ci_sector="bogus", status="bogus", cip_approved="maybe")
    assert d["summary"]["total_entities"] == 6
    d = _get(client, tsa_directive_applicable="true", status="pass")
    assert [x["entity_code"] for x in d["entities"]] == ["CIRC-05"]
    assert d["summary"]["pass_count"] == 1


def test_markdown_rendering(monkeypatch):
    _auth(monkeypatch)
    _seed_demo_rows()[2].cleanup()
    client = TestClient(fastapi_app)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    assert "circia-tsa-72h-incident-audit.md" in r.headers.get("content-disposition", "")
    body = r.text
    for code in SEED_CODES:
        assert code in body
    assert "GulfLine Midstream Pipeline LP" in body
    assert "unreported_substantial_cyber_incident" in body
    assert "unreported_ransom_payment" in body
    assert "tsa_incident_reporting_sla_exceeds_24h" in body
    assert "incident_evidence_retention_below_24_months" in body
    for cid in CROSSWALK:
        assert cid in body
    assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "status": "pass"})
    assert "CIRC-05" in r.text and "CIRC-01" not in r.text


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def test_table_recreation_after_drop(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _ent(c, "E-01")
        c.execute("DROP TABLE k_circia_tsa_ci_entities")
    d = _get(TestClient(fastapi_app))
    assert d["summary"]["total_entities"] == 0
    kcontracts.ensure_circia_tsa_ci_table()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_circia_tsa_ci_entities)").fetchall()}
    assert cols == set(COLUMNS)


def test_crosswalk_ids_and_registered_in_apispec_and_sources_scrubbed(monkeypatch):
    _auth(monkeypatch)
    d = _get(TestClient(fastapi_app))
    assert d["crosswalk_ids"] == CROSSWALK
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert key in apispec.SINGLE_OBJECTS
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index("CIRCIA_TSA_SCHEMA = "):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1420_circia_tsa_ci_demo"):seed_src.index("def main(argv=None):")]
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines() if "contracts/circia-tsa-72h-incident-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = (ROOT / "tests/test_v1420_circia_tsa_72h_incident_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
    assert "circia-tsa-72h-incident-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "circia-tsa-72h-incident-audit" in (ROOT / "docs/api/README.md").read_text()
