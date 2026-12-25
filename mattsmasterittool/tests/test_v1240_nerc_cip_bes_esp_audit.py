"""Tests for v12.40 NERC CIP (CIP-002 through CIP-014) BES Cyber System, ESP/PSP, 35-Day Patch Evaluation and CIP-013 Supply-Chain Risk Auditor."""
import datetime as dt
import importlib.util
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1240_nerc_cip_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/nerc-cip-bes-esp-audit"
TABLE = "k_nerc_cip_bes_systems"
BANNED = "c" + "ov"
COLUMNS = (
    "id", "org_id", "contract_id", "system_code", "system_name", "regional_entity", "impact_rating",
    "cip_senior_manager_approved_date", "esp_isolated", "psp_badge_logged", "ira_mfa_encrypted",
    "last_patch_eval_date", "overdue_patch_mitigations", "last_pra_review_date", "unrevoked_term_access_count",
    "last_restoration_test_date", "last_baseline_change_verified_date", "unapproved_tca_media_events",
    "cip013_supply_chain_reviewed_date", "cip008_incident_report_hours", "system_owner", "notes",
    "created_at", "updated_at",
)
SUMMARY_KEYS = (
    "total_systems", "pass_count", "warn_count", "fail_count", "avg_score", "high_impact_count",
    "esp_gap_count", "patch_overdue_count", "term_revocation_breach_count", "tca_violation_count",
    "impact_breakdown",
)
CROSSWALK = ["NERC CIP-002..CIP-014", "NIST SP 800-82 Rev 3", "NIST SP 800-53 Rev 5", "IEC 62443", "TSA Pipeline/Energy Directives"]
SEED_NAMES = [
    "Cascade 500kV Substation EMS", "Highplains Transmission SCADA", "Redrock Generation Control Center",
    "Northstar Hydro Microgrid", "Silvercreek Balancing Authority", "Timberline Blackstart Dispatch",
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
    kcontracts.ensure_nerc_cip_bes_table()
    c.execute("DELETE FROM k_nerc_cip_bes_systems")


def _sys(c, code, name="Generic BES Cyber System", **kw):
    row = dict(
        org_id=1, contract_id=None, system_code=code, system_name=name,
        regional_entity="WECC", impact_rating="high",
        cip_senior_manager_approved_date=_shift(-100),
        esp_isolated=1, psp_badge_logged=1, ira_mfa_encrypted=1,
        last_patch_eval_date=_shift(-10), overdue_patch_mitigations=0,
        last_pra_review_date=_shift(-100), unrevoked_term_access_count=0,
        last_restoration_test_date=_shift(-100), last_baseline_change_verified_date=_shift(-10),
        unapproved_tca_media_events=0, cip013_supply_chain_reviewed_date=_shift(-100),
        cip008_incident_report_hours=1, system_owner="Example Owner", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_nerc_cip_bes_systems(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _seed_portfolio(c):
    _reset(c)
    _sys(c, "N-01")
    _sys(c, "N-02", esp_isolated=0)
    _sys(c, "N-03", psp_badge_logged=0, impact_rating="medium_erc", regional_entity="SERC")
    _sys(c, "N-04", ira_mfa_encrypted=0, impact_rating="medium", regional_entity="RF")
    _sys(c, "N-05", impact_rating="low", regional_entity="MRO", esp_isolated=0, psp_badge_logged=0, ira_mfa_encrypted=0)
    _sys(c, "N-06", last_patch_eval_date=None)
    _sys(c, "N-07", last_patch_eval_date=_shift(-36))
    _sys(c, "N-08", last_patch_eval_date=_shift(-35))
    _sys(c, "N-09", last_patch_eval_date=_shift(-29))
    _sys(c, "N-10", last_patch_eval_date=_shift(-28))
    _sys(c, "N-11", overdue_patch_mitigations=2)
    _sys(c, "N-12", unrevoked_term_access_count=1)
    _sys(c, "N-13", unapproved_tca_media_events=3)
    _sys(c, "N-14", last_restoration_test_date=None)
    _sys(c, "N-15", last_restoration_test_date=_shift(-456))
    _sys(c, "N-16", last_restoration_test_date=_shift(-455))
    _sys(c, "N-17", last_restoration_test_date=_shift(-396))
    _sys(c, "N-18", last_restoration_test_date=_shift(-395))
    _sys(c, "N-19", cip013_supply_chain_reviewed_date=None)
    _sys(c, "N-20", cip013_supply_chain_reviewed_date=_shift(-456))
    _sys(c, "N-21", cip013_supply_chain_reviewed_date=_shift(-455))
    _sys(c, "N-22", cip013_supply_chain_reviewed_date=_shift(-396))
    _sys(c, "N-23", cip013_supply_chain_reviewed_date=_shift(-395))
    _sys(c, "N-24", cip_senior_manager_approved_date=None)
    _sys(c, "N-25", cip_senior_manager_approved_date=_shift(-456))
    _sys(c, "N-26", cip_senior_manager_approved_date=_shift(-455))
    _sys(c, "N-27", last_pra_review_date=None)
    _sys(c, "N-28", last_pra_review_date=_shift(-456))
    _sys(c, "N-29", last_pra_review_date=_shift(-396))
    _sys(c, "N-30", last_pra_review_date=_shift(-395))
    _sys(c, "N-31", last_baseline_change_verified_date=None)
    _sys(c, "N-32", last_baseline_change_verified_date=_shift(-31))
    _sys(c, "N-33", last_baseline_change_verified_date=_shift(-30))
    _sys(c, "N-34", cip008_incident_report_hours=25)
    _sys(c, "N-35", cip008_incident_report_hours=24)
    _sys(c, "N-36", cip008_incident_report_hours=2)
    _sys(c, "N-37", contract_id=91240, regional_entity="NPCC", impact_rating="medium")
    _sys(c, "N-38", contract_id=91241, regional_entity="TRE", esp_isolated=0, psp_badge_logged=0,
         ira_mfa_encrypted=0, last_patch_eval_date=None, unrevoked_term_access_count=2,
         unapproved_tca_media_events=1, last_restoration_test_date=None)
    _sys(c, "N-39", impact_rating="low", regional_entity="tre")


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _codes(d, code):
    x = next(p for p in d["systems"] if p["system_code"] == code)
    return {f["code"]: f["severity"] for f in x["findings"]}


def test_migration_creates_table_and_schema_is_static():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(NERC_CIP_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.NERC_CIP_SCHEMA)
    scratch.executescript(kcontracts.NERC_CIP_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_nerc_cip_bes_systems)").fetchall()]
    scratch.close()
    assert cols == list(COLUMNS)
    block = src[src.index("NERC_CIP_SCHEMA = "):]
    assert "f\"SELECT" not in block and "f\"INSERT" not in block and "f\"CREATE" not in block
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_nerc_cip_bes_systems")
    with TestClient(fastapi_app):
        pass
    kcontracts.migrate()
    kcontracts.migrate()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_nerc_cip_bes_systems)").fetchall()}
    assert cols == set(COLUMNS)


def test_empty_org(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_nerc_cip_bes_systems")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_systems"] == 0 and s["avg_score"] == 100.0
    assert s["pass_count"] == s["warn_count"] == s["fail_count"] == 0
    assert s["high_impact_count"] == s["esp_gap_count"] == s["patch_overdue_count"] == 0
    assert s["term_revocation_breach_count"] == s["tca_violation_count"] == 0
    assert d["systems"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_nerc_cip_bes_systems)").fetchall()}
    assert cols == set(COLUMNS)


def test_scoring_fail_warn_pass(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    d = _get(TestClient(fastapi_app))
    m = {x["system_code"]: x for x in d["systems"]}
    assert d["summary"]["total_systems"] == len(m) == 39
    assert m["N-01"]["status"] == "pass" and m["N-01"]["score"] == 100 and m["N-01"]["findings"] == []
    # CIP-005 ESP, CIP-006 PSP and CIP-005 R2 Interactive Remote Access on medium and high impact
    assert _codes(d, "N-02") == {"esp_not_isolated": "fail"} and m["N-02"]["esp_gap"] is True
    assert _codes(d, "N-03") == {"psp_badge_not_logged": "fail"}
    assert _codes(d, "N-04") == {"ira_mfa_encryption_gap": "fail"}
    assert _codes(d, "N-05") == {} and m["N-05"]["perimeter_controls_in_scope"] is False
    # CIP-007 R2 35-day security patch evaluation
    assert _codes(d, "N-06") == {"patch_eval_overdue": "fail"} and m["N-06"]["days_since_patch_eval"] is None
    assert _codes(d, "N-07") == {"patch_eval_overdue": "fail"} and m["N-07"]["days_since_patch_eval"] == 36
    assert _codes(d, "N-08") == {"patch_eval_due_soon": "warn"}
    assert _codes(d, "N-09") == {"patch_eval_due_soon": "warn"}
    assert _codes(d, "N-10") == {}
    assert _codes(d, "N-11") == {"overdue_patch_mitigations": "fail"} and m["N-11"]["patch_overdue"] is True
    # CIP-004 termination revocation and CIP-010 R4 Transient Cyber Asset / removable media
    assert _codes(d, "N-12") == {"term_access_not_revoked": "fail"} and m["N-12"]["term_revocation_breach"] is True
    assert _codes(d, "N-13") == {"unapproved_tca_media_events": "fail"} and m["N-13"]["tca_violation"] is True
    # CIP-009 15-month restoration plan test
    assert _codes(d, "N-14") == {"restoration_test_overdue": "fail"}
    assert _codes(d, "N-15") == {"restoration_test_overdue": "fail"} and m["N-15"]["days_since_restoration_test"] == 456
    assert _codes(d, "N-16") == {"restoration_test_due_soon": "warn"}
    assert _codes(d, "N-17") == {"restoration_test_due_soon": "warn"}
    assert _codes(d, "N-18") == {}
    # CIP-013 15-month supply-chain risk plan review
    assert _codes(d, "N-19") == {"cip013_review_overdue": "fail"}
    assert _codes(d, "N-20") == {"cip013_review_overdue": "fail"} and m["N-20"]["days_since_cip013_review"] == 456
    assert _codes(d, "N-21") == {"cip013_review_due_soon": "warn"}
    assert _codes(d, "N-22") == {"cip013_review_due_soon": "warn"}
    assert _codes(d, "N-23") == {}
    # CIP-003 CIP Senior Manager approval
    assert _codes(d, "N-24") == {"senior_manager_approval_overdue": "fail"}
    assert _codes(d, "N-25") == {"senior_manager_approval_overdue": "fail"}
    assert _codes(d, "N-26") == {}
    # CIP-004 personnel risk assessment and access review (warn only)
    assert _codes(d, "N-27") == {"pra_review_stale": "warn"}
    assert _codes(d, "N-28") == {"pra_review_stale": "warn"}
    assert _codes(d, "N-29") == {"pra_review_due_soon": "warn"}
    assert _codes(d, "N-30") == {}
    # CIP-010 baseline change verification
    assert _codes(d, "N-31") == {"baseline_verification_stale": "warn"}
    assert _codes(d, "N-32") == {"baseline_verification_stale": "warn"}
    assert _codes(d, "N-33") == {}
    # CIP-008 incident reporting
    assert _codes(d, "N-34") == {"incident_report_sla_breach": "fail"}
    assert _codes(d, "N-35") == {"incident_report_readiness_gap": "warn"}
    assert _codes(d, "N-36") == {"incident_report_readiness_gap": "warn"}
    assert _codes(d, "N-37") == {}
    assert len(_codes(d, "N-38")) == 7
    assert _codes(d, "N-39") == {} and m["N-39"]["regional_entity"] == "TRE"
    for code in ("N-02", "N-03", "N-04", "N-06", "N-07", "N-11", "N-12", "N-13", "N-15", "N-20", "N-25", "N-34"):
        assert m[code]["status"] == "fail" and m[code]["score"] == 75, code
    for code in ("N-08", "N-09", "N-16", "N-21", "N-27", "N-29", "N-32", "N-35", "N-36"):
        assert m[code]["status"] == "warn" and m[code]["score"] == 92, code
    assert m["N-38"]["status"] == "fail" and m["N-38"]["score"] == 0
    for x in d["systems"]:
        exp = max(0, 100 - 25 * x["fail_findings"] - 8 * x["warn_findings"])
        assert x["score"] == exp, x["system_code"]
        assert x["status"] == ("fail" if x["fail_findings"] else "warn" if x["warn_findings"] else "pass")
        assert "days_since_patch_eval" in x and "days_since_restoration_test" in x and "days_since_cip013_review" in x
    s = d["summary"]
    assert s["pass_count"] + s["warn_count"] + s["fail_count"] == 39
    assert s["fail_count"] == sum(1 for x in d["systems"] if x["status"] == "fail")
    assert s["avg_score"] == round(sum(x["score"] for x in d["systems"]) / 39, 1)
    assert s["high_impact_count"] == sum(1 for x in d["systems"] if x["impact_rating"] == "high")
    assert s["esp_gap_count"] == 2
    assert s["patch_overdue_count"] == 4
    assert s["term_revocation_breach_count"] == 2
    assert s["tca_violation_count"] == 2
    assert sum(s["impact_breakdown"].values()) == 39
    assert d["crosswalk_ids"] == CROSSWALK


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    client = TestClient(fastapi_app)
    d = _get(client, impact_rating="LOW")
    assert d["filters"]["impact_rating"] == "low"
    assert sorted(x["system_code"] for x in d["systems"]) == ["N-05", "N-39"]
    d = _get(client, impact_rating="medium-erc")
    assert d["filters"]["impact_rating"] == "medium_erc"
    assert [x["system_code"] for x in d["systems"]] == ["N-03"]
    d = _get(client, impact_rating="medium")
    assert sorted(x["system_code"] for x in d["systems"]) == ["N-04", "N-37"]
    d = _get(client, regional_entity="serc")
    assert d["filters"]["regional_entity"] == "SERC"
    assert [x["system_code"] for x in d["systems"]] == ["N-03"]
    d = _get(client, regional_entity="TRE")
    assert sorted(x["system_code"] for x in d["systems"]) == ["N-38", "N-39"]
    d = _get(client, regional_entity="NPCC")
    assert [x["system_code"] for x in d["systems"]] == ["N-37"]
    d = _get(client, status="WARN")
    assert d["filters"]["status"] == "warn" and d["systems"]
    assert all(x["status"] == "warn" for x in d["systems"])
    assert d["summary"]["warn_count"] == d["summary"]["total_systems"]
    d = _get(client, status="fail")
    assert d["summary"]["fail_count"] == d["summary"]["total_systems"] > 0
    d = _get(client, status="pass")
    assert d["systems"] and all(x["status"] == "pass" for x in d["systems"])
    d = _get(client, high_impact_only="1")
    assert d["filters"]["high_impact_only"] is True
    assert d["systems"] and all(x["impact_rating"] == "high" for x in d["systems"])
    assert d["summary"]["high_impact_count"] == d["summary"]["total_systems"]
    d = _get(client, high_impact_only="false")
    assert d["summary"]["total_systems"] == 39
    d = _get(client, patch_overdue_only="true")
    assert d["filters"]["patch_overdue_only"] is True
    assert sorted(x["system_code"] for x in d["systems"]) == ["N-06", "N-07", "N-11", "N-38"]
    d = _get(client, patch_overdue_only="0")
    assert d["summary"]["total_systems"] == 39
    d = _get(client, contract_id=91240)
    assert d["filters"]["contract_id"] == 91240
    assert [x["system_code"] for x in d["systems"]] == ["N-37"]
    d = _get(client, impact_rating="bogus", regional_entity="bogus", status="bogus", contract_id="abc")
    assert d["summary"]["total_systems"] == 39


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
        assert body.startswith("# Executive NERC CIP")
        for h in ("## Summary", "## Systems", "## Findings", "## Crosswalk"):
            assert h in body
        assert "N-02" in body and "esp_not_isolated" in body
        for cid in CROSSWALK:
            assert cid in body
        assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "status": "pass"})
    assert "esp_not_isolated" not in r.text and "N-01" in r.text


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1240", ROOT / "scripts" / "seed_full_demo.py")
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
    mod.seed_1240_nerc_cip_bes_demo(s, 1, {})
    mod.seed_1240_nerc_cip_bes_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_nerc_cip_bes_systems ORDER BY system_code").fetchall()]
    assert len(rows) == 6
    assert sorted(r["system_name"] for r in rows) == sorted(SEED_NAMES)
    assert {r["regional_entity"] for r in rows} <= set(kcontracts.NERC_CIP_REGIONAL_ENTITIES)
    assert {r["impact_rating"] for r in rows} <= set(kcontracts.NERC_CIP_IMPACT_RATINGS)
    assert all(r["contract_id"] in (1, 2) for r in rows)
    assert not any(str(r["system_code"]).startswith("RS-") for r in rows)
    with conn() as app_c:
        _reset(app_c)
        cols = [k for k in rows[0] if k != "id"]
        for r in rows:
            app_c.execute("INSERT INTO k_nerc_cip_bes_systems(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                          tuple(r[k] for k in cols))
    d = _get(TestClient(fastapi_app))
    st = d["summary"]
    assert st["total_systems"] == 6
    assert (st["fail_count"], st["warn_count"], st["pass_count"]) == (2, 2, 2)
    by_name = {x["system_name"]: x["status"] for x in d["systems"]}
    assert by_name["Cascade 500kV Substation EMS"] == "fail"
    assert by_name["Highplains Transmission SCADA"] == "fail"
    assert by_name["Redrock Generation Control Center"] == "warn"
    assert by_name["Northstar Hydro Microgrid"] == "warn"
    assert by_name["Silvercreek Balancing Authority"] == "pass"
    assert by_name["Timberline Blackstart Dispatch"] == "pass"
    main_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    main_src = main_src[main_src.index("def main(argv=None):"):]
    assert "seed_1240_nerc_cip_bes_demo(s, org, A)" in main_src
    assert main_src.index("seed_1190_glba_nydfs500_finserv_demo(s, org, A)") < main_src.index("seed_1240_nerc_cip_bes_demo(s, org, A)")
    td.cleanup()


def test_registered_in_apispec_and_sources_scrubbed():
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert key in apispec.SINGLE_OBJECTS
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index("NERC_CIP_SCHEMA = "):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1240_nerc_cip_bes_demo"):seed_src.index("def main(argv=None):")]
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines() if "nerc-cip" in l or "NercCip" in l)
    test_src = (ROOT / "tests/test_v1240_nerc_cip_bes_esp_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
    assert "nerc-cip-bes-esp-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "nerc-cip-bes-esp-audit" in (ROOT / "docs/api/README.md").read_text()
