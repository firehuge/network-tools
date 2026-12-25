"""Tests for v15.40 Cyber Insurance Policy Underwriting Readiness, Ransomware Control Attestation & Sublimit / Warranty-Risk Auditor."""
import datetime as dt
import importlib.util
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1540_cyber_ins_uw_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/cyber-insurance-underwriting-audit"
LEGACY_URL = "/api/v1/contracts/cyber-insurance-liability-audit"
TABLE = "k_cyber_insurance_policies"
BANNED = "c" + "ov"
LEGACY_COLUMNS = (
    "id", "policy_code", "carrier_name", "policy_tier", "contract_id", "annual_premium_usd",
    "aggregate_limit_usd", "ransomware_sublimit_usd", "retention_deductible_usd",
    "contractual_liability_cap_usd", "mfa_warranty_met", "edr_warranty_met",
    "immutable_backup_warranty_met", "war_exclusion_carveout_verified", "far_52_228_5_coi_on_file",
    "breach_notice_sla_hours", "renewal_date", "status", "notes", "created_at", "updated_at",
)
NEW_COLUMNS = (
    "org_id", "insured_entity_name", "policy_limit_usd", "policy_expiry_date",
    "mfa_all_remote_priv_backups", "edr_deployment_pct", "immutable_offline_backups",
    "eol_systems_isolated", "ir_retainer_panel_approved", "questionnaire_mismatch_count", "owner_name",
)
SUMMARY_KEYS = (
    "total_policies", "pass_count", "warn_count", "fail_count", "total_policy_limit_usd",
    "total_ransomware_sublimit_usd", "expired_policy_count", "expiring_60d_count",
    "mismatch_policies_count", "total_mismatches", "mfa_warranty_gap_count",
    "backup_warranty_gap_count", "edr_gap_count", "eol_gap_count", "retainer_gap_count",
    "sublimit_exposure_count", "avg_readiness_score",
)
CROSSWALK = [
    "NAIC-Cyber-Insurance-Model",
    "CISA-Ransomware-Readiness",
    "NIST-CSF-2.0-GV.RM",
    "CIS-v8-IG2-Underwriting",
    "Carrier-Warranty-Attestation",
]
SEED_CODES = ["CYI-01", "CYI-02", "CYI-03", "CYI-04", "CYI-05", "CYI-06"]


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
    kcontracts.ensure_cyber_insurance_underwriting_table()
    c.execute("DELETE FROM k_cyber_insurance_policies")


def _pol(c, code, name="Generic Insured Entity", **kw):
    row = dict(
        org_id=1, policy_code=code, insured_entity_name=name, carrier_name="Example Specialty Carrier",
        policy_tier="primary", policy_limit_usd=10000000.0, ransomware_sublimit_usd=10000000.0,
        retention_deductible_usd=100000.0, policy_expiry_date=_shift(200),
        mfa_all_remote_priv_backups=1, edr_deployment_pct=98, immutable_offline_backups=1,
        eol_systems_isolated=1, ir_retainer_panel_approved=1, questionnaire_mismatch_count=0,
        owner_name="Example Risk Owner", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute(
        "INSERT INTO k_cyber_insurance_policies(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
        tuple(row[k] for k in cols),
    )


def _legacy(c, code, tier="primary_cyber"):
    c.execute(
        "INSERT INTO k_cyber_insurance_policies(policy_code, carrier_name, policy_tier, aggregate_limit_usd, "
        "ransomware_sublimit_usd, renewal_date, status) VALUES(?,?,?,?,?,?,?)",
        (code, "Example Legacy Carrier", tier, 5000000.0, 2500000.0, _shift(150), "active"),
    )


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["policies"] if p["policy_code"] == code)


def _codes(d, code):
    return {f["code"]: f["severity"] for f in _one(d, code)["findings"]}


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1540", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows():
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    mod.seed_600_cyber_insurance_liability_demo(s, 1, {})
    mod.seed_1540_cyber_insurance_demo(s, 1, {})
    mod.seed_1540_cyber_insurance_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute(
        "SELECT * FROM k_cyber_insurance_policies WHERE insured_entity_name IS NOT NULL ORDER BY policy_code").fetchall()]
    legacy = [dict(r) for r in s.db.execute(
        "SELECT * FROM k_cyber_insurance_policies WHERE insured_entity_name IS NULL ORDER BY policy_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows + legacy:
            cols = [k for k in r if k != "id"]
            c.execute(
                "INSERT INTO k_cyber_insurance_policies(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                tuple(r[k] for k in cols),
            )
    return mod, rows, legacy, td


def test_migration_creates_table_and_schema_is_static():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "_ensure_cyber_insurance_underwriting_columns(c)" in mig
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_cyber_insurance_policies")
    kcontracts.ensure_cyber_insurance_policy_table()
    kcontracts.ensure_cyber_insurance_underwriting_table()
    kcontracts.ensure_cyber_insurance_underwriting_table()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_cyber_insurance_policies)").fetchall()}
    assert set(LEGACY_COLUMNS) <= cols
    assert set(NEW_COLUMNS) <= cols
    block = src[src.index("CYBER_INS_UNDERWRITING_COLUMNS = "):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block and 'f"ALTER' not in block
    assert "{TABLE" not in block


def test_empty_org(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_cyber_insurance_policies")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_policies"] == 0 and s["avg_readiness_score"] == 100.0
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k != "avg_readiness_score")
    assert d["policies"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_cyber_insurance_policies)").fetchall()}
    assert set(NEW_COLUMNS) <= cols


def test_legacy_liability_rows_are_not_scored_and_legacy_audit_ignores_underwriting_rows(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _legacy(c, "CYB-LEGACY-01")
        _pol(c, "CYI-T1")
    client = TestClient(fastapi_app)
    d = _get(client)
    assert [x["policy_code"] for x in d["policies"]] == ["CYI-T1"]
    r = client.get(LEGACY_URL)
    assert r.status_code == 200
    assert [x["policy_code"] for x in r.json()["policies"]] == ["CYB-LEGACY-01"]


def test_seeded_demo_six_policies(monkeypatch):
    _auth(monkeypatch)
    mod, rows, legacy, td = _seed_demo_rows()
    assert [r["policy_code"] for r in rows] == SEED_CODES
    assert all(not str(r["policy_code"]).startswith("RS-") for r in rows)
    assert isinstance(legacy, list)
    d = _get(TestClient(fastapi_app))
    m = {x["policy_code"]: x for x in d["policies"]}
    assert d["summary"]["total_policies"] == 6
    assert m["CYI-01"]["status"] == "fail" and m["CYI-02"]["status"] == "fail"
    assert m["CYI-03"]["status"] == "warn" and m["CYI-04"]["status"] == "warn"
    assert m["CYI-05"]["status"] == "pass" and m["CYI-06"]["status"] == "pass"
    s = d["summary"]
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["CYI-01"]["insured_entity_name"] == "NorthCoast Manufacturing Holdings"
    assert m["CYI-01"]["carrier_name"] == "Aegis Specialty Underwriters"
    assert m["CYI-01"]["policy_tier"] == "primary"
    assert m["CYI-01"]["days_until_expiry"] == -12 and m["CYI-01"]["sublimit_ratio_pct"] == 20.0
    assert m["CYI-01"]["score"] == 0
    assert _codes(d, "CYI-01") == {
        "cyu_questionnaire_misrepresentation_risk": "critical",
        "cyu_policy_expired_or_missing": "critical",
        "cyu_mfa_warranty_unfulfilled": "critical",
        "cyu_immutable_backup_warranty_unfulfilled": "critical",
        "cyu_edr_below_underwriting_threshold": "high",
        "cyu_eol_systems_not_segmented": "high",
        "cyu_ir_retainer_panel_missing": "high",
        "cyu_ransomware_sublimit_below_half": "medium",
    }
    assert m["CYI-02"]["insured_entity_name"] == "Heartland Health Services Group"
    assert m["CYI-02"]["policy_tier"] == "tech_eo_combo"
    assert m["CYI-02"]["days_until_expiry"] == 140 and m["CYI-02"]["sublimit_ratio_pct"] == 50.0
    assert m["CYI-02"]["score"] == 40
    assert _codes(d, "CYI-02") == {
        "cyu_questionnaire_misrepresentation_risk": "critical",
        "cyu_immutable_backup_warranty_unfulfilled": "critical",
    }
    assert m["CYI-03"]["insured_entity_name"] == "Crestline Cloud Logistics Corp"
    assert m["CYI-03"]["policy_tier"] == "excess_layer1"
    assert m["CYI-03"]["days_until_expiry"] == 35 and m["CYI-03"]["sublimit_ratio_pct"] == 30.0
    assert m["CYI-03"]["score"] == 80
    assert _codes(d, "CYI-03") == {
        "cyu_policy_renewal_due_60d": "medium",
        "cyu_ransomware_sublimit_below_half": "medium",
    }
    assert m["CYI-04"]["insured_entity_name"] == "Summit Aerospace Precision Inc"
    assert m["CYI-04"]["score"] == 65
    assert _codes(d, "CYI-04") == {
        "cyu_edr_below_underwriting_threshold": "high",
        "cyu_ir_retainer_panel_missing": "high",
    }
    assert m["CYI-05"]["insured_entity_name"] == "IronForge Federal Systems Prime"
    assert m["CYI-05"]["score"] == 100 and m["CYI-05"]["findings"] == []
    assert m["CYI-06"]["insured_entity_name"] == "ApexFin Institutional Clearing"
    assert m["CYI-06"]["policy_tier"] == "excess_layer2"
    assert m["CYI-06"]["score"] == 100 and m["CYI-06"]["findings"] == []
    assert s["total_policy_limit_usd"] == 150000000.0
    assert s["total_ransomware_sublimit_usd"] == 119000000.0
    assert s["expired_policy_count"] == 1 and s["expiring_60d_count"] == 1
    assert s["mismatch_policies_count"] == 2 and s["total_mismatches"] == 5
    assert s["mfa_warranty_gap_count"] == 1 and s["backup_warranty_gap_count"] == 2
    assert s["edr_gap_count"] == 2 and s["eol_gap_count"] == 1
    assert s["retainer_gap_count"] == 2 and s["sublimit_exposure_count"] == 2
    assert s["avg_readiness_score"] == round((0 + 40 + 80 + 65 + 100 + 100) / 6, 1)
    main_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    main_src = main_src[main_src.index("def main(argv=None):"):]
    assert "seed_1540_cyber_insurance_demo(s, org, A)" in main_src
    assert main_src.index("seed_1520_iso22301_bcms_demo(s, org, A)") < main_src.index("seed_1540_cyber_insurance_demo(s, org, A)")
    td.cleanup()


def test_scoring_rules(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _pol(c, "P-OK")
        _pol(c, "P-MISMATCH", questionnaire_mismatch_count=1)
        _pol(c, "P-EXP-MISS", policy_expiry_date=None)
        _pol(c, "P-EXP-BAD", policy_expiry_date="not-a-date")
        _pol(c, "P-EXP-1", policy_expiry_date=_shift(-1))
        _pol(c, "P-EXP-0", policy_expiry_date=_shift(0))
        _pol(c, "P-EXP-60", policy_expiry_date=_shift(60))
        _pol(c, "P-EXP-61", policy_expiry_date=_shift(61))
        _pol(c, "P-MFA", mfa_all_remote_priv_backups=0)
        _pol(c, "P-BAK", immutable_offline_backups=0)
        _pol(c, "P-EDR-94", edr_deployment_pct=94)
        _pol(c, "P-EDR-95", edr_deployment_pct=95)
        _pol(c, "P-EOL", eol_systems_isolated=0)
        _pol(c, "P-IR", ir_retainer_panel_approved=0)
        _pol(c, "P-SUB-49", ransomware_sublimit_usd=4900000.0)
        _pol(c, "P-SUB-50", ransomware_sublimit_usd=5000000.0)
        _pol(c, "P-SUB-NOLIMIT", policy_limit_usd=0.0, ransomware_sublimit_usd=0.0)
    d = _get(TestClient(fastapi_app))
    ok = _one(d, "P-OK")
    assert ok["score"] == 100 and ok["status"] == "pass" and ok["findings"] == []
    assert ok["days_until_expiry"] == 200 and ok["sublimit_ratio_pct"] == 100.0
    x = _one(d, "P-MISMATCH")
    assert _codes(d, "P-MISMATCH") == {"cyu_questionnaire_misrepresentation_risk": "critical"}
    assert x["score"] == 65 and x["status"] == "fail" and x["has_questionnaire_mismatch"] is True
    assert "misrepresentation risk" in x["findings"][0]["detail"]
    for code in ("P-EXP-MISS", "P-EXP-BAD"):
        x = _one(d, code)
        assert _codes(d, code) == {"cyu_policy_expired_or_missing": "critical"}
        assert x["days_until_expiry"] is None and x["score"] == 70 and x["status"] == "fail" and x["expired"] is True
    x = _one(d, "P-EXP-1")
    assert _codes(d, "P-EXP-1") == {"cyu_policy_expired_or_missing": "critical"}
    assert x["days_until_expiry"] == -1 and x["score"] == 70 and x["status"] == "fail"
    assert "expired 1 days ago" in x["findings"][0]["detail"]
    for code, days in (("P-EXP-0", 0), ("P-EXP-60", 60)):
        x = _one(d, code)
        assert _codes(d, code) == {"cyu_policy_renewal_due_60d": "medium"}
        assert x["days_until_expiry"] == days and x["score"] == 90 and x["status"] == "warn"
        assert x["expiring_60d"] is True and x["expired"] is False
    x = _one(d, "P-EXP-61")
    assert x["findings"] == [] and x["status"] == "pass" and x["expiring_60d"] is False
    x = _one(d, "P-MFA")
    assert _codes(d, "P-MFA") == {"cyu_mfa_warranty_unfulfilled": "critical"}
    assert x["score"] == 70 and x["status"] == "fail"
    x = _one(d, "P-BAK")
    assert _codes(d, "P-BAK") == {"cyu_immutable_backup_warranty_unfulfilled": "critical"}
    assert x["score"] == 75 and x["status"] == "fail"
    x = _one(d, "P-EDR-94")
    assert _codes(d, "P-EDR-94") == {"cyu_edr_below_underwriting_threshold": "high"}
    assert x["score"] == 80 and x["status"] == "warn"
    assert _one(d, "P-EDR-95")["findings"] == []
    x = _one(d, "P-EOL")
    assert _codes(d, "P-EOL") == {"cyu_eol_systems_not_segmented": "high"}
    assert x["score"] == 85 and x["status"] == "warn"
    x = _one(d, "P-IR")
    assert _codes(d, "P-IR") == {"cyu_ir_retainer_panel_missing": "high"}
    assert x["score"] == 85 and x["status"] == "warn"
    x = _one(d, "P-SUB-49")
    assert _codes(d, "P-SUB-49") == {"cyu_ransomware_sublimit_below_half": "medium"}
    assert x["score"] == 90 and x["status"] == "warn" and x["sublimit_ratio_pct"] == 49.0
    assert _one(d, "P-SUB-50")["findings"] == [] and _one(d, "P-SUB-50")["sublimit_ratio_pct"] == 50.0
    assert _one(d, "P-SUB-NOLIMIT")["findings"] == [] and _one(d, "P-SUB-NOLIMIT")["sublimit_ratio_pct"] == 0.0
    for p in d["policies"]:
        assert p["score"] == max(0, 100 - sum(f["penalty"] for f in p["findings"]))
        assert 0 <= p["score"] <= 100
        for f in p["findings"]:
            assert f["crosswalk_id"] in CROSSWALK


def test_score_below_60_without_critical_fails(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _pol(c, "P-LOW", edr_deployment_pct=90, eol_systems_isolated=0, ir_retainer_panel_approved=0,
             policy_expiry_date=_shift(30))
    x = _one(_get(TestClient(fastapi_app)), "P-LOW")
    assert x["critical_findings"] == 0 and x["score"] == 40 and x["status"] == "fail"


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    _seed_demo_rows()[3].cleanup()
    client = TestClient(fastapi_app)
    d = _get(client, policy_tier="PRIMARY")
    assert d["filters"]["policy_tier"] == "primary"
    assert sorted(x["policy_code"] for x in d["policies"]) == ["CYI-01", "CYI-04", "CYI-05"]
    for tier, codes in (
        ("excess_layer1", ["CYI-03"]),
        ("excess_layer2", ["CYI-06"]),
        ("tech_eo_combo", ["CYI-02"]),
    ):
        assert [x["policy_code"] for x in _get(client, policy_tier=tier)["policies"]] == codes
    assert _get(client, policy_tier="bogus")["summary"]["total_policies"] == 6
    for st, codes in (("fail", ["CYI-01", "CYI-02"]), ("warn", ["CYI-03", "CYI-04"]), ("pass", ["CYI-05", "CYI-06"])):
        d = _get(client, status=st)
        assert d["filters"]["status"] == st
        assert sorted(x["policy_code"] for x in d["policies"]) == codes
    d = _get(client, mfa_all_remote_priv_backups="false")
    assert d["filters"]["mfa_all_remote_priv_backups"] is False
    assert [x["policy_code"] for x in d["policies"]] == ["CYI-01"]
    assert _get(client, mfa_all_remote_priv_backups="true")["summary"]["total_policies"] == 5
    d = _get(client, immutable_offline_backups="false")
    assert d["filters"]["immutable_offline_backups"] is False
    assert sorted(x["policy_code"] for x in d["policies"]) == ["CYI-01", "CYI-02"]
    assert _get(client, immutable_offline_backups="1")["summary"]["total_policies"] == 4
    d = _get(client, has_questionnaire_mismatch="true")
    assert d["filters"]["has_questionnaire_mismatch"] is True
    assert sorted(x["policy_code"] for x in d["policies"]) == ["CYI-01", "CYI-02"]
    assert _get(client, has_questionnaire_mismatch="false")["summary"]["total_policies"] == 4
    for term, codes in (
        ("cyi-03", ["CYI-03"]),
        ("heartland", ["CYI-02"]),
        ("SENTINEL", ["CYI-05"]),
        ("treasury risk", ["CYI-06"]),
    ):
        d = _get(client, q=term)
        assert d["filters"]["q"] == term.lower()
        assert [x["policy_code"] for x in d["policies"]] == codes
    d = _get(client, status="warn", policy_tier="primary")
    assert [x["policy_code"] for x in d["policies"]] == ["CYI-04"]
    assert d["summary"]["total_policies"] == 1


def test_markdown_rendering(monkeypatch):
    _auth(monkeypatch)
    _seed_demo_rows()[3].cleanup()
    client = TestClient(fastapi_app)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# Cyber Insurance Policy Underwriting Readiness")
    for code in SEED_CODES:
        assert code in body
    assert "## Summary" in body and "## Policies" in body and "## Findings" in body and "## Crosswalk" in body
    assert "cyu_questionnaire_misrepresentation_risk" in body
    for cid in CROSSWALK:
        assert cid in body
    assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "status": "pass"})
    assert "CYI-05" in r.text and "CYI-01" not in r.text


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def test_table_recreation_after_drop(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _pol(c, "P-01")
        c.execute("DROP TABLE k_cyber_insurance_policies")
    d = _get(TestClient(fastapi_app))
    assert d["summary"]["total_services"] if "total_services" in d["summary"] else True
    assert d["summary"]["total_policies"] == 0
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_cyber_insurance_policies)").fetchall()}
    assert set(NEW_COLUMNS) <= cols and set(LEGACY_COLUMNS) <= cols


def test_crosswalk_ids_and_registered_in_apispec_and_sources_scrubbed(monkeypatch):
    _auth(monkeypatch)
    d = _get(TestClient(fastapi_app))
    assert d["crosswalk_ids"] == CROSSWALK
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert key in apispec.SINGLE_OBJECTS
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index("CYBER_INS_UNDERWRITING_COLUMNS = "):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1540_cyber_insurance_demo"):seed_src.index("def main(argv=None):")]
    spec_src = "\n".join(
        l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines()
        if "contracts/cyber-insurance-underwriting-audit" in l and not l.startswith("SINGLE_OBJECTS")
    )
    test_src = (ROOT / "tests/test_v1540_cyber_insurance_underwriting_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
    assert "cyber-insurance-underwriting-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "cyber-insurance-underwriting-audit" in (ROOT / "docs/api/README.md").read_text()
