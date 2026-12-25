"""Tests for v14.50 SWIFT CSCF v2025 (Customer Security Controls Framework) & ISO 20022 Payment Rail / KYC-SA Independent Attestation Auditor."""
import datetime as dt
import importlib.util
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1450_swift_cscf_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/swift-cscf-iso20022-payment-audit"
TABLE = "k_swift_cscf_payment_entities"
BANNED = "c" + "ov"
COLUMNS = (
    "id", "org_id", "bic_code", "entity_name", "arch_type", "kyc_sa_attestation_date",
    "independent_assessor_verified", "mandatory_controls_total", "mandatory_controls_met",
    "secure_zone_isolated", "operator_mfa_enforced", "hsm_pki_token_verified", "iso20022_mx_migrated",
    "anomaly_payment_controls_active", "owner_name", "notes", "created_at",
)
SUMMARY_KEYS = (
    "total_entities", "pass_count", "warn_count", "fail_count", "mandatory_gap_entities",
    "total_mandatory_gaps", "overdue_attestation_count", "missing_assessor_count",
    "secure_zone_gap_count", "mfa_gap_count", "hsm_pki_gap_count", "anomaly_gap_count",
    "iso20022_pending_count", "avg_readiness_score",
)
CROSSWALK = [
    "SWIFT-CSCF-v2025", "SWIFT-KYC-SA-Independent", "SWIFT-1.1-Secure-Zone",
    "SWIFT-4.2-Operator-MFA", "ISO-20022-CBPR-MX",
]
SEED_CODES = ["SWF-01", "SWF-02", "SWF-03", "SWF-04", "SWF-05", "SWF-06"]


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
    kcontracts.ensure_swift_cscf_payment_table()
    c.execute("DELETE FROM k_swift_cscf_payment_entities")


def _ent(c, bic, name="Generic SWIFT Payment Entity", **kw):
    row = dict(
        org_id=1, bic_code=bic, entity_name=name, arch_type="A1", kyc_sa_attestation_date=_shift(-30),
        independent_assessor_verified=1, mandatory_controls_total=25, mandatory_controls_met=25,
        secure_zone_isolated=1, operator_mfa_enforced=1, hsm_pki_token_verified=1,
        iso20022_mx_migrated=1, anomaly_payment_controls_active=1,
        owner_name="Example Payments Owner", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_swift_cscf_payment_entities(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, bic):
    return next(p for p in d["entities"] if p["bic_code"] == bic)


def _codes(d, bic):
    return {f["code"]: f["severity"] for f in _one(d, bic)["findings"]}


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1450", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows():
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    mod.seed_1450_swift_cscf_payment_demo(s, 1, {})
    mod.seed_1450_swift_cscf_payment_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_swift_cscf_payment_entities ORDER BY bic_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_swift_cscf_payment_entities(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td


def test_migration_creates_table_and_schema_is_static():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(SWIFT_CSCF_PAYMENT_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.SWIFT_CSCF_PAYMENT_SCHEMA)
    scratch.executescript(kcontracts.SWIFT_CSCF_PAYMENT_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_swift_cscf_payment_entities)").fetchall()]
    scratch.execute("INSERT INTO k_swift_cscf_payment_entities(org_id, bic_code, entity_name) VALUES(1, 'SWF-X', 'A')")
    scratch.execute("INSERT INTO k_swift_cscf_payment_entities(org_id, bic_code, entity_name) VALUES(2, 'SWF-X', 'B')")
    dup = False
    try:
        scratch.execute("INSERT INTO k_swift_cscf_payment_entities(org_id, bic_code, entity_name) VALUES(1, 'SWF-X', 'C')")
    except sqlite3.IntegrityError:
        dup = True
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    block = src[src.index("SWIFT_CSCF_PAYMENT_SCHEMA = "):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block
    assert "{TABLE" not in block


def test_empty_org(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_swift_cscf_payment_entities")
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
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_swift_cscf_payment_entities)").fetchall()}
    assert cols == set(COLUMNS)


def test_seeded_demo_six_entities(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    assert [r["bic_code"] for r in rows] == SEED_CODES
    assert all(not str(r["bic_code"]).startswith("RS-") for r in rows)
    d = _get(TestClient(fastapi_app))
    m = {x["bic_code"]: x for x in d["entities"]}
    assert d["summary"]["total_entities"] == 6
    assert m["SWF-01"]["status"] == "fail" and m["SWF-02"]["status"] == "fail"
    assert m["SWF-03"]["status"] == "warn" and m["SWF-04"]["status"] == "warn"
    assert m["SWF-05"]["status"] == "pass" and m["SWF-06"]["status"] == "pass"
    s = d["summary"]
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)
    assert m["SWF-01"]["entity_name"] == "HarborFirst Commercial Bank NA"
    assert m["SWF-01"]["arch_type"] == "A1"
    assert m["SWF-01"]["mandatory_controls_total"] == 25 and m["SWF-01"]["mandatory_controls_met"] == 21
    assert m["SWF-01"]["mandatory_control_gap"] == 4 and m["SWF-01"]["days_since_attestation"] == 415
    assert m["SWF-01"]["score"] == 0
    assert _codes(d, "SWF-01") == {
        "swift_cscf_mandatory_control_shortfall": "critical",
        "swift_kyc_sa_attestation_overdue": "critical",
        "swift_cscf_independent_assessment_missing": "critical",
        "swift_cscf_1_1_secure_zone_unverified": "critical",
        "swift_cscf_4_2_operator_mfa_not_enforced": "critical",
        "swift_cscf_6_anomaly_payment_controls_inactive": "high",
        "iso20022_cbpr_mx_migration_incomplete": "high",
    }
    assert m["SWF-02"]["entity_name"] == "Meridian Global Treasury Hub"
    assert m["SWF-02"]["arch_type"] == "A4" and m["SWF-02"]["mandatory_control_gap"] == 2
    assert m["SWF-02"]["days_since_attestation"] == 180 and m["SWF-02"]["score"] == 25
    assert _codes(d, "SWF-02") == {
        "swift_cscf_mandatory_control_shortfall": "critical",
        "swift_cscf_independent_assessment_missing": "critical",
        "swift_cscf_5_hsm_pki_token_gap": "high",
    }
    assert m["SWF-03"]["entity_name"] == "Heartland Regional Credit Union"
    assert m["SWF-03"]["arch_type"] == "B" and m["SWF-03"]["mandatory_controls_met"] == 16
    assert m["SWF-03"]["days_since_attestation"] == 110 and m["SWF-03"]["score"] == 85
    assert _codes(d, "SWF-03") == {"iso20022_cbpr_mx_migration_incomplete": "high"}
    assert m["SWF-04"]["entity_name"] == "Crestline Capital Markets Clearing"
    assert m["SWF-04"]["arch_type"] == "A2" and m["SWF-04"]["days_since_attestation"] == 90
    assert m["SWF-04"]["score"] == 70
    assert _codes(d, "SWF-04") == {
        "swift_cscf_5_hsm_pki_token_gap": "high",
        "swift_cscf_6_anomaly_payment_controls_inactive": "high",
    }
    assert m["SWF-05"]["entity_name"] == "NorthStar Institutional Custody Bank"
    assert m["SWF-05"]["score"] == 100 and m["SWF-05"]["days_since_attestation"] == 45 and m["SWF-05"]["findings"] == []
    assert m["SWF-06"]["entity_name"] == "Vanguardia Corporate Payments Corp"
    assert m["SWF-06"]["arch_type"] == "A4" and m["SWF-06"]["score"] == 100
    assert m["SWF-06"]["days_since_attestation"] == 30 and m["SWF-06"]["findings"] == []
    assert s["mandatory_gap_entities"] == 2 and s["total_mandatory_gaps"] == 6
    assert s["overdue_attestation_count"] == 1 and s["missing_assessor_count"] == 2
    assert s["secure_zone_gap_count"] == 1 and s["mfa_gap_count"] == 1
    assert s["hsm_pki_gap_count"] == 2 and s["anomaly_gap_count"] == 2
    assert s["iso20022_pending_count"] == 2
    assert s["avg_readiness_score"] == round((0 + 25 + 85 + 70 + 100 + 100) / 6, 1)
    main_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    main_src = main_src[main_src.index("def main(argv=None):"):]
    assert "seed_1450_swift_cscf_payment_demo(s, org, A)" in main_src
    assert main_src.index("seed_1430_omb_m2209_ztmm_demo(s, org, A)") < main_src.index("seed_1450_swift_cscf_payment_demo(s, org, A)")
    td.cleanup()


def test_scoring_rules(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _ent(c, "E-OK")
        _ent(c, "E-GAP", mandatory_controls_met=24)
        _ent(c, "E-ATT-MISS", kyc_sa_attestation_date=None)
        _ent(c, "E-ATT-366", kyc_sa_attestation_date=_shift(-366))
        _ent(c, "E-ATT-365", kyc_sa_attestation_date=_shift(-365))
        _ent(c, "E-ASSESSOR", independent_assessor_verified=0)
        _ent(c, "E-ZONE", secure_zone_isolated=0)
        _ent(c, "E-MFA", operator_mfa_enforced=0)
        _ent(c, "E-HSM", hsm_pki_token_verified=0)
        _ent(c, "E-ANOM", anomaly_payment_controls_active=0)
        _ent(c, "E-ISO", iso20022_mx_migrated=0)
    d = _get(TestClient(fastapi_app))
    ok = _one(d, "E-OK")
    assert ok["score"] == 100 and ok["status"] == "pass" and ok["findings"] == []
    assert ok["mandatory_control_gap"] == 0 and ok["days_since_attestation"] == 30
    x = _one(d, "E-GAP")
    assert _codes(d, "E-GAP") == {"swift_cscf_mandatory_control_shortfall": "critical"}
    assert x["score"] == 65 and x["status"] == "fail" and x["mandatory_control_gap"] == 1 and x["has_mandatory_gap"] is True
    assert "mandatory control shortfall" in x["findings"][0]["detail"]
    assert _codes(d, "E-ATT-MISS") == {"swift_kyc_sa_attestation_overdue": "critical"}
    assert _one(d, "E-ATT-MISS")["days_since_attestation"] is None
    assert _one(d, "E-ATT-MISS")["score"] == 70 and _one(d, "E-ATT-MISS")["status"] == "fail"
    x = _one(d, "E-ATT-366")
    assert _codes(d, "E-ATT-366") == {"swift_kyc_sa_attestation_overdue": "critical"} and x["days_since_attestation"] == 366
    assert x["score"] == 70 and x["status"] == "fail"
    assert "overdue > 365 days" in x["findings"][0]["detail"]
    assert _codes(d, "E-ATT-365") == {} and _one(d, "E-ATT-365")["days_since_attestation"] == 365
    x = _one(d, "E-ASSESSOR")
    assert _codes(d, "E-ASSESSOR") == {"swift_cscf_independent_assessment_missing": "critical"}
    assert x["score"] == 75 and x["status"] == "fail"
    x = _one(d, "E-ZONE")
    assert _codes(d, "E-ZONE") == {"swift_cscf_1_1_secure_zone_unverified": "critical"}
    assert x["score"] == 75 and x["status"] == "fail"
    x = _one(d, "E-MFA")
    assert _codes(d, "E-MFA") == {"swift_cscf_4_2_operator_mfa_not_enforced": "critical"}
    assert x["score"] == 75 and x["status"] == "fail"
    x = _one(d, "E-HSM")
    assert _codes(d, "E-HSM") == {"swift_cscf_5_hsm_pki_token_gap": "high"}
    assert x["score"] == 85 and x["status"] == "warn"
    x = _one(d, "E-ANOM")
    assert _codes(d, "E-ANOM") == {"swift_cscf_6_anomaly_payment_controls_inactive": "high"}
    assert x["score"] == 85 and x["status"] == "warn"
    x = _one(d, "E-ISO")
    assert _codes(d, "E-ISO") == {"iso20022_cbpr_mx_migration_incomplete": "high"}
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
        _ent(c, "E-LOW", hsm_pki_token_verified=0, anomaly_payment_controls_active=0, iso20022_mx_migrated=0)
    x = _one(_get(TestClient(fastapi_app)), "E-LOW")
    assert x["critical_findings"] == 0 and x["high_findings"] == 3 and x["score"] == 55 and x["status"] == "fail"


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    _seed_demo_rows()[2].cleanup()
    client = TestClient(fastapi_app)
    d = _get(client, arch_type="a1")
    assert d["filters"]["arch_type"] == "A1"
    assert sorted(x["bic_code"] for x in d["entities"]) == ["SWF-01", "SWF-05"]
    for arch, codes in (("A2", ["SWF-04"]), ("A4", ["SWF-02", "SWF-06"]), ("b", ["SWF-03"])):
        d = _get(client, arch_type=arch)
        assert sorted(x["bic_code"] for x in d["entities"]) == codes
    d = _get(client, arch_type="A3")
    assert d["entities"] == [] and d["summary"]["total_entities"] == 0
    for st, codes in (("FAIL", ["SWF-01", "SWF-02"]), ("warn", ["SWF-03", "SWF-04"]), ("pass", ["SWF-05", "SWF-06"])):
        d = _get(client, status=st)
        assert sorted(x["bic_code"] for x in d["entities"]) == codes
    d = _get(client, independent_assessor_verified="true")
    assert d["filters"]["independent_assessor_verified"] is True
    assert sorted(x["bic_code"] for x in d["entities"]) == ["SWF-03", "SWF-04", "SWF-05", "SWF-06"]
    d = _get(client, independent_assessor_verified="false")
    assert sorted(x["bic_code"] for x in d["entities"]) == ["SWF-01", "SWF-02"]
    d = _get(client, iso20022_mx_migrated="true")
    assert d["filters"]["iso20022_mx_migrated"] is True
    assert sorted(x["bic_code"] for x in d["entities"]) == ["SWF-02", "SWF-04", "SWF-05", "SWF-06"]
    d = _get(client, iso20022_mx_migrated="false")
    assert sorted(x["bic_code"] for x in d["entities"]) == ["SWF-01", "SWF-03"]
    d = _get(client, has_mandatory_gap="true")
    assert d["filters"]["has_mandatory_gap"] is True
    assert sorted(x["bic_code"] for x in d["entities"]) == ["SWF-01", "SWF-02"]
    d = _get(client, has_mandatory_gap="false")
    assert sorted(x["bic_code"] for x in d["entities"]) == ["SWF-03", "SWF-04", "SWF-05", "SWF-06"]
    d = _get(client, q="harborfirst")
    assert [x["bic_code"] for x in d["entities"]] == ["SWF-01"]
    d = _get(client, q="MERIDIAN TREASURY PAYMENTS")
    assert [x["bic_code"] for x in d["entities"]] == ["SWF-02"]
    d = _get(client, q="swf-0")
    assert d["summary"]["total_entities"] == 6
    d = _get(client, q="custody bank")
    assert [x["bic_code"] for x in d["entities"]] == ["SWF-05"]
    d = _get(client, arch_type="bogus", status="bogus", has_mandatory_gap="maybe")
    assert d["summary"]["total_entities"] == 6
    d = _get(client, arch_type="A4", status="pass")
    assert [x["bic_code"] for x in d["entities"]] == ["SWF-06"]
    assert d["summary"]["pass_count"] == 1


def test_markdown_rendering(monkeypatch):
    _auth(monkeypatch)
    _seed_demo_rows()[2].cleanup()
    client = TestClient(fastapi_app)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    assert "swift-cscf-iso20022-payment-audit.md" in r.headers.get("content-disposition", "")
    body = r.text
    assert body.startswith("# SWIFT CSCF v2025")
    for bic in SEED_CODES:
        assert bic in body
    for cid in CROSSWALK:
        assert cid in body
    assert "SWF-01 swift_cscf_mandatory_control_shortfall" in body
    assert "ISO 20022 CBPR+ MX migration incomplete" in body
    assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "status": "pass"})
    assert "SWF-05" in r.text and "SWF-01" not in r.text


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def test_table_recreation_after_drop(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _ent(c, "E-01")
        c.execute("DROP TABLE k_swift_cscf_payment_entities")
    d = _get(TestClient(fastapi_app))
    assert d["summary"]["total_entities"] == 0
    kcontracts.ensure_swift_cscf_payment_table()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_swift_cscf_payment_entities)").fetchall()}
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
    txt = txt[txt.index("SWIFT_CSCF_PAYMENT_SCHEMA = "):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1450_swift_cscf_payment_demo"):seed_src.index("def main(argv=None):")]
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines() if "contracts/swift-cscf-iso20022-payment-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = (ROOT / "tests/test_v1450_swift_cscf_iso20022_payment_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
    assert "swift-cscf-iso20022-payment-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "swift-cscf-iso20022-payment-audit" in (ROOT / "docs/api/README.md").read_text()
