"""Tests for v15.60 Third-Party Vendor Risk Management (TPRM) SIG-Lite, SOC 2 Bridge-Letter & Fourth-Party Concentration Auditor."""
import datetime as dt
import importlib.util
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1560_tprm_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/tprm-sig-soc2-fourthparty-audit"
TABLE = "k_tprm_vendor_risk_assessments"
BANNED = "c" + "ov"
COLUMNS = (
    "id", "org_id", "vendor_code", "vendor_name", "service_category", "criticality_tier",
    "soc2_type2_expiry_date", "bridge_letter_valid", "sig_lite_review_date", "dpa_baa_executed",
    "fourth_party_subprocessor", "fourth_party_single_region_risk", "open_critical_findings",
    "annual_spend_usd", "owner_name", "notes", "created_at",
)
SUMMARY_KEYS = (
    "total_vendors", "pass_count", "warn_count", "fail_count", "total_annual_spend_usd",
    "expired_soc2_no_bridge_count", "bridge_letter_active_count", "expiring_60d_count",
    "dpa_gap_count", "sig_overdue_count", "fourth_party_concentration_count",
    "open_critical_findings_total", "avg_tprm_score",
)
CROSSWALK = [
    "NIST-SP-800-161-Rev1-C-SCRM", "Shared-Assessments-SIG-Lite", "AICPA-SOC2-Type-II-Bridge",
    "OCC-2023-17-TPRM", "ISO-27001-A5.19-Supplier",
]
SEED_CODES = ["TPR-01", "TPR-02", "TPR-03", "TPR-04", "TPR-05", "TPR-06"]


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
    kcontracts.ensure_tprm_vendor_risk_table()
    c.execute("DELETE FROM k_tprm_vendor_risk_assessments")


def _vendor(c, code, name="Generic Vendor", **kw):
    row = dict(
        org_id=1, vendor_code=code, vendor_name=name, service_category="saas_crm",
        criticality_tier="tier2_high", soc2_type2_expiry_date=_shift(200), bridge_letter_valid=1,
        sig_lite_review_date=_shift(-30), dpa_baa_executed=1,
        fourth_party_subprocessor="Independent Multi-Region", fourth_party_single_region_risk=0,
        open_critical_findings=0, annual_spend_usd=100000.0, owner_name="Example Vendor Owner", notes="",
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_tprm_vendor_risk_assessments(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["vendors"] if p["vendor_code"] == code)


def _codes(d, code):
    return {f["code"]: f["severity"] for f in _one(d, code)["findings"]}


def _penalties(d, code):
    return {f["code"]: f["penalty"] for f in _one(d, code)["findings"]}


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1560", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows():
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    mod.seed_1560_tprm_vendor_risk_demo(s, 1, {})
    mod.seed_1560_tprm_vendor_risk_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_tprm_vendor_risk_assessments ORDER BY vendor_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            cols = [k for k in r if k != "id"]
            c.execute("INSERT INTO k_tprm_vendor_risk_assessments(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                      tuple(r[k] for k in cols))
    return mod, rows, td


def test_migration_creates_table_and_schema_is_static():
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "c.executescript(TPRM_VENDOR_RISK_SCHEMA)" in mig
    scratch = sqlite3.connect(":memory:")
    scratch.executescript(kcontracts.TPRM_VENDOR_RISK_SCHEMA)
    scratch.executescript(kcontracts.TPRM_VENDOR_RISK_SCHEMA)
    cols = [r[1] for r in scratch.execute("PRAGMA table_info(k_tprm_vendor_risk_assessments)").fetchall()]
    scratch.execute("INSERT INTO k_tprm_vendor_risk_assessments(org_id, vendor_code, vendor_name) VALUES(1, 'TPR-X', 'A')")
    scratch.execute("INSERT INTO k_tprm_vendor_risk_assessments(org_id, vendor_code, vendor_name) VALUES(2, 'TPR-X', 'B')")
    dup = False
    try:
        scratch.execute("INSERT INTO k_tprm_vendor_risk_assessments(org_id, vendor_code, vendor_name) VALUES(1, 'TPR-X', 'C')")
    except sqlite3.IntegrityError:
        dup = True
    scratch.close()
    assert cols == list(COLUMNS)
    assert dup
    block = src[src.index("TPRM_VENDOR_RISK_SCHEMA = "):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block
    assert "{TABLE" not in block


def test_empty_org(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_tprm_vendor_risk_assessments")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_vendors"] == 0 and s["avg_tprm_score"] == 100.0
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k != "avg_tprm_score")
    assert d["vendors"] == []
    assert d["crosswalk_ids"] == CROSSWALK
    assert d["as_of_date"] == dt.date.today().isoformat()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_tprm_vendor_risk_assessments)").fetchall()}
    assert cols == set(COLUMNS)


def test_seeded_demo_six_vendors(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows()
    assert [r["vendor_code"] for r in rows] == SEED_CODES
    assert all(not str(r["vendor_code"]).startswith("RS-") for r in rows)
    d = _get(TestClient(fastapi_app))
    m = {x["vendor_code"]: x for x in d["vendors"]}
    assert d["summary"]["total_vendors"] == 6
    assert m["TPR-01"]["status"] == "fail" and m["TPR-02"]["status"] == "fail"
    assert m["TPR-03"]["status"] == "warn" and m["TPR-04"]["status"] == "warn"
    assert m["TPR-05"]["status"] == "pass" and m["TPR-06"]["status"] == "pass"
    s = d["summary"]
    assert (s["fail_count"], s["warn_count"], s["pass_count"]) == (2, 2, 2)

    v1 = m["TPR-01"]
    assert v1["vendor_name"] == "PayStream Global Payroll" and v1["service_category"] == "payroll_hr"
    assert v1["criticality_tier"] == "tier1_critical" and v1["annual_spend_usd"] == 1250000.0
    assert v1["days_until_soc2_expiry"] == -45 and v1["days_since_sig_review"] == 480
    assert v1["fourth_party_subprocessor"] == "ApexCloud US-East" and v1["score"] == 0
    assert _codes(d, "TPR-01") == {
        "tprm_open_critical_findings": "critical",
        "tprm_soc2_attestation_expired_no_bridge_letter": "critical",
        "tprm_dpa_baa_missing_tier1_critical": "critical",
        "tprm_sig_lite_review_overdue": "high",
        "tprm_fourth_party_single_region_concentration": "high",
    }
    assert _penalties(d, "TPR-01")["tprm_open_critical_findings"] == 35

    v2 = m["TPR-02"]
    assert v2["vendor_name"] == "VelocityCRM Enterprise" and v2["service_category"] == "saas_crm"
    assert v2["days_until_soc2_expiry"] == 140 and v2["days_since_sig_review"] == 190
    assert v2["score"] == 50 and v2["status"] == "fail"
    assert _penalties(d, "TPR-02") == {
        "tprm_open_critical_findings": 35,
        "tprm_fourth_party_single_region_concentration": 15,
    }

    v3 = m["TPR-03"]
    assert v3["vendor_name"] == "ClearLedger Merchant Gateway" and v3["service_category"] == "payment_processor"
    assert v3["days_until_soc2_expiry"] == -20 and v3["bridge_letter_active"] is True
    assert v3["score"] == 85 and v3["status"] == "warn"
    assert _penalties(d, "TPR-03") == {"tprm_soc2_expired_bridge_letter_active": 15}
    assert _codes(d, "TPR-03") == {"tprm_soc2_expired_bridge_letter_active": "high"}

    v4 = m["TPR-04"]
    assert v4["vendor_name"] == "SentinelWatch Managed SOC" and v4["criticality_tier"] == "tier2_high"
    assert v4["days_until_soc2_expiry"] == 38 and v4["days_since_sig_review"] == 410
    assert v4["fourth_party_subprocessor"] == "OmniDNS Global"
    assert v4["score"] == 70 and v4["status"] == "warn"
    assert _codes(d, "TPR-04") == {
        "tprm_soc2_attestation_expires_within_60d": "medium",
        "tprm_sig_lite_review_overdue": "high",
    }

    for code, days, sig in (("TPR-05", 250, 80), ("TPR-06", 295, 55)):
        x = m[code]
        assert x["score"] == 100 and x["findings"] == [] and x["status"] == "pass"
        assert x["days_until_soc2_expiry"] == days and x["days_since_sig_review"] == sig
    assert m["TPR-05"]["vendor_name"] == "IronVault GovCloud PaaS" and m["TPR-05"]["annual_spend_usd"] == 4400000.0
    assert m["TPR-05"]["fourth_party_subprocessor"] == "Multi-Region Sovereign Mesh"
    assert m["TPR-06"]["vendor_name"] == "Meridian Benefits Portal"

    assert s["total_annual_spend_usd"] == 9600000.0
    assert s["expired_soc2_no_bridge_count"] == 1
    assert s["bridge_letter_active_count"] == 1
    assert s["expiring_60d_count"] == 1
    assert s["dpa_gap_count"] == 1
    assert s["sig_overdue_count"] == 2
    assert s["fourth_party_concentration_count"] == 2
    assert s["open_critical_findings_total"] == 3
    assert s["avg_tprm_score"] == round((0 + 50 + 85 + 70 + 100 + 100) / 6, 1)


def test_all_six_filters(monkeypatch):
    _auth(monkeypatch)
    _seed_demo_rows()
    client = TestClient(fastapi_app)
    d = _get(client, criticality_tier="TIER1_CRITICAL")
    assert d["filters"]["criticality_tier"] == "tier1_critical"
    assert sorted(x["vendor_code"] for x in d["vendors"]) == ["TPR-01", "TPR-02", "TPR-03", "TPR-05"]
    d = _get(client, criticality_tier="tier2_high")
    assert sorted(x["vendor_code"] for x in d["vendors"]) == ["TPR-04", "TPR-06"]
    d = _get(client, service_category="payroll_hr")
    assert d["filters"]["service_category"] == "payroll_hr"
    assert sorted(x["vendor_code"] for x in d["vendors"]) == ["TPR-01", "TPR-06"]
    d = _get(client, service_category="MANAGED_SOC")
    assert [x["vendor_code"] for x in d["vendors"]] == ["TPR-04"]
    for st, codes in (("FAIL", ["TPR-01", "TPR-02"]), ("warn", ["TPR-03", "TPR-04"]), ("pass", ["TPR-05", "TPR-06"])):
        d = _get(client, status=st)
        assert sorted(x["vendor_code"] for x in d["vendors"]) == codes
    d = _get(client, dpa_baa_executed="true")
    assert d["filters"]["dpa_baa_executed"] is True
    assert sorted(x["vendor_code"] for x in d["vendors"]) == ["TPR-02", "TPR-03", "TPR-04", "TPR-05", "TPR-06"]
    d = _get(client, dpa_baa_executed="false")
    assert [x["vendor_code"] for x in d["vendors"]] == ["TPR-01"]
    d = _get(client, fourth_party_single_region_risk="true")
    assert d["filters"]["fourth_party_single_region_risk"] is True
    assert sorted(x["vendor_code"] for x in d["vendors"]) == ["TPR-01", "TPR-02"]
    d = _get(client, fourth_party_single_region_risk="false")
    assert sorted(x["vendor_code"] for x in d["vendors"]) == ["TPR-03", "TPR-04", "TPR-05", "TPR-06"]
    d = _get(client, q="velocitycrm")
    assert [x["vendor_code"] for x in d["vendors"]] == ["TPR-02"]
    d = _get(client, q="OMNIDNS")
    assert [x["vendor_code"] for x in d["vendors"]] == ["TPR-04"]
    d = _get(client, q="apexcloud")
    assert sorted(x["vendor_code"] for x in d["vendors"]) == ["TPR-01", "TPR-02"]
    d = _get(client, q="meridian benefits program owner")
    assert [x["vendor_code"] for x in d["vendors"]] == ["TPR-06"]
    d = _get(client, q="tpr-0")
    assert d["summary"]["total_vendors"] == 6
    d = _get(client, criticality_tier="bogus", status="bogus", dpa_baa_executed="maybe")
    assert d["summary"]["total_vendors"] == 6
    d = _get(client, status="fail", fourth_party_single_region_risk="true", criticality_tier="tier1_critical")
    assert sorted(x["vendor_code"] for x in d["vendors"]) == ["TPR-01", "TPR-02"]


def test_markdown_rendering(monkeypatch):
    _auth(monkeypatch)
    _seed_demo_rows()
    client = TestClient(fastapi_app)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    assert "tprm-sig-soc2-fourthparty-audit.md" in r.headers.get("content-disposition", "")
    body = r.text
    assert body.startswith("# Third-Party Vendor Risk Management (TPRM)")
    for code in SEED_CODES:
        assert code in body
    assert "## Summary" in body and "## Vendors" in body and "## Findings" in body and "## Crosswalk" in body
    assert "tprm_soc2_attestation_expired_no_bridge_letter" in body
    assert "[HIGH] TPR-03 tprm_soc2_expired_bridge_letter_active" in body
    assert "[MEDIUM] TPR-04 tprm_soc2_attestation_expires_within_60d" in body
    for cid in CROSSWALK:
        assert f"- {cid}" in body
    assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "status": "pass"})
    assert "TPR-05" in r.text and "TPR-01" not in r.text
    with conn() as c:
        _reset(c)
    r = client.get(URL, params={"format": "markdown"})
    assert r.status_code == 200 and "No findings." in r.text


def test_soc2_and_bridge_letter_rules(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _vendor(c, "S-MISSING", soc2_type2_expiry_date=None)
        _vendor(c, "S-EXP-NOBRIDGE", soc2_type2_expiry_date=_shift(-1), bridge_letter_valid=0)
        _vendor(c, "S-EXP-BRIDGE", soc2_type2_expiry_date=_shift(-1), bridge_letter_valid=1)
        _vendor(c, "S-TODAY", soc2_type2_expiry_date=_shift(0))
        _vendor(c, "S-60", soc2_type2_expiry_date=_shift(60))
        _vendor(c, "S-61", soc2_type2_expiry_date=_shift(61))
    d = _get(TestClient(fastapi_app))
    miss = _one(d, "S-MISSING")
    assert miss["days_until_soc2_expiry"] is None
    assert _codes(d, "S-MISSING") == {"tprm_soc2_attestation_expired_no_bridge_letter": "critical"}
    assert miss["score"] == 70 and miss["status"] == "fail"
    nb = _one(d, "S-EXP-NOBRIDGE")
    assert _penalties(d, "S-EXP-NOBRIDGE") == {"tprm_soc2_attestation_expired_no_bridge_letter": 30}
    assert nb["status"] == "fail" and nb["soc2_expired_no_bridge"] is True
    br = _one(d, "S-EXP-BRIDGE")
    assert _penalties(d, "S-EXP-BRIDGE") == {"tprm_soc2_expired_bridge_letter_active": 15}
    assert br["score"] == 85 and br["status"] == "warn"
    for code in ("S-TODAY", "S-60"):
        assert _codes(d, code) == {"tprm_soc2_attestation_expires_within_60d": "medium"}
        assert _one(d, code)["score"] == 90 and _one(d, code)["status"] == "warn"
    assert _one(d, "S-61")["findings"] == [] and _one(d, "S-61")["status"] == "pass"
    s = d["summary"]
    assert s["expired_soc2_no_bridge_count"] == 2
    assert s["bridge_letter_active_count"] == 1
    assert s["expiring_60d_count"] == 2


def test_dpa_sig_fourth_party_and_critical_finding_rules(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _vendor(c, "D-T1", criticality_tier="tier1_critical", dpa_baa_executed=0)
        _vendor(c, "D-T2", criticality_tier="tier2_high", dpa_baa_executed=0)
        _vendor(c, "D-T3", criticality_tier="tier3_standard", dpa_baa_executed=0)
        _vendor(c, "G-365", sig_lite_review_date=_shift(-365))
        _vendor(c, "G-366", sig_lite_review_date=_shift(-366))
        _vendor(c, "G-MISSING", sig_lite_review_date=None)
        _vendor(c, "F-SINGLE", fourth_party_single_region_risk=1)
        _vendor(c, "C-OPEN", open_critical_findings=1)
        _vendor(c, "OK-01")
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "D-T1") == {"tprm_dpa_baa_missing_tier1_critical": "critical"}
    assert _penalties(d, "D-T1") == {"tprm_dpa_baa_missing_tier1_critical": 25}
    assert _one(d, "D-T1")["score"] == 75 and _one(d, "D-T1")["status"] == "fail"
    for code in ("D-T2", "D-T3"):
        assert _codes(d, code) == {"tprm_dpa_baa_missing": "high"}
        assert _penalties(d, code) == {"tprm_dpa_baa_missing": 15}
        assert _one(d, code)["score"] == 85 and _one(d, code)["status"] == "warn"
    assert _one(d, "G-365")["findings"] == [] and _one(d, "G-365")["status"] == "pass"
    assert _one(d, "G-365")["days_since_sig_review"] == 365
    assert _penalties(d, "G-366") == {"tprm_sig_lite_review_overdue": 20}
    assert _one(d, "G-366")["score"] == 80 and _one(d, "G-366")["status"] == "warn"
    gm = _one(d, "G-MISSING")
    assert gm["days_since_sig_review"] is None
    assert _codes(d, "G-MISSING") == {"tprm_sig_lite_review_overdue": "high"}
    assert _penalties(d, "F-SINGLE") == {"tprm_fourth_party_single_region_concentration": 15}
    assert _one(d, "F-SINGLE")["status"] == "warn"
    co = _one(d, "C-OPEN")
    assert _penalties(d, "C-OPEN") == {"tprm_open_critical_findings": 35}
    assert co["score"] == 65 and co["status"] == "fail"
    assert _one(d, "OK-01")["score"] == 100 and _one(d, "OK-01")["status"] == "pass"
    s = d["summary"]
    assert s["dpa_gap_count"] == 3
    assert s["sig_overdue_count"] == 2
    assert s["fourth_party_concentration_count"] == 1
    assert s["open_critical_findings_total"] == 1


def test_score_floor_and_status_thresholds(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _vendor(c, "Z-ALL", criticality_tier="tier1_critical", soc2_type2_expiry_date=_shift(-10), bridge_letter_valid=0,
                sig_lite_review_date=_shift(-400), dpa_baa_executed=0, fourth_party_single_region_risk=1,
                open_critical_findings=3)
        # high 15 + high 20 = 35 -> score 65 warn; add medium via expiring -> 55 fail by score
        _vendor(c, "Z-SCORE", soc2_type2_expiry_date=_shift(30), sig_lite_review_date=_shift(-400),
                fourth_party_single_region_risk=1)
    d = _get(TestClient(fastapi_app))
    z = _one(d, "Z-ALL")
    assert z["score"] == 0 and z["status"] == "fail" and z["critical_findings"] == 3
    zs = _one(d, "Z-SCORE")
    assert zs["score"] == 55 and zs["status"] == "fail" and zs["critical_findings"] == 0


def test_scope_required():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def test_table_recreation_after_drop(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _vendor(c, "E-01")
        c.execute("DROP TABLE k_tprm_vendor_risk_assessments")
    d = _get(TestClient(fastapi_app))
    assert d["summary"]["total_vendors"] == 0
    kcontracts.ensure_tprm_vendor_risk_table()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(k_tprm_vendor_risk_assessments)").fetchall()}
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
    txt = txt[txt.index("TPRM_VENDOR_RISK_SCHEMA = "):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_1560_tprm_vendor_risk_demo"):seed_src.index("def main(argv=None):")]
    spec_src = "\n".join(l for l in (ROOT / "app/p4/apispec.py").read_text().splitlines() if "contracts/tprm-sig-soc2-fourthparty-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = (ROOT / "tests/test_v1560_tprm_sig_soc2_fourthparty_audit.py").read_text()
    for blob in (txt, seed_src, spec_src, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
    assert "tprm-sig-soc2-fourthparty-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "tprm-sig-soc2-fourthparty-audit" in (ROOT / "docs/api/README.md").read_text()
