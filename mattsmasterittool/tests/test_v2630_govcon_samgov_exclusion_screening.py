"""Tests for v26.30 Enterprise GovCon SAM.gov UEI Registration Currency (FAR 52.204-7 / FAR 52.204-13) & Subcontractor Exclusion / Debarment Screening Auditor (FAR 9.405 / FAR 52.209-6 / 2 CFR Part 180)."""
import datetime as dt
import hashlib
import importlib.util
import io
import json
import os
import tempfile
import urllib.error
import urllib.parse
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2630_sam_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent

URL = "/api/v1/contracts/govcon-samgov-exclusion-screening-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_samgov_vendor_screenings"
COLUMNS = (
    "id", "org_id", "contract_id", "screening_ref", "vendor_name", "uei_sam", "cage_code",
    "subcontract_value_usd", "registration_status", "registration_expires_on", "active_exclusion_flag",
    "exclusion_type", "far52209_6_cert_signed", "last_screened_at", "source_mode", "last_http_status",
    "response_sha256", "notes", "created_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_samgov_vendor_screenings(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
SUMMARY_KEYS = (
    "total_vendors", "compliant_count", "at_risk_count", "non_compliant_count", "active_exclusion_hits",
    "expired_or_inactive_uei_count", "missing_far52209_6_cert_count", "stale_screening_count",
    "vendors_over_35k_count", "total_subcontract_value_usd", "blocked_or_at_risk_value_usd",
    "samgov_screening_readiness_pct",
)
CLAUSE_REFS = ["FAR 9.405", "FAR 52.209-6", "FAR 52.204-7", "FAR 52.204-13", "2 CFR Part 180"]
SEED_REFS = ["SAM-01", "SAM-02", "SAM-03", "SAM-04", "SAM-05", "SAM-06"]
SEVERITY_SORTED = ["SAM-04", "SAM-05", "SAM-06", "SAM-03", "SAM-01", "SAM-02"]
FAKE_KEY = "unit-test-placeholder-key-0000"


def _auth(monkeypatch, org=1):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": org, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _ahead(n):
    return (dt.date.today() + dt.timedelta(days=n)).isoformat()


def _reset(c):
    kcontracts.ensure_govcon_samgov_vendor_screenings_table()
    c.execute("DELETE FROM k_govcon_samgov_vendor_screenings")


def _row(c, ref, **kw):
    # Default: active UEI far from expiry, no exclusion, cert signed, screened recently, over 35k.
    row = dict(
        org_id=1, contract_id=None, screening_ref=ref, vendor_name="Test Vendor Services",
        uei_sam="TESTUEI00001", cage_code="1TS01", subcontract_value_usd=100000.0,
        registration_status="active", registration_expires_on=_ahead(300), active_exclusion_flag=0,
        exclusion_type="none", far52209_6_cert_signed=1, last_screened_at=_ahead(-3), source_mode="seeded",
        last_http_status=200, response_sha256=None, notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, ref):
    return next(x for x in d["screenings"] if x["screening_ref"] == ref)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _refs(d):
    return [x["screening_ref"] for x in d["screenings"]]


def _seed_demo_rows():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2630_sam", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        mod.seed_govcon_samgov_vendor_screenings(s, 1, {})


def _seeded(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _auth(monkeypatch, org=1)
    return TestClient(fastapi_app)


def test_schema_columns_unique_index_and_empty_org(monkeypatch):
    with conn() as c:
        _reset(c)
        info = c.execute("PRAGMA table_info(k_govcon_samgov_vendor_screenings)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_samgov_vendor_screenings)").fetchall() if r[2]]
        assert "ux_k_govcon_samgov_vendor_screenings_org_ref" in idx
        defaults = {r[1]: r[4] for r in info}
        assert "active" in str(defaults["registration_status"])
        assert "seeded" in str(defaults["source_mode"])
        assert str(defaults["far52209_6_cert_signed"]) == "1"
        assert str(defaults["active_exclusion_flag"]) == "0"
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["screenings"] == [] and d["findings"] == []
    sm = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in sm, k
    assert sm["total_vendors"] == 0 and sm["total_subcontract_value_usd"] == 0.0
    assert sm["blocked_or_at_risk_value_usd"] == 0.0
    assert sm["samgov_screening_readiness_pct"] == 100.0
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["as_of_date"] == dt.date.today().isoformat()
    assert d["filters"] == {"registration_status": None, "status": None, "above_35k_only": False}
    for k in ("generated_at", "as_of_date", "org_id", "filters", "summary", "screenings", "findings", "clause_refs"):
        assert k in d, k


def test_unique_index_blocks_duplicate_ref_per_org():
    import sqlite3
    with conn() as c:
        _reset(c)
        _row(c, "DUP-01")
        _row(c, "DUP-01", org_id=2)
        try:
            _row(c, "DUP-01")
            raised = False
        except sqlite3.IntegrityError:
            raised = True
        assert raised


def test_seed_idempotent_six_vendors():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT screening_ref, uei_sam, cage_code, source_mode FROM "
                         "k_govcon_samgov_vendor_screenings WHERE org_id=1 ORDER BY screening_ref").fetchall()
    assert [r[0] for r in rows] == SEED_REFS
    for r in rows:
        assert len(r[1]) == 12 and r[1].isalnum()
        assert len(r[2]) == 5
        assert r[3] == "seeded"


def test_seeded_summary_rollup_and_value_math(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client)
    sm = d["summary"]
    assert _refs(d) == SEVERITY_SORTED
    assert sm["total_vendors"] == 6
    assert sm["compliant_count"] == 2
    assert sm["at_risk_count"] == 1
    assert sm["non_compliant_count"] == 3
    assert sm["active_exclusion_hits"] == 1
    assert sm["expired_or_inactive_uei_count"] == 1
    assert sm["missing_far52209_6_cert_count"] == 1
    assert sm["stale_screening_count"] == 1
    assert sm["vendors_over_35k_count"] == 6
    assert sm["total_subcontract_value_usd"] == 8420000.0
    assert sm["blocked_or_at_risk_value_usd"] == 5170000.0
    assert sm["samgov_screening_readiness_pct"] == 33.3
    assert len(d["findings"]) == sum(x["finding_count"] for x in d["screenings"])


def test_compliant_vendors_have_no_findings(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client)
    for ref in ("SAM-01", "SAM-02"):
        x = _one(d, ref)
        assert x["status"] == "compliant" and x["findings"] == []
        assert x["registration_status"] == "active" and x["active_exclusion_flag"] == 0


def test_at_risk_expiring_soon_and_stale_screening(monkeypatch):
    client = _seeded(monkeypatch)
    x = _one(_get(client), "SAM-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"samgov_registration_expiring_soon", "screening_stale_over_90d"}
    assert x["days_until_registration_expires"] == 18
    assert x["days_since_last_screened"] == 110


def test_non_compliant_active_exclusion_hit(monkeypatch):
    client = _seeded(monkeypatch)
    x = _one(_get(client), "SAM-04")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"active_samgov_exclusion_hit"}
    assert x["exclusion_type"] == "prohibition_restriction"
    assert x["findings"][0]["severity"] == "critical"
    assert "FAR 9.405" in x["findings"][0]["clause_ref"]


def test_non_compliant_expired_uei(monkeypatch):
    client = _seeded(monkeypatch)
    x = _one(_get(client), "SAM-05")
    assert x["status"] == "non_compliant"
    assert "samgov_registration_not_active" in _codes(x)
    assert "samgov_registration_expired" in _codes(x)
    assert x["days_until_registration_expires"] == -21


def test_non_compliant_missing_far52209_6_cert_over_35k(monkeypatch):
    client = _seeded(monkeypatch)
    x = _one(_get(client), "SAM-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"missing_far52209_6_cert_over_35k"}
    assert x["far52209_6_cert_signed"] == 0 and x["above_35k"] is True


def test_below_35k_subcontract_exempt_from_cert_rule(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "LOW-01", subcontract_value_usd=35000.0, far52209_6_cert_signed=0)
        _row(c, "LOW-02", subcontract_value_usd=12000.0, far52209_6_cert_signed=0)
        _row(c, "LOW-03", subcontract_value_usd=35000.01, far52209_6_cert_signed=0)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _one(d, "LOW-01")["status"] == "compliant"
    assert _one(d, "LOW-02")["status"] == "compliant"
    assert _codes(_one(d, "LOW-03")) == {"missing_far52209_6_cert_over_35k"}
    assert d["summary"]["vendors_over_35k_count"] == 1


def test_edge_rules_missing_screening_date_and_expiry_boundaries(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "EDG-01", last_screened_at=None)
        _row(c, "EDG-02", last_screened_at=_ahead(-90))
        _row(c, "EDG-03", last_screened_at=_ahead(-91))
        _row(c, "EDG-04", registration_expires_on=_ahead(30))
        _row(c, "EDG-05", registration_expires_on=_ahead(31))
        _row(c, "EDG-06", registration_expires_on=_ahead(0))
        _row(c, "EDG-07", registration_status="not_found")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _codes(_one(d, "EDG-01")) == {"screening_stale_over_90d"}
    assert _one(d, "EDG-02")["status"] == "compliant"
    assert _one(d, "EDG-03")["status"] == "at_risk"
    assert _codes(_one(d, "EDG-04")) == {"samgov_registration_expiring_soon"}
    assert _one(d, "EDG-05")["status"] == "compliant"
    assert _codes(_one(d, "EDG-06")) == {"samgov_registration_expiring_soon"}
    x = _one(d, "EDG-07")
    assert x["status"] == "non_compliant" and _codes(x) == {"samgov_registration_not_active"}


def test_filter_registration_status(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, registration_status="expired")
    assert _refs(d) == ["SAM-05"] and d["filters"]["registration_status"] == "expired"
    assert sorted(_refs(_get(client, registration_status="ACTIVE"))) == ["SAM-01", "SAM-02", "SAM-03", "SAM-04", "SAM-06"]
    assert _get(client, registration_status="bogus")["filters"]["registration_status"] is None


def test_filter_status(monkeypatch):
    client = _seeded(monkeypatch)
    assert _refs(_get(client, status="compliant")) == ["SAM-01", "SAM-02"]
    assert _refs(_get(client, status="at_risk")) == ["SAM-03"]
    d = _get(client, status="non-compliant")
    assert _refs(d) == ["SAM-04", "SAM-05", "SAM-06"] and d["filters"]["status"] == "non_compliant"
    assert d["summary"]["blocked_or_at_risk_value_usd"] == 4020000.0
    assert d["summary"]["samgov_screening_readiness_pct"] == 0.0


def test_filter_above_35k_only(monkeypatch):
    client = _seeded(monkeypatch)
    with conn() as c:
        _row(c, "SAM-07", subcontract_value_usd=9000.0)
    d = _get(client, above_35k_only="1")
    assert _refs(d) == SEVERITY_SORTED and d["filters"]["above_35k_only"] is True
    assert "SAM-07" in _refs(_get(client, above_35k_only="0"))
    assert "SAM-07" in _refs(_get(client))
    assert "SAM-07" not in _refs(_get(client, above_35k_only="true"))


def test_multi_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    with conn() as c:
        _row(c, "ORG2-01", org_id=2, subcontract_value_usd=500000.0, active_exclusion_flag=1)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert _refs(d) == ["ORG2-01"] and d["org_id"] == 2
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["total_subcontract_value_usd"] == 500000.0
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert sorted(_refs(d)) == SEED_REFS
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["screenings"] == []
    _auth(monkeypatch, org=None)
    assert _get(TestClient(fastapi_app))["screenings"] == []


def test_scope_is_compliance_read(monkeypatch):
    seen = _auth(monkeypatch, org=1)
    _get(TestClient(fastapi_app))
    assert seen == ["compliance:read"]


def test_unauthenticated_and_wrong_scope_rejected():
    import time

    client = TestClient(fastapi_app)
    r = client.get(URL)
    assert r.status_code == 401, r.text
    with conn() as c:
        c.execute("CREATE TABLE IF NOT EXISTS api_tokens(token_hash TEXT PRIMARY KEY, client_id TEXT, org_id INTEGER, "
                  "scopes TEXT, exp REAL)")
        cols = {row[1] for row in c.execute("PRAGMA table_info(api_tokens)").fetchall()}
        for col, decl in (("kind", "TEXT"), ("revoked", "INTEGER"), ("allow_ips", "TEXT")):
            if col not in cols:
                c.execute("ALTER TABLE api_tokens ADD COLUMN " + col + " " + decl)
        c.execute("INSERT OR REPLACE INTO api_tokens(token_hash, client_id, org_id, scopes, exp) VALUES(?,?,?,?,?)",
                  (hashlib.sha256(b"v2630-sam-wrong-scope").hexdigest(), "v2630-test", 1, "assets:read",
                   time.time() + 3600))
    r = client.get(URL, headers={"Authorization": "Bearer not-a-real-token"})
    assert r.status_code == 401, r.text
    r = client.get(URL, headers={"Authorization": "Bearer v2630-sam-wrong-scope"})
    assert r.status_code == 403, r.text


def test_api_spec_presence():
    assert KEY in apispec.PUBLIC
    assert apispec.PUBLIC[KEY]["scope"] == "compliance:read"
    assert KEY in apispec._EXTRA_TREES
    assert KEY in apispec.SINGLE_OBJECTS
    src = (ROOT / "app/p4/apispec.py").read_text()
    assert src.count("SINGLE_OBJECTS = ") == 1
    spec = (ROOT / "docs/api/openapi-v1.json").read_text()
    assert URL in spec
    assert URL in (ROOT / "docs/api/README.md").read_text()


class _FakeResp:
    def __init__(self, payload, status=200):
        self._b = json.dumps(payload).encode("utf-8")
        self.status = status

    def read(self):
        return self._b

    def getcode(self):
        return self.status

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _mock_urlopen(monkeypatch, entity_payload, exclusion_payload, calls):
    def fake(req, timeout=None):
        url = req.full_url
        calls.append((url, timeout))
        assert url.startswith("https://api.sam.gov/")
        if "/v3/entities" in url:
            return _FakeResp(entity_payload)
        if "/v4/exclusions" in url:
            return _FakeResp(exclusion_payload)
        raise AssertionError(url)

    monkeypatch.setattr(kcontracts.urllib.request, "urlopen", fake)


def test_live_sync_missing_key_returns_clean_error(monkeypatch):
    monkeypatch.delenv("SAM_GOV_API_KEY", raising=False)
    monkeypatch.delenv("SAMGOV_API_KEY", raising=False)

    def boom(*a, **k):
        raise AssertionError("network must not be called without a key")

    monkeypatch.setattr(kcontracts.urllib.request, "urlopen", boom)
    res = kcontracts.sync_samgov_vendor_screening_live("TESTUEI00001")
    assert res["ok"] is False and res["error"] == "missing_sam_gov_api_key" and res["http_status"] == 0


def test_live_sync_mocked_active_clean(monkeypatch):
    calls = []
    ent = {"totalRecords": 1, "entityData": [{"entityRegistration": {
        "ueiSAM": "TESTUEI00001", "cageCode": "1TS01", "registrationStatus": "A",
        "registrationExpirationDate": _ahead(200), "exclusionStatusFlag": "N"}}]}
    exc = {"totalRecords": 0, "excludedEntity": []}
    _mock_urlopen(monkeypatch, ent, exc, calls)
    res = kcontracts.sync_samgov_vendor_screening_live("testuei00001", api_key=FAKE_KEY)
    assert res["ok"] is True
    assert res["entity_http_status"] == 200 and res["exclusion_http_status"] == 200
    assert res["registration_status"] == "active"
    assert res["registration_expires_on"] == _ahead(200)
    assert res["cage_code"] == "1TS01"
    assert res["active_exclusion_flag"] == 0 and res["exclusion_count"] == 0
    assert len(res["response_sha256"]) == 64
    assert res["uei_sam"] == "TESTUEI00001"
    assert len(calls) == 2 and all(t == 15.0 for _, t in calls)
    assert all("ueiSAM=TESTUEI00001" in u for u, _ in calls)
    assert FAKE_KEY not in json.dumps(res)


def test_live_sync_mocked_active_exclusion_hit_and_key_from_env(monkeypatch):
    calls = []
    monkeypatch.delenv("SAM_GOV_API_KEY", raising=False)
    monkeypatch.setenv("SAMGOV_API_KEY", FAKE_KEY)
    ent = {"totalRecords": 1, "entityData": [{"entityRegistration": {
        "ueiSAM": "TESTUEI00002", "cageCode": "2TS02", "registrationStatus": "A",
        "registrationExpirationDate": "05/29/2027", "exclusionStatusFlag": "Y"}}]}
    exc = {"totalRecords": 1, "excludedEntity": [{"exclusionDetails": {"exclusionType": "Prohibition/Restriction"}}]}
    _mock_urlopen(monkeypatch, ent, exc, calls)
    res = kcontracts.sync_samgov_vendor_screening_live("TESTUEI00002")
    assert res["ok"] is True
    assert res["active_exclusion_flag"] == 1 and res["exclusion_count"] == 1
    assert res["registration_expires_on"] == "2027-05-29"
    assert all(FAKE_KEY in u for u, _ in calls)
    assert FAKE_KEY not in json.dumps(res)


def test_live_sync_mocked_not_found_and_http_error_redacts_key(monkeypatch):
    ent = {"totalRecords": 0, "entityData": []}
    calls = []
    _mock_urlopen(monkeypatch, ent, {"totalRecords": 0, "excludedEntity": []}, calls)
    res = kcontracts.sync_samgov_vendor_screening_live("TESTUEI00003", api_key=FAKE_KEY)
    assert res["registration_status"] == "not_found"

    def fail(req, timeout=None):
        raise urllib.error.HTTPError(req.full_url, 403, "Forbidden api_key=" + FAKE_KEY, {}, io.BytesIO(b""))

    monkeypatch.setattr(kcontracts.urllib.request, "urlopen", fail)
    res = kcontracts.sync_samgov_vendor_screening_live("TESTUEI00003", api_key=FAKE_KEY)
    assert res["ok"] is False
    assert res["entity_http_status"] == 403 and res["exclusion_http_status"] == 403
    assert FAKE_KEY not in json.dumps(res)

    def fail2(req, timeout=None):
        raise OSError("cannot reach " + req.full_url)

    monkeypatch.setattr(kcontracts.urllib.request, "urlopen", fail2)
    res = kcontracts.sync_samgov_vendor_screening_live("TESTUEI00003", api_key=FAKE_KEY)
    assert res["ok"] is False and FAKE_KEY not in json.dumps(res)
