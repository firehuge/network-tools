"""Tests for v27.70 GovCon OFAC Sanctions, FCPA Anti-Bribery & CFIUS/FOCI Foreign-Ownership Screening Auditor."""
import datetime as dt
import hashlib
import importlib.util
import io
import os
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2770_ofac_fcpa_cfius_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"

URL = "/api/v1/contracts/govcon-ofac-fcpa-cfius-screening-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_ofac_fcpa_cfius_screenings"
COLUMNS = (
    "id", "org_id", "screening_key", "contract_id", "entity_name", "entity_role", "country_iso2", "ofac_sdn_status",
    "ofac_last_screened_date", "fcpa_risk_tier", "fcpa_due_diligence_complete", "fcpa_red_flags", "cfius_foci_pct",
    "foci_mitigation_instrument", "dcsa_mitigation_approved", "contract_value_usd", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_ofac_fcpa_cfius_screenings(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
SUMMARY_KEYS = (
    "total_entities", "compliant", "at_risk", "non_compliant", "sdn_blocked_count", "potential_match_count",
    "stale_ofac_screenings", "open_fcpa_red_flags", "unmitigated_foci_count", "total_contract_value_usd",
    "blocked_or_at_risk_usd", "readiness_pct",
)
CLAUSE_REFS = ["31 CFR 501", "15 U.S.C. 78dd-1", "32 CFR 117.11"]
SEED_KEYS = ["OFC-01", "OFC-02", "OFC-03", "OFC-04", "OFC-05", "OFC-06"]
SEVERITY_SORTED = ["OFC-05", "OFC-06", "OFC-03", "OFC-04", "OFC-01", "OFC-02"]
TODAY = dt.date.today()


def _ago(days):
    return (TODAY - dt.timedelta(days=days)).isoformat()


def _auth(monkeypatch, org=1):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": org, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _reset(c):
    kcontracts.ensure_govcon_ofac_fcpa_cfius_screenings_table()
    c.execute("DELETE FROM k_govcon_ofac_fcpa_cfius_screenings")


def _row(c, key, **kw):
    # Default: healthy domestic subcontractor, SDN clear, screened 10 days ago, low FCPA risk, no foreign ownership.
    row = dict(
        org_id=1, screening_key=key, contract_id=None, entity_name="Test Screened Entity",
        entity_role="subcontractor", country_iso2="US", ofac_sdn_status="clear", ofac_last_screened_date=_ago(10),
        fcpa_risk_tier="low", fcpa_due_diligence_complete=1, fcpa_red_flags=0, cfius_foci_pct=0.0,
        foci_mitigation_instrument="none", dcsa_mitigation_approved=0, contract_value_usd=1000000.0, notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, key):
    return next(x for x in d["entities"] if x["screening_key"] == key)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _keys(d):
    return [x["screening_key"] for x in d["entities"]]


def _seed_demo_rows():
    if not SEED_PATH.exists():
        pytest.skip("private demo seed absent in public tree")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2770_ofac", SEED_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        mod.seed_govcon_ofac_fcpa_cfius_screenings(s, 1, {})


def _seeded(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _auth(monkeypatch, org=1)
    return TestClient(fastapi_app)


def _custom(monkeypatch, rows, org=1):
    with conn() as c:
        _reset(c)
        for key, kw in rows:
            _row(c, key, **kw)
    _auth(monkeypatch, org=org)
    return TestClient(fastapi_app)


def test_schema_columns_unique_index_and_defaults():
    with conn() as c:
        _reset(c)
        info = c.execute("PRAGMA table_info(k_govcon_ofac_fcpa_cfius_screenings)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_ofac_fcpa_cfius_screenings)").fetchall() if r[2]]
        assert "ux_k_govcon_ofac_fcpa_cfius_screenings_org_key" in idx
        defaults = {r[1]: r[4] for r in info}
        for col in ("fcpa_due_diligence_complete", "fcpa_red_flags", "cfius_foci_pct", "dcsa_mitigation_approved",
                    "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "screening_key", "entity_name", "entity_role", "country_iso2", "ofac_sdn_status",
                    "fcpa_risk_tier", "foci_mitigation_instrument"):
            assert notnull[col] == 1, col
        for col in ("contract_id", "ofac_last_screened_date", "notes"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    import inspect
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_ofac_fcpa_cfius_screenings_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_ofac_fcpa_cfius_screenings")
    kcontracts.ensure_govcon_ofac_fcpa_cfius_screenings_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_ofac_fcpa_cfius_screenings")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["entities"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_ofac_fcpa_cfius_screenings_table()


def test_unique_index_blocks_duplicate_key_per_org():
    import sqlite3
    with conn() as c:
        _reset(c)
        _row(c, "DUP-01")
        _row(c, "DUP-01", org_id=2)
        with pytest.raises(sqlite3.IntegrityError):
            _row(c, "DUP-01")


def test_empty_org_returns_zeros(monkeypatch):
    with conn() as c:
        _reset(c)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["entities"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    for k in SUMMARY_KEYS:
        assert sm[k] == 0, k
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["as_of_date"] == TODAY.isoformat()
    assert d["org_id"] == 1
    assert d["filters"] == {"entity_role": None, "status": None}
    for k in ("generated_at", "as_of_date", "org_id", "filters", "summary", "entities", "findings", "clause_refs"):
        assert k in d, k


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT screening_key, entity_role, contract_value_usd FROM k_govcon_ofac_fcpa_cfius_screenings "
                         "WHERE org_id=1 ORDER BY screening_key").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["subcontractor", "jv_partner", "foreign_agent", "hardware_vendor",
                                    "hardware_vendor", "cloud_supplier"]
    assert sum(r[2] for r in rows) == 236000000.0


def test_seed_function_called_from_main():
    if not SEED_PATH.exists():
        pytest.skip("private demo seed absent in public tree")
    import inspect
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2770_main", SEED_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    params = list(inspect.signature(mod.seed_govcon_ofac_fcpa_cfius_screenings).parameters)
    assert params == ["s", "org", "A"]
    assert "seed_govcon_ofac_fcpa_cfius_screenings(s, org, A)" in inspect.getsource(mod.main)


def test_seeded_rollup_math(monkeypatch):
    d = _get(_seeded(monkeypatch))
    sm = d["summary"]
    assert sm["total_entities"] == 6
    assert sm["compliant"] == 2
    assert sm["at_risk"] == 2
    assert sm["non_compliant"] == 2
    assert sm["sdn_blocked_count"] == 1
    assert sm["potential_match_count"] == 1
    assert sm["stale_ofac_screenings"] == 1
    assert sm["open_fcpa_red_flags"] == 2
    assert sm["unmitigated_foci_count"] == 1
    assert sm["total_contract_value_usd"] == 236000000.0
    assert sm["blocked_or_at_risk_usd"] == 120000000.0
    assert sm["readiness_pct"] == 33.3


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    d = _get(_seeded(monkeypatch))
    assert _keys(d) == SEVERITY_SORTED


def test_seeded_compliant_ofc01_ofc02(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "OFC-01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["country_iso2"] == "US" and a["ofac_sdn_status"] == "clear" and a["entity_role"] == "subcontractor"
    assert a["ofac_screening_age_days"] == 10 and a["fcpa_risk_tier"] == "low"
    assert a["cfius_foci_pct"] == 0.0 and a["contract_value_usd"] == 64000000.0
    b = _one(d, "OFC-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["country_iso2"] == "GB" and b["entity_role"] == "jv_partner"
    assert b["ofac_screening_age_days"] == 15 and b["fcpa_risk_tier"] == "medium"
    assert b["fcpa_due_diligence_complete"] == 1
    assert b["cfius_foci_pct"] == 24.0 and b["foci_mitigation_instrument"] == "ssa"
    assert b["dcsa_mitigation_approved"] == 1 and b["foci_10_pct_unmitigated"] is False
    assert b["contract_value_usd"] == 52000000.0


def test_seeded_at_risk_ofc03_stale_screening_high_fcpa(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "OFC-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"ofac_screening_stale", "fcpa_high_risk_due_diligence_incomplete"}
    assert x["country_iso2"] == "AE" and x["entity_role"] == "foreign_agent"
    assert x["ofac_screening_age_days"] == 125 and x["ofac_screening_stale"] is True
    assert x["fcpa_risk_tier"] == "high" and x["fcpa_due_diligence_complete"] == 0 and x["fcpa_red_flags"] == 0
    assert x["contract_value_usd"] == 28000000.0


def test_seeded_at_risk_ofc04_potential_match(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "OFC-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"ofac_potential_match"}
    assert x["country_iso2"] == "SG" and x["ofac_sdn_status"] == "potential_match"
    assert x["ofac_screening_age_days"] == 12 and x["ofac_screening_stale"] is False
    assert x["contract_value_usd"] == 19500000.0


def test_seeded_non_compliant_ofc05_sdn_blocked_red_flags(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "OFC-05")
    assert x["status"] == "non_compliant"
    assert {"ofac_sdn_blocked", "fcpa_red_flags_without_due_diligence"} <= _codes(x)
    assert x["country_iso2"] == "CN" and x["ofac_sdn_status"] == "sdn_blocked"
    assert x["fcpa_red_flags"] == 2 and x["fcpa_due_diligence_complete"] == 0
    assert x["contract_value_usd"] == 31000000.0


def test_seeded_non_compliant_ofc06_unmitigated_foci(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "OFC-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"foci_10_pct_unmitigated"}
    assert x["country_iso2"] == "LU" and x["entity_role"] == "cloud_supplier"
    assert x["cfius_foci_pct"] == 18.5 and x["foci_mitigation_instrument"] == "none"
    assert x["dcsa_mitigation_approved"] == 0
    assert x["contract_value_usd"] == 41500000.0


def test_ofac_sdn_status_values(monkeypatch):
    client = _custom(monkeypatch, [
        ("SDN-CLEAR", {"ofac_sdn_status": "clear"}),
        ("SDN-POT", {"ofac_sdn_status": "Potential Match"}),
        ("SDN-BLOCK", {"ofac_sdn_status": "sdn_blocked"}),
        ("SDN-UNSCR", {"ofac_sdn_status": "unscreened"}),
    ])
    d = _get(client)
    assert _one(d, "SDN-CLEAR")["status"] == "compliant"
    pot = _one(d, "SDN-POT")
    assert pot["status"] == "at_risk" and _codes(pot) == {"ofac_potential_match"}
    blk = _one(d, "SDN-BLOCK")
    assert blk["status"] == "non_compliant" and _codes(blk) == {"ofac_sdn_blocked"}
    uns = _one(d, "SDN-UNSCR")
    assert uns["status"] == "non_compliant" and _codes(uns) == {"ofac_unscreened"}
    sm = d["summary"]
    assert sm["sdn_blocked_count"] == 1 and sm["potential_match_count"] == 1


def test_ofac_screening_90_day_boundary(monkeypatch):
    client = _custom(monkeypatch, [
        ("AGE-89", {"ofac_last_screened_date": _ago(89)}),
        ("AGE-90", {"ofac_last_screened_date": _ago(90)}),
        ("AGE-91", {"ofac_last_screened_date": _ago(91)}),
        ("AGE-NONE", {"ofac_last_screened_date": None}),
        ("AGE-BAD", {"ofac_last_screened_date": "not-a-date"}),
    ])
    d = _get(client)
    for key in ("AGE-89", "AGE-90"):
        x = _one(d, key)
        assert x["status"] == "compliant" and x["ofac_screening_stale"] is False, key
    for key in ("AGE-91", "AGE-NONE", "AGE-BAD"):
        x = _one(d, key)
        assert x["status"] == "at_risk", key
        assert _codes(x) == {"ofac_screening_stale"}, key
    assert _one(d, "AGE-90")["ofac_screening_age_days"] == 90
    assert _one(d, "AGE-91")["ofac_screening_age_days"] == 91
    assert _one(d, "AGE-NONE")["ofac_screening_age_days"] is None
    assert d["summary"]["stale_ofac_screenings"] == 3


def test_fcpa_red_flags_and_due_diligence(monkeypatch):
    client = _custom(monkeypatch, [
        ("RF-OPEN", {"fcpa_red_flags": 3, "fcpa_due_diligence_complete": 0}),
        ("RF-CLEARED", {"fcpa_red_flags": 2, "fcpa_due_diligence_complete": 1}),
        ("RF-NONE", {"fcpa_red_flags": 0, "fcpa_due_diligence_complete": 0}),
    ])
    d = _get(client)
    op = _one(d, "RF-OPEN")
    assert op["status"] == "non_compliant" and _codes(op) == {"fcpa_red_flags_without_due_diligence"}
    cleared = _one(d, "RF-CLEARED")
    assert cleared["status"] == "compliant" and cleared["findings"] == []
    assert _one(d, "RF-NONE")["status"] == "compliant"
    assert d["summary"]["open_fcpa_red_flags"] == 3


def test_fcpa_high_risk_tier_due_diligence(monkeypatch):
    client = _custom(monkeypatch, [
        ("HR-NODD", {"fcpa_risk_tier": "high", "fcpa_due_diligence_complete": 0}),
        ("HR-DD", {"fcpa_risk_tier": "high", "fcpa_due_diligence_complete": 1}),
        ("MR-NODD", {"fcpa_risk_tier": "medium", "fcpa_due_diligence_complete": 0}),
    ])
    d = _get(client)
    x = _one(d, "HR-NODD")
    assert x["status"] == "at_risk" and _codes(x) == {"fcpa_high_risk_due_diligence_incomplete"}
    assert _one(d, "HR-DD")["status"] == "compliant"
    assert _one(d, "MR-NODD")["status"] == "compliant"


def test_foci_10_pct_mitigation_and_dcsa_approval(monkeypatch):
    client = _custom(monkeypatch, [
        ("FO-SSA-OK", {"cfius_foci_pct": 24.0, "foci_mitigation_instrument": "ssa", "dcsa_mitigation_approved": 1}),
        ("FO-VT-OK", {"cfius_foci_pct": 40.0, "foci_mitigation_instrument": "voting_trust",
                      "dcsa_mitigation_approved": 1}),
        ("FO-NONE", {"cfius_foci_pct": 10.0, "foci_mitigation_instrument": "none", "dcsa_mitigation_approved": 0}),
        ("FO-SSA-NODCSA", {"cfius_foci_pct": 15.0, "foci_mitigation_instrument": "ssa", "dcsa_mitigation_approved": 0}),
        ("FO-PROXY-OK", {"cfius_foci_pct": 12.0, "foci_mitigation_instrument": "Proxy Agreement",
                         "dcsa_mitigation_approved": 1}),
    ])
    d = _get(client)
    for key in ("FO-SSA-OK", "FO-VT-OK", "FO-PROXY-OK"):
        x = _one(d, key)
        assert x["status"] == "compliant" and x["findings"] == [], key
    for key in ("FO-NONE", "FO-SSA-NODCSA"):
        x = _one(d, key)
        assert x["status"] == "non_compliant", key
        assert _codes(x) == {"foci_10_pct_unmitigated"}, key
    assert d["summary"]["unmitigated_foci_count"] == 2


def test_foci_5_to_10_pct_band(monkeypatch):
    client = _custom(monkeypatch, [
        ("FB-49", {"cfius_foci_pct": 4.9}),
        ("FB-50", {"cfius_foci_pct": 5.0}),
        ("FB-99", {"cfius_foci_pct": 9.9}),
        ("FB-SCA", {"cfius_foci_pct": 7.0, "foci_mitigation_instrument": "sca"}),
        ("FB-100", {"cfius_foci_pct": 10.0}),
    ])
    d = _get(client)
    assert _one(d, "FB-49")["status"] == "compliant"
    assert _one(d, "FB-SCA")["status"] == "compliant"
    for key in ("FB-50", "FB-99"):
        x = _one(d, key)
        assert x["status"] == "at_risk", key
        assert _codes(x) == {"foci_5_to_10_pct_no_instrument"}, key
    x = _one(d, "FB-100")
    assert x["status"] == "non_compliant" and _codes(x) == {"foci_10_pct_unmitigated"}


class _FakeResp:
    def __init__(self, body, status=200, url=kcontracts.OFAC_SDN_FEED_URL):
        self._body = body
        self.status = status
        self._url = url

    def getcode(self):
        return self.status

    def geturl(self):
        return self._url

    def read(self, n=-1):
        return self._body if n is None or n < 0 else self._body[:n]

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


_SDN_SAMPLE = (b'36,"AEROCARIBBEAN AIRLINES","-0- ","CUBA",-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- \r\n'
               b'101,"SAMPLE PERSON","individual","XX",-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,"note, with comma"\r\n'
               b'\x1a')


def test_live_feed_helper_mocked_success(monkeypatch):
    calls = []

    def fake_open(req, timeout_sec):
        calls.append((req.full_url, timeout_sec))
        return _FakeResp(_SDN_SAMPLE)

    monkeypatch.setattr(kcontracts, "_https_only_open", fake_open)
    r = kcontracts.verify_live_ofac_sdn_feed(timeout=7.5)
    assert calls == [("https://www.treasury.gov/ofac/downloads/sdn.csv", 7.5)]
    assert r["ok"] is True and r["http_status"] == 200
    assert r["bytes"] == len(_SDN_SAMPLE) and r["sdn_rows"] == 2
    assert r["sha256"] == hashlib.sha256(_SDN_SAMPLE).hexdigest()
    assert r["sha256_prefix"] == r["sha256"][:16]
    assert r["source_url"] == "https://www.treasury.gov/ofac/downloads/sdn.csv" and r["error"] == ""


def test_live_feed_helper_mocked_http_error(monkeypatch):
    def fake_open(req, timeout_sec):
        raise urllib.error.HTTPError(req.full_url, 503, "unavailable", {}, io.BytesIO(b""))

    monkeypatch.setattr(kcontracts, "_https_only_open", fake_open)
    r = kcontracts.verify_live_ofac_sdn_feed()
    assert r["ok"] is False and r["http_status"] == 503 and r["sdn_rows"] == 0
    assert r["error"] == "http_error_503"


def test_live_feed_helper_mocked_network_error_and_https_guard(monkeypatch):
    def fake_open(req, timeout_sec):
        raise OSError("offline")

    monkeypatch.setattr(kcontracts, "_https_only_open", fake_open)
    r = kcontracts.verify_live_ofac_sdn_feed()
    assert r["ok"] is False and r["error"] == "OSError" and r["bytes"] == 0

    def fake_redirect(req, timeout_sec):
        return _FakeResp(_SDN_SAMPLE, url="http://example.com/sdn.csv")

    monkeypatch.setattr(kcontracts, "_https_only_open", fake_redirect)
    r = kcontracts.verify_live_ofac_sdn_feed()
    assert r["ok"] is False and r["error"] == "ValueError"


def test_live_feed_helper_uses_https_only_open():
    import inspect
    src = inspect.getsource(kcontracts.verify_live_ofac_sdn_feed)
    assert "_https_only_open(" in src
    assert "urllib.request.urlopen" not in src
    assert kcontracts.OFAC_SDN_FEED_URL.startswith("https://")


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORG1-A", org_id=1, contract_value_usd=5000000.0)
        _row(c, "ORG2-A", org_id=2, contract_value_usd=7000000.0, ofac_sdn_status="sdn_blocked")
        _row(c, "ORG2-B", org_id=2, contract_value_usd=3000000.0)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _keys(d) == ["ORG1-A"] and d["org_id"] == 1
    assert d["summary"]["total_contract_value_usd"] == 5000000.0
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert sorted(_keys(d)) == ["ORG2-A", "ORG2-B"] and d["org_id"] == 2
    assert d["summary"]["total_contract_value_usd"] == 10000000.0
    assert d["summary"]["non_compliant"] == 1
    assert d["summary"]["blocked_or_at_risk_usd"] == 7000000.0
    _auth(monkeypatch, org=None)
    d = _get(TestClient(fastapi_app))
    assert d["entities"] == [] and d["summary"]["total_entities"] == 0


def test_filters(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, status="non_compliant")
    assert _keys(d) == ["OFC-05", "OFC-06"]
    assert d["filters"]["status"] == "non_compliant"
    d = _get(client, entity_role="hardware_vendor")
    assert sorted(_keys(d)) == ["OFC-04", "OFC-05"]
    d = _get(client, status="bogus", entity_role="bogus")
    assert d["summary"]["total_entities"] == 6


def test_auth_required_and_scope_enforced():
    client = TestClient(fastapi_app)
    with conn() as c:
        c.execute("CREATE TABLE IF NOT EXISTS api_tokens(token_hash TEXT PRIMARY KEY, client_id TEXT, org_id INTEGER, "
                  "scopes TEXT, exp REAL)")
        cols = {row[1] for row in c.execute("PRAGMA table_info(api_tokens)").fetchall()}
        for col, decl in (("kind", "TEXT"), ("revoked", "INTEGER"), ("allow_ips", "TEXT")):
            if col not in cols:
                c.execute("ALTER TABLE api_tokens ADD COLUMN " + col + " " + decl)
        c.execute("INSERT OR REPLACE INTO api_tokens(token_hash, client_id, org_id, scopes, exp) VALUES(?,?,?,?,?)",
                  (hashlib.sha256(b"v2770-ofac-wrong-scope").hexdigest(), "v2770-test", 1, "assets:read",
                   time.time() + 3600))
    r = client.get(URL, headers={"Authorization": "Bearer not-a-real-token"})
    assert r.status_code == 401, r.text
    r = client.get(URL, headers={"Authorization": "Bearer v2770-ofac-wrong-scope"})
    assert r.status_code == 403, r.text


def test_scope_requested_is_compliance_read(monkeypatch):
    with conn() as c:
        _reset(c)
    seen = _auth(monkeypatch, org=1)
    _get(TestClient(fastapi_app))
    assert seen == ["compliance:read"]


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


def test_findings_are_flat_and_reference_clauses(monkeypatch):
    d = _get(_seeded(monkeypatch))
    assert d["findings"]
    for f in d["findings"]:
        assert set(f) == {"code", "severity", "screening_key", "entity_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
    assert {f["screening_key"] for f in d["findings"]} == {"OFC-03", "OFC-04", "OFC-05", "OFC-06"}
    assert d["findings"][0]["screening_key"] == "OFC-05"
    refs = {f["clause_ref"] for f in d["findings"]}
    assert set(CLAUSE_REFS) <= refs
    assert d["clause_refs"] == CLAUSE_REFS


def test_no_nosec_comments_and_static_sql():
    import re
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py",
                "tests/test_v2770_govcon_ofac_fcpa_cfius_screening_audit.py"):
        src = (ROOT / rel).read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    import inspect
    src = inspect.getsource(kcontracts.build_govcon_ofac_fcpa_cfius_screening_audit)
    assert "FROM k_govcon_ofac_fcpa_cfius_screenings WHERE org_id = ?" in src
    assert "ensure_govcon_ofac_fcpa_cfius_screenings_table()" not in src
