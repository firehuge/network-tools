"""Tests for v26.40 Enterprise GovCon EO 14028 Sec 4 / OMB M-22-18 & M-23-16 / NIST SP 800-218 SSDF Secure Software Self-Attestation, SPDX / CycloneDX SBOM Minimum Elements & NVD 2.0 Software Supply-Chain Auditor."""
import datetime as dt
import hashlib
import importlib.util
import io
import json
import os
import tempfile
import urllib.error
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2640_sbom_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"

URL = "/api/v1/contracts/govcon-eo14028-sbom-ssdf-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_eo14028_sbom_attestations"
COLUMNS = (
    "id", "org_id", "contract_id", "sbom_ref", "product_name", "software_tier", "contract_value_usd",
    "sbom_format", "ntia_min_elements_complete", "m2218_self_attestation_signed", "m2218_poam_extension_expires",
    "ssdf_practice_pct", "open_kev_cve_count", "open_critical_nvd_cve_count", "vex_statement_published",
    "last_nvd_scan_at", "nvd_response_sha256", "notes", "created_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_eo14028_sbom_attestations(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
SUMMARY_KEYS = (
    "total_products", "compliant_count", "at_risk_count", "non_compliant_count", "open_kev_cve_total",
    "open_critical_nvd_cve_total", "missing_m2218_count", "incomplete_sbom_count", "stale_scan_count",
    "avg_ssdf_practice_pct", "total_contract_value_usd", "at_risk_contract_value_usd", "sbom_ssdf_readiness_pct",
)
CLAUSE_REFS = ["EO 14028 Sec 4", "OMB M-22-18", "OMB M-23-16", "NIST SP 800-218 SSDF", "NTIA SBOM Minimum Elements"]
SEED_REFS = ["SBM-01", "SBM-02", "SBM-03", "SBM-04", "SBM-05", "SBM-06"]
SEVERITY_SORTED = ["SBM-04", "SBM-05", "SBM-06", "SBM-03", "SBM-01", "SBM-02"]
FAKE_KEY = "unit-test-placeholder-nvd-0000"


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
    kcontracts.ensure_govcon_eo14028_sbom_attestations_table()
    c.execute("DELETE FROM k_govcon_eo14028_sbom_attestations")


def _row(c, ref, **kw):
    # Default: critical tier, CycloneDX SBOM with NTIA elements, attestation signed, SSDF 100, no CVEs,
    # VEX published, scanned recently.
    row = dict(
        org_id=1, contract_id=None, sbom_ref=ref, product_name="Test Software Product", software_tier="critical",
        contract_value_usd=100000.0, sbom_format="CycloneDX-1.5", ntia_min_elements_complete=1,
        m2218_self_attestation_signed=1, m2218_poam_extension_expires=None, ssdf_practice_pct=100.0,
        open_kev_cve_count=0, open_critical_nvd_cve_count=0, vex_statement_published=1,
        last_nvd_scan_at=_ahead(-3), nvd_response_sha256=None, notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, ref):
    return next(x for x in d["attestations"] if x["sbom_ref"] == ref)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _refs(d):
    return [x["sbom_ref"] for x in d["attestations"]]


def _seed_demo_rows():
    if not SEED_PATH.exists():
        pytest.skip("scripts/seed_full_demo.py is not part of this tree")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2640_sbom", SEED_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        mod.seed_govcon_eo14028_sbom_attestations(s, 1, {})


def _seeded(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _auth(monkeypatch, org=1)
    return TestClient(fastapi_app)


def test_schema_columns_unique_index_and_empty_org(monkeypatch):
    with conn() as c:
        _reset(c)
        info = c.execute("PRAGMA table_info(k_govcon_eo14028_sbom_attestations)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_eo14028_sbom_attestations)").fetchall() if r[2]]
        assert "ux_k_govcon_eo14028_sbom_attestations_org_ref" in idx
        defaults = {r[1]: r[4] for r in info}
        assert "critical" in str(defaults["software_tier"])
        assert "CycloneDX-1.5" in str(defaults["sbom_format"])
        assert str(defaults["ntia_min_elements_complete"]) == "1"
        assert str(defaults["m2218_self_attestation_signed"]) == "1"
        assert str(defaults["vex_statement_published"]) == "1"
        assert str(defaults["open_kev_cve_count"]) == "0"
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["attestations"] == [] and d["findings"] == []
    sm = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in sm, k
    assert sm["total_products"] == 0 and sm["total_contract_value_usd"] == 0.0
    assert sm["at_risk_contract_value_usd"] == 0.0
    assert sm["avg_ssdf_practice_pct"] == 100.0
    assert sm["sbom_ssdf_readiness_pct"] == 100.0
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["as_of_date"] == dt.date.today().isoformat()
    assert d["org_id"] == 1
    assert d["filters"] == {"software_tier": None, "sbom_format": None, "status": None}
    for k in ("generated_at", "as_of_date", "org_id", "filters", "summary", "attestations", "findings", "clause_refs"):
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


def test_seed_idempotent_six_products():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT sbom_ref, software_tier, sbom_format FROM "
                         "k_govcon_eo14028_sbom_attestations WHERE org_id=1 ORDER BY sbom_ref").fetchall()
        total = c.execute("SELECT COUNT(*) FROM k_govcon_eo14028_sbom_attestations").fetchone()[0]
    assert [r[0] for r in rows] == SEED_REFS
    assert total == 6
    assert [r[1] for r in rows] == ["critical", "standard", "standard", "critical", "agency_custom", "critical"]
    assert rows[5][2] == "none"


def test_seeded_summary_rollup_ssdf_and_value_math(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client)
    sm = d["summary"]
    assert _refs(d) == SEVERITY_SORTED
    assert sm["total_products"] == 6
    assert sm["compliant_count"] == 2
    assert sm["at_risk_count"] == 1
    assert sm["non_compliant_count"] == 3
    assert sm["open_kev_cve_total"] == 2
    assert sm["open_critical_nvd_cve_total"] == 5
    assert sm["missing_m2218_count"] == 1
    assert sm["incomplete_sbom_count"] == 2
    assert sm["stale_scan_count"] == 1
    assert sm["avg_ssdf_practice_pct"] == 91.67
    assert sm["total_contract_value_usd"] == 34600000.0
    assert sm["at_risk_contract_value_usd"] == 24000000.0
    assert sm["sbom_ssdf_readiness_pct"] == 33.3
    assert len(d["findings"]) == sum(x["finding_count"] for x in d["attestations"])
    assert d["clause_refs"] == CLAUSE_REFS


def test_compliant_products_have_no_findings(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client)
    a = _one(d, "SBM-01")
    b = _one(d, "SBM-02")
    for x in (a, b):
        assert x["status"] == "compliant" and x["findings"] == []
        assert x["vex_statement_published"] == 1 and x["m2218_self_attestation_signed"] == 1
    assert a["software_tier"] == "critical" and a["sbom_format"] == "CycloneDX-1.5"
    assert a["ssdf_practice_pct"] == 98.5 and a["days_since_last_nvd_scan"] == 4
    assert b["software_tier"] == "standard" and b["sbom_format"] == "SPDX-2.3"
    assert b["ssdf_practice_pct"] == 96.0 and b["days_since_last_nvd_scan"] == 8


def test_at_risk_ssdf_watch_missing_vex_and_stale_scan(monkeypatch):
    client = _seeded(monkeypatch)
    x = _one(_get(client), "SBM-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"ssdf_score_watch", "missing_vex_statement", "nvd_scan_stale_over_30d"}
    assert x["ssdf_practice_pct"] == 91.0
    assert x["days_since_last_nvd_scan"] == 42


def test_non_compliant_open_kev_and_critical_nvd_cves(monkeypatch):
    client = _seeded(monkeypatch)
    x = _one(_get(client), "SBM-04")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"open_cisa_kev_cve", "open_critical_nvd_cve", "ssdf_score_watch"}
    assert x["open_kev_cve_count"] == 2 and x["open_critical_nvd_cve_count"] == 5
    assert all(f["severity"] == "critical" for f in x["findings"] if f["code"].startswith("open_"))


def test_non_compliant_missing_m2218_and_expired_poam_extension(monkeypatch):
    client = _seeded(monkeypatch)
    x = _one(_get(client), "SBM-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"missing_m2218_self_attestation", "m2218_poam_extension_expired",
                         "sbom_missing_or_incomplete"}
    assert x["software_tier"] == "agency_custom"
    assert x["m2218_poam_extension_expires"] == _ahead(-15)


def test_non_compliant_missing_sbom_and_low_ssdf(monkeypatch):
    client = _seeded(monkeypatch)
    x = _one(_get(client), "SBM-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"sbom_missing_or_incomplete", "ssdf_score_below_85pct"}
    assert x["sbom_format"] == "none" and x["ssdf_practice_pct"] == 76.5


def test_edge_rules_ssdf_boundaries_scan_window_and_poam(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "EDG-01", ssdf_practice_pct=85.0)
        _row(c, "EDG-02", ssdf_practice_pct=84.99)
        _row(c, "EDG-03", ssdf_practice_pct=95.0)
        _row(c, "EDG-04", ssdf_practice_pct=94.99)
        _row(c, "EDG-05", last_nvd_scan_at=_ahead(-30))
        _row(c, "EDG-06", last_nvd_scan_at=_ahead(-31))
        _row(c, "EDG-07", last_nvd_scan_at=None)
        _row(c, "EDG-08", m2218_self_attestation_signed=0, m2218_poam_extension_expires=_ahead(10))
        _row(c, "EDG-09", m2218_self_attestation_signed=1, m2218_poam_extension_expires=_ahead(-40))
        _row(c, "EDG-10", ntia_min_elements_complete=0)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _one(d, "EDG-01")["status"] == "at_risk" and _codes(_one(d, "EDG-01")) == {"ssdf_score_watch"}
    x = _one(d, "EDG-02")
    assert x["status"] == "non_compliant" and _codes(x) == {"ssdf_score_below_85pct"}
    assert _one(d, "EDG-03")["status"] == "compliant"
    assert _codes(_one(d, "EDG-04")) == {"ssdf_score_watch"}
    assert _one(d, "EDG-05")["status"] == "compliant"
    x = _one(d, "EDG-06")
    assert x["status"] == "at_risk" and _codes(x) == {"nvd_scan_stale_over_30d"}
    x = _one(d, "EDG-07")
    assert x["status"] == "at_risk" and _codes(x) == {"nvd_scan_stale_over_30d"}
    x = _one(d, "EDG-08")
    assert x["status"] == "non_compliant" and _codes(x) == {"missing_m2218_self_attestation"}
    assert _one(d, "EDG-09")["status"] == "compliant"
    x = _one(d, "EDG-10")
    assert x["status"] == "non_compliant" and _codes(x) == {"sbom_missing_or_incomplete"}


def test_filter_software_tier(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, software_tier="critical")
    assert _refs(d) == ["SBM-04", "SBM-06", "SBM-01"] and d["filters"]["software_tier"] == "critical"
    assert d["summary"]["total_products"] == 3
    assert _refs(_get(client, software_tier="AGENCY-CUSTOM")) == ["SBM-05"]
    assert _refs(_get(client, software_tier="standard")) == ["SBM-03", "SBM-02"]
    assert _get(client, software_tier="bogus")["filters"]["software_tier"] is None


def test_filter_sbom_format(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, sbom_format="SPDX-2.3")
    assert _refs(d) == ["SBM-02"] and d["filters"]["sbom_format"] == "spdx-2.3"
    assert _refs(_get(client, sbom_format="none")) == ["SBM-06"]
    assert _refs(_get(client, sbom_format="cyclonedx-1.5")) == ["SBM-04", "SBM-05", "SBM-03", "SBM-01"]
    assert _get(client, sbom_format="bogus")["filters"]["sbom_format"] is None


def test_filter_status(monkeypatch):
    client = _seeded(monkeypatch)
    assert _refs(_get(client, status="compliant")) == ["SBM-01", "SBM-02"]
    assert _refs(_get(client, status="at_risk")) == ["SBM-03"]
    d = _get(client, status="non-compliant")
    assert _refs(d) == ["SBM-04", "SBM-05", "SBM-06"] and d["filters"]["status"] == "non_compliant"
    assert d["summary"]["at_risk_contract_value_usd"] == 21600000.0
    assert d["summary"]["sbom_ssdf_readiness_pct"] == 0.0
    d = _get(client, software_tier="standard", status="at_risk")
    assert _refs(d) == ["SBM-03"]


def test_multi_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    with conn() as c:
        _row(c, "ORG2-01", org_id=2, contract_value_usd=500000.0, open_kev_cve_count=1)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert _refs(d) == ["ORG2-01"] and d["org_id"] == 2
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["total_contract_value_usd"] == 500000.0
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert sorted(_refs(d)) == SEED_REFS
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["attestations"] == []
    _auth(monkeypatch, org=None)
    assert _get(TestClient(fastapi_app))["attestations"] == []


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
                  (hashlib.sha256(b"v2640-sbom-wrong-scope").hexdigest(), "v2640-test", 1, "assets:read",
                   time.time() + 3600))
    r = client.get(URL, headers={"Authorization": "Bearer not-a-real-token"})
    assert r.status_code == 401, r.text
    r = client.get(URL, headers={"Authorization": "Bearer v2640-sbom-wrong-scope"})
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
        self._b = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
        self.status = status

    def read(self):
        return self._b

    def getcode(self):
        return self.status

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


NVD_PAGE = {
    "resultsPerPage": 3, "startIndex": 0, "totalResults": 250000,
    "vulnerabilities": [{"cve": {"id": "CVE-1999-0095"}}, {"cve": {"id": "CVE-1999-0082"}},
                        {"cve": {"id": "CVE-1999-1471"}}],
}


def _mock_nvd(monkeypatch, payload, calls, status=200):
    def fake(req, timeout=None):
        calls.append((req, timeout))
        assert req.full_url.startswith("https://services.nvd.nist.gov/rest/json/cves/2.0")
        return _FakeResp(payload, status)

    monkeypatch.setattr(kcontracts.urllib.request, "urlopen", fake)


def _header(req, name):
    for k, v in req.header_items():
        if k.lower() == name.lower():
            return v
    return None


def test_live_nvd_mocked_unauthenticated(monkeypatch):
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    calls = []
    _mock_nvd(monkeypatch, NVD_PAGE, calls)
    res = kcontracts.sync_nvd_cve_live(results_per_page=3)
    assert res["ok"] is True and res["http_status"] == 200
    assert res["authenticated"] is False
    assert res["total_results"] == 250000 and res["returned_count"] == 3
    assert res["sample_cve_ids"] == ["CVE-1999-0095", "CVE-1999-0082", "CVE-1999-1471"]
    assert len(res["response_sha256"]) == 64
    assert res["response_sha256"] == hashlib.sha256(json.dumps(NVD_PAGE).encode("utf-8")).hexdigest()
    assert res["scanned_at"] == dt.date.today().isoformat()
    req = calls[0][0]
    assert "resultsPerPage=3" in req.full_url
    assert _header(req, "apiKey") is None


def test_live_nvd_mocked_authenticated_header_sent_never_leaked(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", FAKE_KEY)
    calls = []
    _mock_nvd(monkeypatch, NVD_PAGE, calls)
    res = kcontracts.sync_nvd_cve_live(results_per_page=3)
    assert res["ok"] is True and res["authenticated"] is True
    req = calls[0][0]
    assert _header(req, "apiKey") == FAKE_KEY
    assert FAKE_KEY not in req.full_url
    assert FAKE_KEY not in json.dumps(res)

    calls.clear()
    one = {"totalResults": 1, "vulnerabilities": [{"cve": {"id": "CVE-2024-3094"}}]}
    _mock_nvd(monkeypatch, one, calls)
    res = kcontracts.sync_nvd_cve_live(cve_id="cve-2024-3094", api_key=FAKE_KEY)
    assert res["ok"] is True and res["sample_cve_ids"] == ["CVE-2024-3094"]
    assert res["cve_id"] == "CVE-2024-3094"
    assert "cveId=CVE-2024-3094" in calls[0][0].full_url
    assert _header(calls[0][0], "apiKey") == FAKE_KEY
    assert FAKE_KEY not in json.dumps(res)


def test_live_nvd_mocked_http_error_and_network_error_redact_key(monkeypatch):
    def fail(req, timeout=None):
        raise urllib.error.HTTPError(req.full_url, 404, "Not Found apiKey=" + FAKE_KEY, {}, io.BytesIO(b""))

    monkeypatch.setattr(kcontracts.urllib.request, "urlopen", fail)
    res = kcontracts.sync_nvd_cve_live(cve_id="CVE-0000-0000", api_key=FAKE_KEY)
    assert res["ok"] is False and res["http_status"] == 404
    assert res["authenticated"] is True
    assert len(res["response_sha256"]) == 64
    assert FAKE_KEY not in json.dumps(res)

    def fail2(req, timeout=None):
        raise OSError("cannot reach host with apiKey: " + FAKE_KEY)

    monkeypatch.setattr(kcontracts.urllib.request, "urlopen", fail2)
    res = kcontracts.sync_nvd_cve_live(results_per_page=3, api_key=FAKE_KEY)
    assert res["ok"] is False and res["http_status"] == 0
    assert "error" in res
    assert FAKE_KEY not in json.dumps(res)


def test_live_nvd_rejects_non_https_source(monkeypatch):
    monkeypatch.setattr(kcontracts, "NVD_CVE_API_V2_URL", "http://services.nvd.nist.gov/rest/json/cves/2.0")

    def boom(req, timeout=None):
        raise AssertionError("network must not be used")

    monkeypatch.setattr(kcontracts.urllib.request, "urlopen", boom)
    res = kcontracts.sync_nvd_cve_live(results_per_page=3)
    assert res["ok"] is False and res["error"] == "source_url_not_https"
