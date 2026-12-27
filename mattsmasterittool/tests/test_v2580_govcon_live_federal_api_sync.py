"""Tests for v25.80 Enterprise GovCon Live Zero-Key Federal Data Feed Sync & Currency Auditor (eCFR Title 48 FAR/DFARS & Title 32 CMMC, Federal Register Rulemaking, USAspending Award Intel, CISA KEV Catalog, FIRST EPSS Scores)."""
import datetime as dt
import hashlib
import importlib.util
import json
import os
import pytest
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2580_fedfeed_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
import app.db as _db_mod
import importlib as _importlib


def _rebind_if_db_dir_missing():
    """Prior tests in the same pytest process may reload app.db onto a temp dir and then delete it."""
    parent = os.path.dirname(os.path.abspath(_db_mod.DB_PATH))
    if os.path.isdir(parent):
        return
    td = tempfile.mkdtemp(prefix="mmit_v2580_rebind_")
    os.environ["DATA_DIR"] = td
    os.environ["ITOPS_DB"] = os.path.join(td, "itops.db")
    _importlib.reload(_db_mod)


@pytest.fixture(autouse=True)
def _live_db_dir():
    _rebind_if_db_dir_missing()
    yield


from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent

URL = "/api/v1/contracts/govcon-federal-feed-sync-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_federal_feed_snapshots"
COLUMNS = (
    "id", "org_id", "feed_key", "feed_name", "source_url", "auth_mode", "last_synced_date", "source_version_tag",
    "record_count", "http_status", "max_stale_days", "sync_mode", "payload_sha256", "summary_json", "notes", "created_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = "INSERT INTO " + TABLE + "(" + ", ".join(INSERT_COLS) + ") VALUES(" + ",".join("?" for _ in INSERT_COLS) + ")"
SUMMARY_KEYS = (
    "total_feeds", "compliant_count", "at_risk_count", "non_compliant_count", "live_https_count",
    "offline_cache_count", "total_cached_records", "stale_feed_count", "http_error_count",
    "feed_currency_readiness_pct",
)
CLAUSE_REFS = ["FAR Title 48", "32 CFR Part 170 (CMMC)", "BOD 22-01 (CISA KEV)", "OMB M-24-18"]
FEED_KEYS = (
    "ecfr_title48_far", "ecfr_title32_cmmc", "fedreg_cmmc_rules", "usaspending_awards", "cisa_kev_catalog",
    "first_epss_scores",
)
SEVERITY_SORTED = [
    "first_epss_scores", "usaspending_awards", "fedreg_cmmc_rules", "cisa_kev_catalog", "ecfr_title32_cmmc",
    "ecfr_title48_far",
]
GOOD_DIGEST = hashlib.sha256(b"v2580-federal-feed-fixture").hexdigest()


class _Resp:
    def __init__(self, status_code, payload=None, bad_json=False):
        self.status_code = status_code
        self._payload = payload
        self._bad = bad_json

    def json(self):
        if self._bad:
            raise ValueError("not json")
        return self._payload


MOCK_PAYLOADS = {
    "https://www.ecfr.gov/api/versioner/v1/titles.json": {
        "titles": [
            {"number": 32, "name": "National Defense", "latest_amended_on": "2026-12-17",
             "latest_issue_date": "2026-12-17", "up_to_date_as_of": "2026-12-22", "reserved": False},
            {"number": 48, "name": "Federal Acquisition Regulations System", "latest_amended_on": "2026-11-19",
             "latest_issue_date": "2026-11-19", "up_to_date_as_of": "2026-12-22", "reserved": False},
        ] + [{"number": n, "name": "Title %d" % n, "up_to_date_as_of": "2026-12-22"} for n in range(1, 32)],
        "meta": {"date": "2026-12-22", "import_in_progress": False},
    },
    "https://www.federalregister.gov/api/v1/documents.json?conditions[term]=CMMC&per_page=10": {
        "description": "Documents matching CMMC", "count": 42, "total_pages": 5,
        "results": [
            {"title": "Cybersecurity Maturity Model Certification Program", "type": "Rule",
             "document_number": "2024-22905", "publication_date": "2024-10-15"},
            {"title": "Earlier CMMC notice", "type": "Proposed Rule", "document_number": "2023-00001",
             "publication_date": "2023-12-26"},
        ],
    },
    "https://api.usaspending.gov/api/v2/search/spending_by_award/": {
        "spending_level": "awards", "limit": 10,
        "results": [
            {"internal_id": 1, "Award ID": "AWD-001", "Award Amount": 1000.5, "Start Date": "2026-02-01"},
            {"internal_id": 2, "Award ID": "AWD-002", "Award Amount": 2500.0, "Start Date": "2026-03-15"},
        ],
        "page_metadata": {"page": 1, "hasNext": True},
    },
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json": {
        "title": "CISA Catalog of Known Exploited Vulnerabilities", "catalogVersion": "2026.12.23",
        "dateReleased": "2026-12-23T17:48:01.4745Z", "count": 3,
        "vulnerabilities": [
            {"cveID": "CVE-2026-0001", "knownRansomwareCampaignUse": "Known"},
            {"cveID": "CVE-2026-0002", "knownRansomwareCampaignUse": "Unknown"},
            {"cveID": "CVE-2026-0003", "knownRansomwareCampaignUse": "Known"},
        ],
    },
    "https://api.first.org/data/v1/epss?order=!epss&limit=25": {
        "status": "OK", "status-code": 200, "version": "1.0", "total": 434534, "offset": 0, "limit": 25,
        "data": [{"cve": "CVE-2027-20601", "epss": "0.004300000", "percentile": "0.387020000", "date": "2026-12-26"}]
        + [{"cve": "CVE-2027-%05d" % i, "epss": "0.004", "percentile": "0.3", "date": "2026-12-26"} for i in range(24)],
    },
}


class _MockFetcher:
    def __init__(self, status_by_url=None, raise_urls=()):
        self.calls = []
        self.status_by_url = status_by_url or {}
        self.raise_urls = set(raise_urls)

    def __call__(self, method, url, timeout_s, body):
        self.calls.append((method, url, timeout_s, body))
        assert url.startswith("https://")
        if url in self.raise_urls:
            raise OSError("simulated network failure")
        status = self.status_by_url.get(url, 200)
        if status != 200:
            return _Resp(status, {})
        return _Resp(200, MOCK_PAYLOADS[url])


def _auth(monkeypatch, org=1):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": org, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _ago(n):
    return (dt.date.today() - dt.timedelta(days=n)).isoformat()


def _reset(c, org=None):
    kcontracts.ensure_govcon_federal_feed_snapshots_table()
    c.executescript(kcontracts.GOVCON_FEDERAL_FEED_SCHEMA)
    if org is None:
        c.execute("DELETE FROM " + TABLE)
    else:
        c.execute("DELETE FROM " + TABLE + " WHERE org_id = ?", (org,))


def _row(c, key, **kw):
    row = dict(
        org_id=1, feed_key=key, feed_name="Feed " + key, source_url=kcontracts.FEDERAL_FEED_ALLOWLIST.get(
            key, ("", "", "https://www.ecfr.gov/api/versioner/v1/titles.json"))[2],
        auth_mode="zero_key", last_synced_date=_ago(1), source_version_tag="v1", record_count=10, http_status=200,
        max_stale_days=14, sync_mode="live_https", payload_sha256=GOOD_DIGEST, summary_json="{}", notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, key):
    return next(x for x in d["feeds"] if x["feed_key"] == key)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _keys(d):
    return [x["feed_key"] for x in d["feeds"]]


def _seed_demo_rows(org=1):
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2580_fedfeed", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        mod.seed_govcon_federal_feed_snapshots(s, org, {})


def _seeded(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _auth(monkeypatch, org=1)
    return TestClient(fastapi_app)


def _db_rows(org=1):
    with conn() as c:
        cur = c.execute("SELECT * FROM " + TABLE + " WHERE org_id = ? ORDER BY feed_key", (org,))
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, tuple(r))) for r in cur.fetchall()]


def test_schema_columns_unique_index_and_allowlist():
    with conn() as c:
        _reset(c)
        cols = tuple(r[1] for r in c.execute("PRAGMA table_info(" + TABLE + ")").fetchall())
        idx = [r[1] for r in c.execute("PRAGMA index_list(" + TABLE + ")").fetchall()]
    assert cols == COLUMNS
    assert "ux_k_govcon_federal_feed_snapshots_org_feed" in idx
    assert tuple(kcontracts.FEDERAL_FEED_ALLOWLIST) == FEED_KEYS
    for key, (_name, method, url) in kcontracts.FEDERAL_FEED_ALLOWLIST.items():
        assert url.startswith("https://"), key
        assert method in ("GET", "POST")
    assert kcontracts.FEDERAL_FEED_ALLOWLIST["usaspending_awards"][1] == "POST"


def test_seed_idempotent_six_feeds(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    rows = _db_rows()
    assert len(rows) == 6
    assert sorted(r["feed_key"] for r in rows) == sorted(FEED_KEYS)
    assert all(r["auth_mode"] == "zero_key" and r["source_url"].startswith("https://") for r in rows)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _keys(d) == SEVERITY_SORTED


def test_seeded_summary_rollup_and_readiness_math(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client)
    assert set(d) >= {"generated_at", "as_of_date", "org_id", "filters", "summary", "feeds", "findings", "clause_refs"}
    assert d["as_of_date"] == dt.date.today().isoformat() and d["org_id"] == 1
    assert d["filters"] == {"feed_key": None, "status": None, "sync_mode": None}
    s = d["summary"]
    assert set(SUMMARY_KEYS) <= set(s)
    assert s["total_feeds"] == 6
    assert s["compliant_count"] == 3 and s["at_risk_count"] == 1 and s["non_compliant_count"] == 2
    assert s["live_https_count"] == 4 and s["offline_cache_count"] == 2
    assert s["total_cached_records"] == 50 + 42 + 1867 + 42 + 10 + 0
    assert s["stale_feed_count"] == 1 and s["http_error_count"] == 1
    assert s["feed_currency_readiness_pct"] == 50.0
    assert d["clause_refs"] == CLAUSE_REFS
    assert len(d["findings"]) == sum(x["finding_count"] for x in d["feeds"])
    assert all({"code", "severity", "feed_key", "message", "clause_ref"} <= set(f) for f in d["findings"])


def test_compliant_feeds_have_no_findings(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client)
    for key, days in (("ecfr_title48_far", 1), ("ecfr_title32_cmmc", 2), ("cisa_kev_catalog", 0)):
        x = _one(d, key)
        assert x["status"] == "compliant" and x["findings"] == []
        assert x["sync_mode"] == "live_https" and x["days_since_sync"] == days
        assert len(x["payload_sha256"]) == 64
    kev = _one(d, "cisa_kev_catalog")
    assert kev["record_count"] == 1867 and kev["source_version_tag"] == "2026.12.23"
    assert _one(d, "ecfr_title48_far")["record_count"] == 50
    assert _one(d, "ecfr_title32_cmmc")["record_count"] == 42


def test_at_risk_aging_fedreg_cache(monkeypatch):
    client = _seeded(monkeypatch)
    x = _one(_get(client), "fedreg_cmmc_rules")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"feed_aging"}
    assert x["feed_aging"] is True and x["feed_stale"] is False
    assert x["days_since_sync"] == 11 and x["max_stale_days"] == 14 and x["sync_mode"] == "offline_cache"


def test_non_compliant_stale_usaspending_and_epss_http_error(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client)
    usa = _one(d, "usaspending_awards")
    assert usa["status"] == "non_compliant" and _codes(usa) == {"feed_stale"}
    assert usa["days_since_sync"] == 28
    epss = _one(d, "first_epss_scores")
    assert epss["status"] == "non_compliant"
    assert _codes(epss) == {"feed_http_error", "feed_zero_records"}
    assert epss["http_status"] == 503 and epss["record_count"] == 0


def test_finding_rules_edges_never_synced_and_missing_digest(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ecfr_title48_far", last_synced_date=None)
        _row(c, "ecfr_title32_cmmc", payload_sha256=None)
        _row(c, "cisa_kev_catalog", payload_sha256="abc123")
        _row(c, "fedreg_cmmc_rules", last_synced_date=_ago(9))
        _row(c, "usaspending_awards", last_synced_date=_ago(10), sync_mode="offline_cache")
        _row(c, "first_epss_scores", last_synced_date=_ago(14))
        _row(c, "custom_edge_feed", last_synced_date=_ago(15))
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    never = _one(d, "ecfr_title48_far")
    assert never["status"] == "non_compliant" and "feed_never_synced" in _codes(never)
    assert never["days_since_sync"] is None
    for key in ("ecfr_title32_cmmc", "cisa_kev_catalog"):
        x = _one(d, key)
        assert x["status"] == "at_risk" and _codes(x) == {"missing_payload_digest"}
    assert _one(d, "fedreg_cmmc_rules")["status"] == "compliant"  # 9 < 9.8
    assert _one(d, "usaspending_awards")["status"] == "at_risk"  # 10 >= 9.8
    assert _one(d, "first_epss_scores")["status"] == "at_risk"  # 14 == max, aging not stale
    edge = _one(d, "custom_edge_feed")
    assert edge["status"] == "non_compliant" and _codes(edge) == {"feed_stale"}


def test_query_filters_feed_key_status_and_sync_mode(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, feed_key="cisa_kev_catalog")) == ["cisa_kev_catalog"]
    assert _keys(_get(client, status="compliant")) == ["cisa_kev_catalog", "ecfr_title32_cmmc", "ecfr_title48_far"]
    assert _keys(_get(client, status="at_risk")) == ["fedreg_cmmc_rules"]
    assert _keys(_get(client, status="non_compliant")) == ["first_epss_scores", "usaspending_awards"]
    assert sorted(_keys(_get(client, sync_mode="offline_cache"))) == ["fedreg_cmmc_rules", "usaspending_awards"]
    live = _get(client, sync_mode="live_https")
    assert live["summary"]["total_feeds"] == 4 and live["filters"]["sync_mode"] == "live_https"
    combo = _get(client, status="non-compliant", sync_mode="offline_cache")
    assert _keys(combo) == ["usaspending_awards"]
    bogus = _get(client, feed_key="nope", status="bogus", sync_mode="carrier_pigeon")
    assert bogus["summary"]["total_feeds"] == 6
    assert bogus["filters"] == {"feed_key": None, "status": None, "sync_mode": None}


def test_live_sync_mocked_fetcher_parses_all_six_feeds_with_digests():
    with conn() as c:
        _reset(c)
        mock = _MockFetcher()
        out = kcontracts.sync_govcon_federal_feeds_live(c, 1, timeout_s=7, fetcher=mock)
    assert out["ok_count"] == 6 and out["error_count"] == 0 and out["rejected"] == []
    assert len(mock.calls) == 6
    assert all(call[2] == 7 and call[1].startswith("https://") for call in mock.calls)
    post = [call for call in mock.calls if call[1] == kcontracts.FEDERAL_FEED_ALLOWLIST["usaspending_awards"][2]]
    assert len(post) == 1 and post[0][0] == "POST" and post[0][3]["limit"] == 10
    assert all(call[0] == "GET" for call in mock.calls if call not in post)
    by_key = {r["feed_key"]: r for r in out["results"]}
    assert by_key["ecfr_title48_far"]["source_version_tag"] == "2026-12-22"
    assert by_key["ecfr_title48_far"]["summary"]["title_number"] == 48
    assert by_key["ecfr_title48_far"]["record_count"] == 33
    assert by_key["ecfr_title32_cmmc"]["summary"]["title_name"] == "National Defense"
    assert by_key["fedreg_cmmc_rules"]["record_count"] == 42
    assert by_key["fedreg_cmmc_rules"]["source_version_tag"] == "2024-10-15"
    assert by_key["fedreg_cmmc_rules"]["summary"]["latest_document_number"] == "2024-22905"
    assert by_key["usaspending_awards"]["record_count"] == 2
    assert by_key["usaspending_awards"]["source_version_tag"] == "awards"
    assert by_key["usaspending_awards"]["summary"]["page_award_amount_usd"] == 3500.5
    assert by_key["cisa_kev_catalog"]["record_count"] == 3
    assert by_key["cisa_kev_catalog"]["source_version_tag"] == "2026.12.23"
    assert by_key["cisa_kev_catalog"]["summary"]["known_ransomware_use_count"] == 2
    assert by_key["first_epss_scores"]["record_count"] == 25
    assert by_key["first_epss_scores"]["source_version_tag"] == "2026-12-26"
    rows = _db_rows()
    assert len(rows) == 6
    today = dt.date.today().isoformat()
    for r in rows:
        assert r["sync_mode"] == "live_https" and r["last_synced_date"] == today and r["http_status"] == 200
        assert len(r["payload_sha256"]) == 64 and int(r["payload_sha256"], 16) >= 0
        assert r["payload_sha256"] == hashlib.sha256(r["summary_json"].encode("utf-8")).hexdigest()
        assert r["payload_sha256"] == by_key[r["feed_key"]]["payload_sha256"]
        json.loads(r["summary_json"])


def test_live_sync_upsert_idempotent_and_subset(monkeypatch):
    with conn() as c:
        _reset(c)
        kcontracts.sync_govcon_federal_feeds_live(c, 1, fetcher=_MockFetcher())
        first = {r["feed_key"]: r["id"] for r in _db_rows()}
        kcontracts.sync_govcon_federal_feeds_live(c, 1, fetcher=_MockFetcher())
        second = {r["feed_key"]: r["id"] for r in _db_rows()}
        assert first == second and len(second) == 6
        sub = _MockFetcher()
        out = kcontracts.sync_govcon_federal_feeds_live(c, 1, feeds=["cisa_kev_catalog"], fetcher=sub)
    assert len(sub.calls) == 1 and out["ok_count"] == 1
    assert len(_db_rows()) == 6
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["feed_currency_readiness_pct"] == 100.0


def test_live_sync_http_503_and_network_error_recorded_without_crash():
    kev_url = kcontracts.FEDERAL_FEED_ALLOWLIST["cisa_kev_catalog"][2]
    epss_url = kcontracts.FEDERAL_FEED_ALLOWLIST["first_epss_scores"][2]
    with conn() as c:
        _reset(c)
        kcontracts.sync_govcon_federal_feeds_live(c, 1, fetcher=_MockFetcher())
        before = {r["feed_key"]: r for r in _db_rows()}
        mock = _MockFetcher(status_by_url={epss_url: 503}, raise_urls={kev_url})
        out = kcontracts.sync_govcon_federal_feeds_live(c, 1, fetcher=mock)
    assert out["ok_count"] == 4 and out["error_count"] == 2
    errs = {r["feed_key"]: r for r in out["results"] if not r["ok"]}
    assert errs["first_epss_scores"]["http_status"] == 503
    assert errs["cisa_kev_catalog"]["http_status"] == 0
    after = {r["feed_key"]: r for r in _db_rows()}
    assert after["first_epss_scores"]["http_status"] == 503
    assert after["cisa_kev_catalog"]["http_status"] == 0
    assert "OSError" in after["cisa_kev_catalog"]["notes"]
    # cached payload and digest are kept on a failed refresh
    assert after["first_epss_scores"]["payload_sha256"] == before["first_epss_scores"]["payload_sha256"]
    assert after["first_epss_scores"]["record_count"] == before["first_epss_scores"]["record_count"]
    assert after["ecfr_title48_far"]["http_status"] == 200


def test_live_sync_error_on_new_feed_and_bad_json():
    epss_url = kcontracts.FEDERAL_FEED_ALLOWLIST["first_epss_scores"][2]
    with conn() as c:
        _reset(c)
        out = kcontracts.sync_govcon_federal_feeds_live(
            c, 1, feeds=["first_epss_scores"], fetcher=_MockFetcher(status_by_url={epss_url: 503}))
        rows = _db_rows()
    assert out["error_count"] == 1 and len(rows) == 1
    assert rows[0]["http_status"] == 503 and rows[0]["record_count"] == 0 and rows[0]["last_synced_date"] is None

    class _BadJson:
        def __call__(self, method, url, timeout_s, body):
            return _Resp(200, None, bad_json=True)

    with conn() as c:
        _reset(c)
        out = kcontracts.sync_govcon_federal_feeds_live(c, 1, feeds=["cisa_kev_catalog"], fetcher=_BadJson())
    assert out["error_count"] == 1 and "ValueError" in out["results"][0]["error"]


def test_live_sync_rejects_unknown_feed_keys_and_never_fetches_them():
    with conn() as c:
        _reset(c)
        mock = _MockFetcher()
        out = kcontracts.sync_govcon_federal_feeds_live(
            c, 1, feeds=["not_a_feed", "http://example.invalid/x", "https://example.invalid/", "file:///etc/hosts",
                         "cisa_kev_catalog"], fetcher=mock)
        rows = _db_rows()
    assert [r["feed_key"] for r in out["rejected"]] == [
        "not_a_feed", "http://example.invalid/x", "https://example.invalid/", "file:///etc/hosts"]
    assert all(r["reason"] == "feed_key_not_allowlisted" for r in out["rejected"])
    assert len(mock.calls) == 1 and mock.calls[0][1].startswith("https://www.cisa.gov/")
    assert [r["feed_key"] for r in rows] == ["cisa_kev_catalog"]
    with conn() as c:
        mock2 = _MockFetcher()
        bad_org = kcontracts.sync_govcon_federal_feeds_live(c, None, fetcher=mock2)
    assert bad_org["results"] == [] and mock2.calls == []


def test_live_sync_rejects_non_https_allowlist_url(monkeypatch):
    patched = dict(kcontracts.FEDERAL_FEED_ALLOWLIST)
    patched["cisa_kev_catalog"] = ("CISA KEV", "GET", "http://www.cisa.gov/insecure.json")
    monkeypatch.setattr(kcontracts, "FEDERAL_FEED_ALLOWLIST", patched)
    with conn() as c:
        _reset(c)
        mock = _MockFetcher()
        out = kcontracts.sync_govcon_federal_feeds_live(c, 1, feeds=["cisa_kev_catalog"], fetcher=mock)
    assert out["rejected"] == [{"feed_key": "cisa_kev_catalog", "reason": "source_url_not_https"}]
    assert mock.calls == []


def test_get_is_offline_and_never_calls_network(monkeypatch):
    client = _seeded(monkeypatch)

    def boom(*a, **k):
        raise AssertionError("outbound network call during GET")

    monkeypatch.setattr(kcontracts, "_fedfeed_requests_fetcher", boom)
    monkeypatch.setattr(kcontracts, "sync_govcon_federal_feeds_live", boom)
    d = _get(client)
    assert d["summary"]["total_feeds"] == 6


def test_org_isolation_and_empty_org_readiness(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ecfr_title48_far", org_id=1)
        _row(c, "cisa_kev_catalog", org_id=2)
        _row(c, "usaspending_awards", org_id=2, last_synced_date=_ago(40))
    _auth(monkeypatch, org=2)
    d2 = _get(TestClient(fastapi_app))
    assert _keys(d2) == ["usaspending_awards", "cisa_kev_catalog"]
    assert all(x["org_id"] == 2 for x in d2["feeds"]) and d2["org_id"] == 2
    assert d2["summary"]["feed_currency_readiness_pct"] == 50.0
    _auth(monkeypatch, org=1)
    d1 = _get(TestClient(fastapi_app))
    assert _keys(d1) == ["ecfr_title48_far"]
    _auth(monkeypatch, org=3)
    d3 = _get(TestClient(fastapi_app))
    assert d3["feeds"] == [] and d3["summary"]["total_feeds"] == 0
    assert d3["summary"]["feed_currency_readiness_pct"] == 100.0
    _auth(monkeypatch, org=None)
    assert _get(TestClient(fastapi_app))["feeds"] == []
    # live sync for org 2 does not touch org 1
    with conn() as c:
        kcontracts.sync_govcon_federal_feeds_live(c, 2, feeds=["ecfr_title48_far"], fetcher=_MockFetcher())
    assert [r["feed_key"] for r in _db_rows(1)] == ["ecfr_title48_far"]
    assert "ecfr_title48_far" in [r["feed_key"] for r in _db_rows(2)]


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
        raw = "v2580-fedfeed-wrong-scope"
        c.execute("INSERT OR REPLACE INTO api_tokens(token_hash, client_id, org_id, scopes, exp) VALUES(?,?,?,?,?)",
                  (hashlib.sha256(raw.encode()).hexdigest(), "v2580-test", 1, "assets:read", time.time() + 3600))
    r = client.get(URL, headers={"Authorization": "Bearer not-a-real-token"})
    assert r.status_code == 401, r.text
    r = client.get(URL, headers={"Authorization": "Bearer " + raw})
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
