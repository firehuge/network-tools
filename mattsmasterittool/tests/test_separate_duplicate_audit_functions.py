
"""Regression tests for audits whose helpers were replaced by later definitions."""
import datetime as dt
import json

import httpx
import pytest

SCORECARD = {
    "date": "2026-12-20",
    "score": 7.6,
    "checks": [
        {"name": "Vulnerabilities", "score": 0, "reason": "Known vulnerabilities"},
        {"name": "Signed-Releases", "score": 2, "reason": "Unsigned releases"},
    ],
}
JAVA = {
    "available_lts_releases": [11, 17, 21, 25],
    "available_releases": [17, 19, 21, 25],
    "most_recent_lts": 25,
}


@pytest.fixture(scope="module")
def database(tmp_path_factory):
    import app.main  # noqa: F401
    from app import db

    path = str(tmp_path_factory.mktemp("duplicates") / "duplicates.db")
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("ITOPS_DB", path)
        patch.setattr(db, "DB_PATH", path)
        db.init()
        from app.p4 import init13, sbom

        init13()
        sbom.ensure_openssf_schema()
        yield db


@pytest.fixture
def env(monkeypatch, database):
    from app.p4 import sbom, tenancy

    db = database
    db.ex("DELETE FROM sbom_openssf_scores")
    state = {"calls": [], "fail": False, "scorecard": SCORECARD, "view": None}

    def send(self, request, **kwargs):
        state["calls"].append(str(request.url))
        if state["fail"]:
            return httpx.Response(503, request=request, json={"error": "unavailable"})
        if request.url.host == "api.securityscorecards.dev":
            return httpx.Response(200, request=request, json=state["scorecard"])
        if request.url.host == "api.adoptium.net":
            return httpx.Response(200, request=request, json=JAVA)
        raise AssertionError(f"Unexpected network request to {request.url.host}")

    monkeypatch.setattr(httpx.Client, "send", send)
    monkeypatch.setattr(sbom, "user", lambda request: {"id": 1})
    monkeypatch.setattr(sbom, "require", lambda *args, **kwargs: None)
    monkeypatch.setattr(tenancy, "view_orgs", lambda *args: state["view"])
    state["db"] = db
    return state


def call_api(**kwargs):
    from starlette.requests import Request
    from app.p4 import sbom

    request = Request({"type": "http", "method": "GET", "path": "/", "headers": [], "query_string": b""})
    args = {"repo": "", "refresh": 0, "org": 0, **kwargs}
    return json.loads(sbom.api_sbom_openssf_scorecard(request, **args).body)


def save_incomplete(db, org_id=None):
    db.ex(
        "INSERT INTO sbom_openssf_scores(org_id, repo, score, grade, scorecard_date, top_risks_json, checks_json, audited_at) "
        "VALUES(?,?,?,?,?,?,?,?)",
        (org_id, "demo/repo", 7.6, "B", "2026-12-20", "[]", "[]", "2026-12-20 00:00:00"),
    )


def test_scorecard_keeps_individual_vulnerability_risks(env):
    from app.p4 import sbom

    result = sbom.audit_openssf_repo("demo/repo")
    assert (result["score"], result["grade"]) == (7.6, "B")
    assert result["checks_count"] == 2
    assert result["top_risks"] == ["Signed-Releases (2/10)", "Vulnerabilities (0/10)"]
    row = dict(env["db"].q("SELECT * FROM sbom_openssf_scores")[0])
    assert json.loads(row["top_risks_json"]) == result["top_risks"]
    assert len(json.loads(row["checks_json"])) == 2

    later = sbom.audit_server_dependencies_openssf_scorecard(["demo/repo"])
    assert "upstream_unfixed_vulnerabilities" in {f["type"] for f in later["findings"]}
    normalized = sbom.fetch_openssf_scorecard_by_check("demo/repo", http_get=lambda url: SCORECARD)
    assert normalized["checks"]["Vulnerabilities"]["score"] == 0


def test_incomplete_saved_scorecard_is_refetched(env):
    org = env["db"].ex("INSERT INTO orgs(name, parent_id, ts) VALUES(?,?,?)", ("Demo organization", None, env["db"].now()))
    save_incomplete(env["db"], org)

    listing = call_api()["scorecards"]
    assert len(listing) == 1
    assert listing[0]["needs_refresh"] is True
    assert listing[0]["top_risks"] is None
    assert env["calls"] == []

    env["view"] = {org}
    result = call_api(repo="demo/repo")
    assert result["checks_count"] == 2
    assert "Vulnerabilities (0/10)" in result["top_risks"]
    assert len(env["calls"]) == 1

    cached = call_api(repo="demo/repo")
    assert cached["org_id"] == org
    assert "Vulnerabilities (0/10)" in cached["top_risks"]
    assert len(cached["checks"]) == 2
    assert len(env["calls"]) == 1
    listing = call_api()["scorecards"]
    assert listing[0]["top_risks"] == result["top_risks"]
    assert not listing[0].get("needs_refresh")


@pytest.mark.parametrize("failure", ["upstream", "no_checks"])
def test_failed_refetch_does_not_present_incomplete_scorecard_as_clean(env, failure):
    from app.p4 import apiq

    save_incomplete(env["db"])
    if failure == "upstream":
        env["fail"] = True
    else:
        env["scorecard"] = {"date": "2026-12-20", "score": 7.6, "checks": []}
    with pytest.raises(apiq.ApiError) as error:
        call_api(repo="demo/repo")
    assert error.value.status_code == 502
    listing = call_api()["scorecards"]
    assert listing[0]["needs_refresh"] is True
    assert listing[0]["top_risks"] is None


def test_saved_scorecard_is_not_exposed_to_another_organization(env):
    from app.p4 import apiq

    db = env["db"]
    owner = db.ex("INSERT INTO orgs(name, parent_id, ts) VALUES(?,?,?)", ("Demo owner", None, db.now()))
    other = db.ex("INSERT INTO orgs(name, parent_id, ts) VALUES(?,?,?)", ("Demo other", None, db.now()))
    save_incomplete(db, owner)
    env["view"] = {other}
    for refresh in (0, 1):
        with pytest.raises(apiq.ApiError) as error:
            call_api(repo="demo/repo", refresh=refresh)
        assert error.value.status_code == 404
    assert env["calls"] == []
    assert dict(db.q("SELECT org_id FROM sbom_openssf_scores")[0])["org_id"] == owner


def test_both_openjdk_audits_report_outdated_hosts(env):
    from app.p4 import patching

    hosts = [{"host": "192.0.2.10", "jdk_major": 19}, {"host": "192.0.2.11", "jdk_major": 11}]
    injected = patching.audit_server_openjdk_lts_currency(hosts, http_get=lambda url: JAVA)
    assert env["calls"] == []
    assert {f["type"] for f in injected["findings"]} == {"eol_non_lts_jdk_major", "legacy_lts_jdk_below_floor"}
    assert injected["score"] == 55

    direct = patching.audit_server_openjdk_lts_currency(hosts)
    assert direct == injected

    later = patching.audit_openjdk_server_fleet_lifecycle([{"host": "192.0.2.12", "installed_version": "14.0.2"}])
    assert [f["type"] for f in later["findings"]] == ["java_eol_or_unsupported_major"]
    assert patching.fetch_adoptium_temurin_releases()["schema"] == "mmit.server.adoptium_openjdk_releases.v1"


@pytest.mark.parametrize("suffix", ["", " 12:00:00", "T12:00:00Z"])
@pytest.mark.parametrize("days,code", [(-10, "ics_past_due"), (10, "ics_due_soon")])
def test_cost_accounting_warns_for_dates_and_timestamps(env, monkeypatch, suffix, days, code):
    from app.p4 import kcontracts

    due = (dt.date.today() + dt.timedelta(days=days)).isoformat()
    row = {
        "id": 1, "fiscal_year": "2026", "segment_name": "Demo segment", "cas_tier": "modified",
        "ds1_status": "adequate", "ds1_last_updated_ts": "", "ics_due_ts": due + suffix,
        "ics_status": "in_progress", "pbr_indirect_rate_pct": 0, "actual_indirect_rate_pct": 0,
        "unallowable_segregated": 1, "unallowable_flagged_dollars": 0, "exec_comp_cap_breach": 0,
        "questioned_costs_dollars": 0, "cas_noncompliance_open": 0, "notes": "",
    }
    monkeypatch.setattr(kcontracts, "ensure_cas_ics_table", lambda: None)
    monkeypatch.setattr(kcontracts, "_safe_rows", lambda *args, **kwargs: [row])
    result = kcontracts.build_cas_ics_audit()
    assert [f["code"] for f in result["findings"]] == [code]
    assert result["filings"][0]["ics_due"] == due
    assert result["filings"][0]["ics_on_time"] is (days >= 0)

    assert kcontracts._cas_strict_date(due) == dt.date.fromisoformat(due)
    assert kcontracts._cas_strict_date(due + " 12:00:00") is None


def test_network_audits_keep_each_domain_validation_and_stale_dns_findings(env, monkeypatch):
    from app.p4 import cert_radar, grc, net_intel

    assert cert_radar.validate_ct_domain("example.org") == "example.org"
    with pytest.raises(ValueError):
        cert_radar.validate_ct_domain("example.123")
    assert cert_radar._CERTSPOTTER_CT_MAX_BYTES == 2 * 1024 * 1024
    assert cert_radar._CT_MAX_BYTES == 4 * 1024 * 1024

    assert net_intel._normalize_ioc("example.org") == ("domain", "example.org")
    assert net_intel._normalize_ioc("example.123") != ("domain", "example.123")
    assert net_intel._normalize_domain("example.123") == "example.123"

    import sqlite3
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    try:
        connection.execute("CREATE TABLE ipam_dns_audit(ip_id INTEGER, fqdn TEXT, status TEXT)")
        connection.executemany(
            "INSERT INTO ipam_dns_audit VALUES(?,?,?)",
            [(1, "stale.example.org", "stale"), (2, "orphan.example.org", "orphan"), (3, "ok.example.org", "OK")],
        )
        monkeypatch.setattr(grc, "_q580", lambda sql: [dict(r) for r in connection.execute(sql)])
        result = grc.audit_server_ops_ipam_dns_audit_mismatch()
    finally:
        connection.close()
    assert len(result["findings"]) == 2


def test_scorecard_and_registry_reject_other_hosts_without_network(env):
    from app.p4 import sbom

    with pytest.raises(ValueError):
        sbom.fetch_openssf_scorecard("demo/repo", base_url="https://172.16.0.10")
    with pytest.raises(ValueError):
        sbom.fetch_openssf_scorecard_by_check("https://example.org/demo/repo", http_get=lambda url: pytest.fail(url))
    with pytest.raises(ValueError):
        sbom.fetch_registry_latest("pypi", "fastapi", base_url="https://172.16.0.10")
    assert env["calls"] == []
