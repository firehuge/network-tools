import csv
import io
import json
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from app import apitokens, audit, monitor_metrics
from app.apitokens import Tokens
from app.revcheck import RevCheck
from app.web import create_app
from tests import integ_pki as P

BASE = "/api/v1/monitor"


@pytest.fixture
def env(cfg, tmp_path):
    app = create_app(cfg, start_scheduler=False)
    svc = app.state.svc
    svc.add_issuer("lab", "localca", {"days": 30})
    svc.add_device("fw1", "simulated", "fw1")
    for i in range(3):
        cid = svc.add_cert(f"web{i}", "lab", f"web{i}.example.test")
        svc.add_target(f"web{i}", "fw1", {"type": "service", "name": f"s{i}"}, dry_run=False)
        svc.issue(cid)
    Tokens._hits.clear(); Tokens._fails.clear(); Tokens._audit_last.clear()
    return app, svc, TestClient(app), tmp_path


def hdr(tok):
    return {"Authorization": f"Bearer {tok}"}


def on(svc, scopes=("read:certs", "read:metrics"), **kw):
    t = Tokens(svc)
    t.set_enabled("admin", True)
    return t, t.create("admin", "tool", scopes, **kw)["token"]


# ------------------------------------------------------------------ off by default, tokens
def test_api_is_off_by_default_and_legacy_token_never_opens_it(env):
    app, svc, c, tmp = env
    for p in ("summary", "certs", "health", "cmdb", "metrics"):
        assert c.get(f"{BASE}/{p}").status_code == 404
    legacy = (tmp / "api_token").read_text().strip()
    Tokens(svc).set_enabled("admin", True)
    assert c.get(f"{BASE}/summary", headers=hdr(legacy)).status_code == 401
    assert c.get(f"{BASE}/summary").status_code == 401


def test_token_is_shown_once_stored_hashed_scoped_and_audited(env):
    app, svc, c, _ = env
    t, tok = on(svc, ["read:certs"])
    raw = svc.db.q("SELECT * FROM api_tokens", one=True)
    assert tok not in json.dumps(raw) and raw["token_hash"] == apitokens._hash(tok) and tok not in json.dumps(t.list())
    assert c.get(f"{BASE}/certs", headers=hdr(tok)).status_code == 200
    assert c.get(f"{BASE}/health", headers=hdr(tok)).status_code == 403          # lacks read:metrics
    assert c.get(f"{BASE}/summary", headers=hdr(tok)).status_code == 200          # summary takes either
    assert c.get(f"{BASE}/certs", headers={"Authorization": "Bearer acrm_00000000_nope"}).status_code == 401
    row = t.list()[0]
    assert row["last_ip"] and row["last_used"] and row["use_count"] == 2 and row["state"] == "active"
    acts = [a["action"] for a in svc.db.q("SELECT action FROM audit")]
    assert "monitor.token.create" in acts and acts.count("monitor.access") == 2 and "monitor.denied" in acts
    assert tok not in json.dumps(svc.db.q("SELECT * FROM audit")) and audit.verify(svc.db)["ok"]


def test_token_revoke_expire_ip_limit(env):
    app, svc, c, _ = env
    t, tok = on(svc)
    t.revoke("admin", "tool")
    assert c.get(f"{BASE}/summary", headers=hdr(tok)).status_code == 401
    assert t.list()[0]["state"] == "revoked"
    _, tok2 = on(svc, days=1)
    svc.db.ex("UPDATE api_tokens SET expires=? WHERE id=2", ((apitokens.now() - timedelta(minutes=1)).isoformat(),))
    assert c.get(f"{BASE}/summary", headers=hdr(tok2)).json() == {"error": "token expired"}
    tok3 = t.create("admin", "ip-limited", ["read:certs"], allowed_ips=["10.9.9.0/24"])["token"]
    assert c.get(f"{BASE}/summary", headers=hdr(tok3)).status_code == 401      # TestClient source 'testclient' is not in 10.9.9.0/24
    for bad in (dict(name="", scopes=["read:certs"]), dict(name="x", scopes=["write:all"]), dict(name="x", scopes=["read:certs"], days=0),
                dict(name="x", scopes=["read:certs"], days=5000), dict(name="x", scopes=[])):
        with pytest.raises(ValueError):
            t.create("admin", **bad)
    with pytest.raises(ValueError):
        t.create("admin", "x", ["read:certs"], allowed_ips=["not-a-cidr"])


def test_rate_limit_and_failure_throttle(env):
    app, svc, c, _ = env
    t, tok = on(svc)
    svc.set_setting("monitor_rate_per_min", "3", "admin")
    codes = [c.get(f"{BASE}/summary", headers=hdr(tok)).status_code for _ in range(5)]
    assert codes == [200, 200, 200, 429, 429]
    r = c.get(f"{BASE}/summary", headers=hdr(tok))
    assert r.status_code == 429 and int(r.headers["Retry-After"]) >= 1
    assert svc.db.q("SELECT 1 FROM audit WHERE action='monitor.rate_limited'", one=True)
    Tokens._hits.clear()
    bad = [c.get(f"{BASE}/summary", headers=hdr("acrm_deadbeef_x")).status_code for _ in range(apitokens.FAIL_LIMIT_PER_MIN + 3)]
    assert bad[0] == 401 and bad[-1] == 429
    assert c.get(f"{BASE}/summary", headers=hdr(tok)).status_code == 429  # same address is throttled while it keeps failing
    # failures are audited at most once per 10 s per reason, so a flood cannot fill the log
    assert svc.db.q("SELECT count(*) n FROM audit WHERE action='monitor.denied'", one=True)["n"] <= 2


# ------------------------------------------------------------------ endpoints
def test_certs_pagination_filters_and_fields(env):
    app, svc, c, _ = env
    _, tok = on(svc)
    j = c.get(f"{BASE}/certs?per_page=2", headers=hdr(tok)).json()
    assert j["total"] == 3 and j["pages"] == 2 and len(j["items"]) == 2 and j["per_page"] == 2
    it = j["items"][0]
    for k in ("name", "days_remaining", "status", "device", "customer", "issuer", "key_type", "serial", "fingerprint_sha256", "not_after",
              "last_deploy_status", "last_verify_result", "revocation_status"):
        assert k in it, k
    assert it["device"] == "fw1" and 28 <= it["days_remaining"] <= 30 and it["status"] == "warning" and it["last_deploy_status"] == "never"
    assert len(c.get(f"{BASE}/certs?page=2&per_page=2", headers=hdr(tok)).json()["items"]) == 1
    assert c.get(f"{BASE}/certs?status=expired", headers=hdr(tok)).json()["total"] == 0
    assert c.get(f"{BASE}/certs?within=60&q=web1", headers=hdr(tok)).json()["total"] == 1
    assert c.get(f"{BASE}/certs?within=abc", headers=hdr(tok)).status_code == 400
    assert c.get(f"{BASE}/certs?status=bogus", headers=hdr(tok)).status_code == 400
    assert c.get(f"{BASE}/certs?per_page=99999", headers=hdr(tok)).json()["per_page"] == 500


def test_summary_buckets_and_thresholds(env):
    app, svc, c, _ = env
    _, tok = on(svc)
    s = c.get(f"{BASE}/summary", headers=hdr(tok)).json()
    assert s["total"] == 3 and s["by_status"]["warning"] == 3 and s["by_expiry_bucket"]["15-30"] == 3 and s["by_revocation"]["not checked"] == 3
    s2 = c.get(f"{BASE}/summary?warn_days=10", headers=hdr(tok)).json()
    assert s2["by_status"]["ok"] == 3
    svc.db.ex("UPDATE cert_versions SET not_after=? WHERE cert_id=1", ((apitokens.now() - timedelta(days=2)).isoformat(),))
    s3 = c.get(f"{BASE}/summary", headers=hdr(tok)).json()
    assert s3["by_status"]["expired"] == 1 and s3["by_expiry_bucket"]["expired"] == 1


def test_health_scheduler_failures_and_strict_mode(env):
    app, svc, c, _ = env
    _, tok = on(svc)
    h = c.get(f"{BASE}/health", headers=hdr(tok)).json()
    assert h["scheduler"]["enabled"] is False and h["scheduler"]["alive"] is False and h["ok"] is True      # scheduler disabled in tests
    svc.db.ex("INSERT INTO runs(kind,cert_id,started,finished,status,error) VALUES('issue',1,?,?,'failed','boom')", (apitokens.now_iso(),) * 2)
    h = c.get(f"{BASE}/health", headers=hdr(tok)).json()
    assert h["renewals"]["failed_total"] == 1 and h["renewals"]["failed_last_24h"] == 1 and h["renewals"]["last_failure"]["error"] == "boom"
    from app import metrics
    svc.cfg.scheduler_enabled = True
    metrics.STATE["scheduler_last_run"] = 0
    assert c.get(f"{BASE}/health", headers=hdr(tok)).json()["ok"] is False
    assert c.get(f"{BASE}/health?strict=1", headers=hdr(tok)).status_code == 503
    import time
    metrics.STATE["scheduler_last_run"] = time.time()
    assert c.get(f"{BASE}/health?strict=1", headers=hdr(tok)).status_code == 200
    metrics.STATE["scheduler_last_run"] = 0


def test_cmdb_export_stable_ids_csv_and_injection_guard(env):
    app, svc, c, _ = env
    _, tok = on(svc)
    j = c.get(f"{BASE}/cmdb", headers=hdr(tok)).json()
    assert j["count"] == 3 and {r["correlation_id"] for r in j["result"]} == {"acr-cert-1", "acr-cert-2", "acr-cert-3"}
    r = j["result"][0]
    assert r["discovery_source"] == "ACR Auto-Certificate-Renewal" and len(r["fingerprint"]) == 64 and r["valid_to"][4] == "-" and r["status"] in ("valid", "expiring")
    assert r["installed_on"] == "fw1" and r["revocation_status"] == "not checked" and r["key_size"] in (256, "256")
    before = r["fingerprint"]
    svc.issue(1)                                                      # renewal keeps the stable ID, changes the fingerprint
    after = [x for x in c.get(f"{BASE}/cmdb", headers=hdr(tok)).json()["result"] if x["correlation_id"] == "acr-cert-1"][0]
    assert after["fingerprint"] != before
    svc.db.ex("UPDATE certificates SET name='=cmd|calc' WHERE id=2")
    rows = list(csv.reader(io.StringIO(c.get(f"{BASE}/cmdb?format=csv", headers=hdr(tok)).text)))
    assert rows[0][0] == "correlation_id" and any(x[1] == "'=cmd|calc" for x in rows[1:])


def test_nothing_secret_in_any_response(env):
    app, svc, c, _ = env
    svc.db.ex("UPDATE devices SET creds_enc='v3:CREDBLOB'")
    t, tok = on(svc)
    body = "".join(c.get(f"{BASE}/{p}", headers=hdr(tok)).text for p in ("summary", "certs", "health", "cmdb", "cmdb?format=csv", "metrics"))
    body += c.get("/metrics", headers=hdr(tok)).text
    for needle in ("BEGIN", "PRIVATE", "CREDBLOB", "key_enc", tok, "password", "creds_enc", "master"):
        assert needle not in body, needle


# ------------------------------------------------------------------ metrics
def test_metrics_endpoint_token_prometheus_and_openmetrics(env):
    app, svc, c, _ = env
    assert c.get("/metrics").status_code == 401
    t, tok = on(svc, ["read:certs"])
    assert c.get("/metrics", headers=hdr(tok)).status_code == 403                 # wrong scope
    t2, mtok = on(svc, ["read:metrics"])
    r = c.get("/metrics", headers=hdr(mtok))
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/plain")
    txt = r.text
    assert 'acr_cert_days_remaining{cert="web0"' in txt and "acr_renewal_failures_total 0" in txt and "acr_certs_by_status{status=\"warning\"} 3" in txt
    assert "acr_certificate_expiry_timestamp_seconds" in txt and "acr_scheduler_alive 0" in txt and "# EOF" not in txt
    om = c.get("/metrics?format=openmetrics", headers=hdr(mtok))
    assert om.headers["content-type"].startswith("application/openmetrics-text") and om.text.rstrip().endswith("# EOF")
    assert "# TYPE acr_renewal_failures counter" in om.text and "acr_renewal_failures_total 0" in om.text and "# TYPE acr_runs counter" in om.text
    om2 = c.get(f"{BASE}/metrics", headers={**hdr(mtok), "Accept": "application/openmetrics-text"})
    assert om2.text.rstrip().endswith("# EOF")
    # the older bearer tokens and the session login keep working on /metrics
    assert c.get("/metrics", headers=hdr((svc.cfg.data_dir / "api_token").read_text().strip())).status_code == 200


def test_metrics_ip_allowlist(env):
    app, svc, c, _ = env
    t, tok = on(svc, ["read:metrics"])
    t.set_metrics_allowlist("admin", ["testclient/32"] if False else ["127.0.0.0/8", "10.0.0.0/8"])
    assert c.get("/metrics").status_code == 401                                   # TestClient's peer is not in the list
    app.state.monitor_metrics_authorized.__closure__  # (closure exists)
    assert apitokens.ip_in("10.2.3.4", ["10.0.0.0/8"]) and not apitokens.ip_in("198.51.100.4", ["10.0.0.0/8"]) and not apitokens.ip_in("junk", ["10.0.0.0/8"])
    with pytest.raises(ValueError):
        t.set_metrics_allowlist("admin", ["bad"])
    # allowed address -> no token needed (simulate by calling the check the endpoint uses)
    class R:
        client = type("c", (), {"host": "10.2.3.4"})
        headers = {}
    assert app.state.monitor_metrics_authorized(R) is True
    R.client = type("c", (), {"host": "192.0.2.1"})
    assert app.state.monitor_metrics_authorized(R) is False
    t.set_enabled("admin", False)
    R.client = type("c", (), {"host": "10.2.3.4"})
    assert app.state.monitor_metrics_authorized(R) is False                       # API off: allowlist does nothing


def test_revocation_metrics_and_cmdb_after_a_check(env):
    app, svc, c, _ = env
    _, tok = on(svc)
    ca = P.CA()
    rc = RevCheck(svc)
    rc.set_config("admin", enabled=True)
    rc.set_override("admin", "lab", crl_url=P.CRL_URL)
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization as S
    sec = svc.vault.open_json(svc.db.q("SELECT secret_enc FROM issuers", one=True)["secret_enc"])
    ca.key, ca.cert = S.load_pem_private_key(sec["ca_key"].encode(), None), x509.load_pem_x509_certificate(sec["ca_cert"].encode())
    ca.name = ca.cert.subject
    serial = int(svc.latest_version(1)["serial"], 16)
    rc.check_managed("admin", P.FakeFetch({P.CRL_URL: ca.crl([serial], reason=x509.ReasonFlags.key_compromise)}))
    txt = c.get("/metrics", headers=hdr(tok)).text
    assert 'acr_cert_revoked{cert="web0"' in txt and txt.count("} 1\n") >= 1 and 'acr_cert_revocation_status{status="revoked"} 1' in txt
    assert "acr_revocation_last_check_timestamp_seconds" in txt and "acr_revocation_last_check_timestamp_seconds 0" not in txt
    cm = {r["name"]: r for r in c.get(f"{BASE}/cmdb", headers=hdr(tok)).json()["result"]}
    assert cm["web0"]["revocation_status"] == "revoked" and cm["web0"]["revocation_reason"] == "key_compromise" and cm["web0"]["revoked_on"]
    certs = {r["name"]: r for r in c.get(f"{BASE}/certs?revocation=revoked", headers=hdr(tok)).json()["items"]}
    assert list(certs) == ["web0"] and certs["web0"]["revocation_method"] == "crl"
    h = c.get(f"{BASE}/health", headers=hdr(tok)).json()
    assert h["revocation_check"]["revoked"] == 1 and h["ok"] is False


def test_audit_scrape_summary_mode(env):
    app, svc, c, _ = env
    t, tok = on(svc, ["read:metrics"])
    svc.set_setting("monitor_audit_scrapes", "hourly", "admin")
    for _ in range(4):
        c.get("/metrics", headers=hdr(tok))
    assert svc.db.q("SELECT count(*) n FROM audit WHERE action='monitor.access'", one=True)["n"] == 1
    svc.set_setting("monitor_audit_scrapes", "every", "admin")
    for _ in range(3):
        c.get(f"{BASE}/health", headers=hdr(tok))
    assert svc.db.q("SELECT count(*) n FROM audit WHERE action='monitor.access'", one=True)["n"] == 4


def test_scrape_audit_defaults_to_hourly(env):
    """Approved default (2026-12-06): /metrics scrapes audited once per hour per token and address unless set to 'every'."""
    app, svc, c, _ = env
    t, tok = on(svc, ["read:metrics"])
    for _ in range(5):
        c.get("/metrics", headers=hdr(tok))
    assert svc.db.q("SELECT count(*) n FROM audit WHERE action='monitor.access'", one=True)["n"] == 1
