import datetime as dt

from app import policy as P

UTC = dt.timezone.utc
SUN_1AM_CT = {"kind": "recurring", "tz": "America/Chicago", "days": ["sun"], "start": "01:00", "duration_minutes": 120}


def test_recurring_window_is_timezone_aware_and_dst_safe():
    # 2026-11-29 is a Sunday; CST = UTC-6 -> 07:00-09:00 UTC
    assert P.window_open(SUN_1AM_CT, dt.datetime(2026, 11, 29, 7, 30, tzinfo=UTC))
    assert not P.window_open(SUN_1AM_CT, dt.datetime(2026, 11, 29, 9, 1, tzinfo=UTC))
    # 2026-07-05 is a Sunday in CDT (UTC-5) -> opens 06:00 UTC
    assert P.window_open(SUN_1AM_CT, dt.datetime(2026, 7, 5, 6, 10, tzinfo=UTC))
    assert not P.window_open(SUN_1AM_CT, dt.datetime(2026, 7, 5, 5, 50, tzinfo=UTC))


def test_cron_window_and_next_open():
    w = {"kind": "recurring", "tz": "UTC", "cron": "30 2 * * 3", "duration_minutes": 30}  # Wednesdays 02:30 UTC
    t = dt.datetime(2026, 11, 30, 12, 0, tzinfo=UTC)  # Monday
    assert P.next_open([w], t) == dt.datetime(2026, 12, 2, 2, 30, tzinfo=UTC)


def test_oneoff_and_intersection():
    one = {"kind": "oneoff", "start": "2026-12-06T07:30:00+00:00", "end": "2026-12-06T08:00:00+00:00"}
    t = dt.datetime(2026, 12, 1, tzinfo=UTC)
    # Sunday 07:00-09:00 UTC intersect 07:30-08:00 -> 07:30
    assert P.next_open([SUN_1AM_CT, one], t) == dt.datetime(2026, 12, 6, 7, 30, tzinfo=UTC)
    assert P.next_open([{"kind": "oneoff", "start": "2026-12-01T00:00:00+00:00", "end": "2026-12-01T01:00:00+00:00"}, one], t) is None


def test_precedence_binding_cert_group_device_global():
    e = P.resolve({"global": {"renew_before_days": 30}, "device": {"renew_before_days": 25, "issue_early": False},
                   "cert": {"renew_before_days": 20}, "binding": {"windows": [7]}},
                  [("g1", {"renew_before_days": 22, "honor_ari": False})])
    assert e.values["renew_before_days"] == 20 and e.source["renew_before_days"] == "cert"
    assert e.values["windows"] == [7] and e.source["windows"] == "binding"
    assert e.values["honor_ari"] is False and e.source["honor_ari"] == "group"
    assert e.values["issue_early"] is False and e.source["issue_early"] == "device"


def test_group_conflicts_use_most_restrictive():
    e = P.resolve({}, [("net", {"renew_before_days": 20, "windows": [1], "issue_early": True}),
                       ("sec", {"renew_before_days": 35, "windows": [2], "issue_early": False})])
    assert e.values["renew_before_days"] == 35 and e.values["windows"] == [1, 2] and e.values["issue_early"] is False
    assert {c["field"] for c in e.conflicts} == {"renew_before_days", "windows", "issue_early"}


def test_renew_time_honors_ari_when_earlier():
    na = dt.datetime(2027, 2, 1, tzinfo=UTC)
    pol = {"renew_before_days": 10, "honor_ari": True}
    assert P.renew_time(na, pol, dt.datetime(2027, 1, 1, tzinfo=UTC)) == dt.datetime(2027, 1, 1, tzinfo=UTC)
    assert P.renew_time(na, {**pol, "honor_ari": False}, dt.datetime(2027, 1, 1, tzinfo=UTC)) == dt.datetime(2027, 1, 22, tzinfo=UTC)


def test_plan_issue_early_deploy_in_window_and_expiry_warning():
    now = dt.datetime(2026, 12, 1, 12, tzinfo=UTC)  # Tuesday, window closed
    pol = {"renew_before_days": 30, "honor_ari": False, "issue_early": True}
    p = P.plan(now, pol, [SUN_1AM_CT], latest_not_after=dt.datetime(2026, 12, 20, tzinfo=UTC), pending_version=True)
    assert p.issue_now and not p.deploy_now and p.next_deploy == dt.datetime(2026, 12, 6, 7, 0, tzinfo=UTC)
    p = P.plan(now, {**pol, "issue_early": False}, [SUN_1AM_CT], latest_not_after=dt.datetime(2026, 12, 20, tzinfo=UTC), pending_version=False)
    assert not p.issue_now
    p = P.plan(now, pol, [SUN_1AM_CT], latest_not_after=dt.datetime(2026, 12, 3, tzinfo=UTC), pending_version=True,
               deployed_not_after=dt.datetime(2026, 12, 3, tzinfo=UTC))
    assert any("before the next window" in w for w in p.warnings)


def test_exposure_suggestions_and_issuer_type():
    assert P.suggest_exposure({"type": "gp-portal"}, ["vpn.example.com"])[0] == "external"
    assert P.suggest_exposure({"type": "webgui"}, ["fw.lab"])[0] == "internal"
    assert P.suggest_exposure({"type": "iis-site"}, ["www.example.com"], resolver=lambda n: ["8.8.8.8"])[0] == "external"
    assert P.suggest_exposure({"type": "iis-site"}, ["iis.lab"], resolver=lambda n: ["10.1.0.190"])[0] == "internal"
    assert P.issuer_type("acme", {"directory": "letsencrypt-staging"}) == "public-acme-test"
    assert P.issuer_type("acme", {"directory": "letsencrypt"}) == "public-acme"
    assert P.issuer_type("adcs", {}) == "private-ca"


def test_group_rules():
    item = {"device_kind": "panos", "issuer_type": "public-acme", "exposure": "external", "name": "pa440-gp", "cn": "vpn.x", "tags": ["gp"]}
    assert P.rule_matches({"device_kind": ["panos"], "exposure": ["external"]}, item)
    assert not P.rule_matches({"issuer_type": ["private-ca"]}, item)
    assert P.rule_matches({"tag": "gp", "name_glob": "pa440-*"}, item)
    assert not P.rule_matches({}, item)
