"""Firewall certificate expiry alerts ("Expiring soon") and scheduled config change checks (unapproved-change alerts).
Certificates: thresholds (healthy, 30-day warning, 7-day critical, expired), one alert per certificate and tier, auto-resolve on renewal,
tenant ownership and isolation, the Expiring soon view and its filters, RBAC and CSRF.
Config changes: no change (quiet), change covered by an approved change ticket (authorized, no alert), change with no approved ticket
(one alert linking to the side-by-side diff, never repeated), change windows, tenant isolation, RBAC and CSRF on link / acknowledge.
Script style, own temp DB, synthetic data only (192.0.2.x documentation addresses). Also collected by pytest."""
import os, sys, tempfile, re, datetime as dt
D = tempfile.mkdtemp(prefix="mmit-fwcd-"); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, now
from app import alerts
from app.p4 import certmon as cm, cfgchanges as cc, netcfg as nc
from app.p4 import mfa as _mfa; _mfa.user_needs_mfa_enroll = lambda u: False
alerts._deliver = lambda *a, **k: None
def ok(m): print("PASS", m)

# ---------------- pure ----------------
TH = (30, 14, 7)
for days, want in ((90, "healthy"), (31, "healthy"), (30, "warning"), (14, "warning"), (8, "warning"), (7, "critical"), (1, "critical"), (0, "expired"), (-5, "expired")):
    assert cm.expiry_status(days, TH) == want, (days, cm.expiry_status(days, TH), want)
assert cm.expiry_status(None, TH) is None
ok("thresholds: over 30 days healthy, 30 or less warning, 7 or less critical, 0 or less expired")
assert cm.cert_use({"binding": "GlobalProtect portal gp-portal"}) == "vpn" and cm.cert_use({"name": "ssl-vpn-cert"}) == "vpn" and cm.cert_use({"binding": "IPsec IKEv2 gateway"}) == "vpn"
assert cm.cert_use({"binding": "management web UI"}) == "management" and cm.cert_use({"source": "device-api", "name": "srv"}) == "management"
assert cm.cert_use({"source": "tls-probe", "port": 443}, "Firewall") == "management" and cm.cert_use({"source": "tls-probe", "port": 443}, "Server") == "web"
assert cm.cert_use({"source": "linux-agent", "target": "/etc/pki/tls/certs/site.crt"}) == "web" and cm.cert_use({"cert_use": "vpn", "binding": "admin"}) == "vpn"
ok("certificate type: VPN, management and web from the binding, source and device type; a stored type wins")
assert set(cm.ITEM_KINDS) >= {"certificate", "password", "api_key"} and cm.EXPIRY_STATUS == ("expired", "critical", "warning", "healthy")

# ---------------- app ----------------
PW = "Pw-12345678!x"
def login(cl, un):
    t = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
    cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})
def ackall(cl):
    for path in ("/banner", "/banner/after"):
        m = re.search(r'name="csrf_token" value="([^"]+)"', cl.get(path + "?next=/").text)
        if m: cl.post(path + "/ack", data={"agree": "1", "next": "/", "csrf_token": m.group(1)})
def tok(cl):
    for _ in range(3):
        m = re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/").text)
        if m: return m.group(1)
        ackall(cl)
    raise AssertionError("no csrf token")
def post(cl, url, data=None, token=True):
    t = tok(cl) if token else ""
    return cl.post(url, data={**(data or {}), **({"csrf_token": t} if token else {})}, headers={"x-csrf-token": t} if token else {}, follow_redirects=False)
def na(days): return (dt.datetime.now(dt.timezone.utc).replace(tzinfo=None) + dt.timedelta(days=days, hours=1)).strftime("%Y-%m-%d %H:%M:%S")
def ago(**kw): return (dt.datetime.now() - dt.timedelta(**kw)).strftime("%Y-%m-%d %H:%M:%S")
def ahead(**kw): return (dt.datetime.now() + dt.timedelta(**kw)).strftime("%Y-%m-%d %H:%M:%S")
def nalerts(kind, **w):
    sql = "SELECT COUNT(*) n FROM alerts WHERE kind=?"; args = [kind]
    for k, v in w.items(): sql += f" AND {k}=?"; args.append(v)
    return q(sql, args, one=True)["n"]

RAN = False
with TestClient(app) as plat, TestClient(app) as na_, TestClient(app) as nb, TestClient(app) as aud, TestClient(app) as hd:
    for un, g, pa in (("padm", "Admin", 1), ("neta", "Network", 0), ("netb", "Network", 0), ("auda", "Auditor", 0), ("hda", "Help Desk", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, f"{un}@x.invalid", g, pa))
    O = {n: ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", (f"Customer {n}", None, now())) for n in ("A", "B")}
    for un, o, role in (("neta", "A", "operator"), ("netb", "B", "operator"), ("auda", "A", "readonly"), ("hda", "A", "operator")):
        ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", (un, O[o], role))
    FA = ex("INSERT INTO assets(name,type,vendor,ip,org_id) VALUES(?,?,?,?,?)", ("fw-edge-a", "Firewall", "Palo Alto", "192.0.2.10", O["A"]))
    SA = ex("INSERT INTO assets(name,type,vendor,ip,org_id) VALUES(?,?,?,?,?)", ("web-a", "Server", "Linux", "192.0.2.11", O["A"]))
    FB = ex("INSERT INTO assets(name,type,vendor,ip,org_id) VALUES(?,?,?,?,?)", ("fw-edge-b", "Firewall", "Fortinet", "192.0.2.20", O["B"]))
    for c_, u_ in ((plat, "padm"), (na_, "neta"), (nb, "netb"), (aud, "auda"), (hd, "hda")): login(c_, u_)

    # ---------- certificates ----------
    def cert(name, days, aid, org, source="device-api", binding="", port=None):
        return ex("INSERT INTO certs(name,subject,not_after,source,asset_id,org_id,binding,port,status) VALUES(?,?,?,?,?,?,?,?,?)",
                  (name, "CN=" + name, na(days), source, aid, org, binding or None, port, "active"))
    C = {"healthy": cert("mgmt-healthy", 90, FA, O["A"], binding="management web UI"),
         "warn": cert("gp-portal", 20, FA, O["A"], binding="GlobalProtect portal"),
         "crit": cert("site-web", 5, SA, O["A"], source="linux-agent"),
         "exp": cert("old-vpn", -2, FA, O["A"], binding="IPsec IKEv2 gateway"),
         "b": cert("tenant-b-mgmt", 6, FB, O["B"], binding="admin https")}
    n = cm.expiry_check()
    assert n == {"expired": 1, "critical": 2, "warning": 1, "healthy": 1}, n
    tiers = {k: q("SELECT mon_tier FROM certs WHERE id=?", (v,), one=True)["mon_tier"] for k, v in C.items()}
    assert tiers == {"healthy": "ok", "warn": "warning", "crit": "critical", "exp": "expired", "b": "critical"}, tiers
    assert nalerts("CERT_EXPIRING") == 3 and nalerts("CERT_EXPIRED") == 1
    assert nalerts("CERT_EXPIRING", org_id=O["B"]) == 1 and nalerts("CERT_EXPIRED", org_id=O["A"]) == 1 and nalerts("CERT_EXPIRING", org_id=O["A"]) == 2
    assert q("SELECT severity FROM alerts WHERE kind='CERT_EXPIRING' AND message LIKE '%site-web%'", one=True)["severity"] == "critical"
    ok("expiry check: warning, critical and expired certificates each raise one alert owned by the certificate's customer; healthy is quiet")
    for _ in range(3): cm.expiry_check()
    assert nalerts("CERT_EXPIRING") == 3 and nalerts("CERT_EXPIRED") == 1; ok("running the check again raises no duplicate alerts")
    ex("UPDATE certs SET not_after=? WHERE id=?", (na(10), C["warn"]))   # 20 -> 10 days: still warning (high tier at 14 escalates)
    cm.expiry_check(); assert q("SELECT COUNT(*) n FROM alerts WHERE kind='CERT_EXPIRING' AND message LIKE '%gp-portal%' AND resolved_ts IS NULL", one=True)["n"] == 1
    ok("a worse tier replaces the open alert (one open alert per certificate)")
    aid_old = q("SELECT mon_alert_id FROM certs WHERE id=?", (C["crit"],), one=True)["mon_alert_id"]
    ex("UPDATE certs SET not_after=? WHERE id=?", (na(365), C["crit"])); cm.expiry_check()
    assert q("SELECT resolved_ts FROM alerts WHERE id=?", (aid_old,), one=True)["resolved_ts"] and q("SELECT mon_tier, mon_alert_id FROM certs WHERE id=?", (C["crit"],), one=True) == {"mon_tier": "ok", "mon_alert_id": None}
    ok("renewed past the warning line: the alert closes by itself")
    ex("UPDATE certs SET not_after=? WHERE id=?", (na(25), C["crit"])); cm.expiry_check()
    assert q("SELECT mon_tier FROM certs WHERE id=?", (C["crit"],), one=True)["mon_tier"] == "warning"; ok("renewed but still inside 30 days stays a warning")
    ex("UPDATE certs SET not_after=? WHERE id=?", (na(5), C["crit"])); cm.expiry_check()

    # view
    t = na_.get("/certmon/expiring").text
    assert "<h1>Expiring soon</h1>" in t and "gp-portal" in t and "old-vpn" in t and "tenant-b-mgmt" not in t and "fw-edge-b" not in t
    assert 'name="org"' not in t; ok("Expiring soon: a tenant sees only its own certificates (no customer filter with one customer)")
    pos = [t.index(x) for x in ("old-vpn", "site-web", "gp-portal", "mgmt-healthy")]; assert pos == sorted(pos); ok("worst first: expired, then soonest")
    t = na_.get("/certmon/expiring?use=vpn").text; assert "gp-portal" in t and "old-vpn" in t and "site-web" not in t and "mgmt-healthy" not in t
    t = na_.get("/certmon/expiring?use=management").text; assert "mgmt-healthy" in t and "gp-portal" not in t
    t = na_.get("/certmon/expiring?use=web").text; assert "site-web" in t and "gp-portal" not in t
    t = na_.get("/certmon/expiring?status=critical").text; assert "site-web" in t and "old-vpn" not in t and "gp-portal" not in t
    t = na_.get("/certmon/expiring?status=expired").text; assert "old-vpn" in t and "site-web" not in t
    t = na_.get("/certmon/expiring?status=healthy").text; assert "mgmt-healthy" in t and "old-vpn" not in t
    t = na_.get(f"/certmon/expiring?asset={SA}").text; assert "site-web" in t and "gp-portal" not in t
    t = na_.get(f"/certmon/expiring?asset={FB}").text; assert "tenant-b-mgmt" not in t
    ok("filters: type (management, VPN, web), status (expired, critical, warning, healthy) and device")
    t = plat.get("/certmon/expiring").text; assert 'name="org"' in t and "Customer A" in t and "tenant-b-mgmt" in t
    t = plat.get(f"/certmon/expiring?org={O['B']}").text; assert "tenant-b-mgmt" in t and "gp-portal" not in t
    t = na_.get(f"/certmon/expiring?org={O['B']}").text; assert "tenant-b-mgmt" not in t
    ok("customer filter for users with several customers; a tenant cannot pick another customer")
    assert aud.get("/certmon/expiring").status_code == 200 and "Check expiry dates now" not in aud.get("/certmon/expiring").text and "Check expiry dates now" in na_.get("/certmon/expiring").text
    assert post(aud, "/certmon/expiring/check").status_code == 403
    assert post(na_, "/certmon/expiring/check", token=False).status_code in (400, 403)
    r = post(na_, "/certmon/expiring/check"); assert r.status_code == 303 and q("SELECT 1 FROM audit WHERE action LIKE 'certmon expiry check:%'", one=True)
    ok("check now: Network can run it (audited), Auditor cannot, and it needs a CSRF token")
    cm.register_expiry_provider(lambda: [dict(kind="password", name="svc-backup password", asset_id=FA, aname="fw-edge-a", org_id=O["A"], expires="2027-01-01", days=3, status="critical", where="vault", link="", alerting=True),
                                         dict(kind="api_key", name="b-key", asset_id=FB, aname="fw-edge-b", org_id=O["B"], expires="2027-01-01", days=3, status="critical", where="vault", link="", alerting=True)])
    t = na_.get("/certmon/expiring?kind=password").text; assert "svc-backup password" in t and "gp-portal" not in t and "b-key" not in t
    assert "b-key" not in na_.get("/certmon/expiring").text and "b-key" in plat.get("/certmon/expiring").text
    ok("other item kinds (passwords, API keys) plug into the same list, filtered and tenant-scoped the same way")
    cm._PROVIDERS.clear()
    ex("DELETE FROM settings WHERE k IN ('certmon_expiry_last')"); before = nalerts("CERT_EXPIRING")
    ex("UPDATE certs SET not_after=?, mon_tier='ok', mon_alert_id=NULL WHERE id=?", (na(3), C["healthy"]))
    cm.expiry_tick(); assert nalerts("CERT_EXPIRING") == before   # first tick only starts the clock
    ex("UPDATE settings SET v=? WHERE k='certmon_expiry_last'", (ago(hours=25),)); cm.expiry_tick(); assert nalerts("CERT_EXPIRING") == before + 1
    ok("daily schedule: never runs at startup, then re-checks stored certificates every 24 hours")

    # ---------- config changes ----------
    BASE = "set deviceconfig system hostname fw\nset network interface ethernet1/1 ip 192.0.2.10/24\nset rulebase security rules allow-web action allow\n"
    def ver(aid, body, ts): return ex("INSERT INTO cfg_versions(asset_id,ts,sha,size,body,source,who) VALUES(?,?,?,?,?,?,?)", (aid, ts, str(hash(body)), len(body), body, "upload", "t"))
    def chg(title, status, start, end, aid, key, org):
        cid = ex("INSERT INTO changes(title,status,start,end,change_key,org_id) VALUES(?,?,?,?,?,?)", (title, status, start, end, key, org))
        ex("INSERT INTO change_items(change_id,kind,ref_id,label) VALUES(?,?,?,?)", (cid, "asset", aid, "dev")); return cid
    assert cc.check_asset(FA) is None
    ver(FA, "## Last commit: 2026-01-01 by admin\n" + BASE, ago(days=2)); assert cc.check_asset(FA) is None
    ver(FA, "## Last commit: 2026-01-02 by admin\n" + BASE + "\n", ago(days=1))
    assert cc.check_asset(FA) is None and nalerts(cc.KIND) == 0 and q("SELECT COUNT(*) n FROM cfg_change_checks", one=True)["n"] == 0
    ok("no change (only the commit-time header differs): quiet, nothing recorded, no alert")

    # approved change covers it
    cid = chg("Open web rule", "Approved", ago(hours=3), ahead(hours=2), FA, "CHG-0042", O["A"])
    v3 = ver(FA, BASE + "set rulebase security rules allow-dns action allow\n", ago(minutes=5))
    row = cc.check_asset(FA)
    assert row["status"] == "Authorized" and row["change_id"] == cid and row["added"] == 1 and row["removed"] == 0 and nalerts(cc.KIND) == 0
    assert q("SELECT change_id FROM cfg_versions WHERE id=?", (v3,), one=True)["change_id"] == cid
    ok("config change inside an approved change ticket's window: recorded as authorized and linked to the ticket, no alert")

    # pending / out-of-window tickets do not cover
    chg("Not yet approved", "Pending Approval", ago(hours=1), ahead(hours=1), FB, "CHG-0050", O["B"])
    chg("Old window", "Completed", ago(days=9), ago(days=8), FB, "CHG-0051", O["B"])
    chg("Future window", "Scheduled", ahead(days=2), ahead(days=3), FB, "CHG-0052", O["B"])
    chg("Other device", "Approved", ago(hours=1), ahead(hours=1), SA, "CHG-0053", O["A"])
    ver(FB, "config system global\n set hostname fwb\nend\n", ago(days=1))
    vb2 = ver(FB, "config system global\n set hostname fwb\n set admintimeout 480\nend\n", ago(minutes=2))
    rb = cc.check_asset(FB); pb = q("SELECT id FROM cfg_versions WHERE asset_id=? ORDER BY id LIMIT 1", (FB,), one=True)["id"]
    assert rb["status"] == "Unapproved" and rb["change_id"] is None and rb["org_id"] == O["B"]
    al = q("SELECT * FROM alerts WHERE kind=?", (cc.KIND,))
    assert len(al) == 1 and al[0]["org_id"] == O["B"] and al[0]["asset_id"] == FB and al[0]["severity"] == "High"
    assert f"/netcfg/{FB}/diff?a={pb}&b={vb2}&mode=side" in al[0]["message"] and "fw-edge-b" in al[0]["message"] and "192.0.2" not in al[0]["message"]
    ok("change with no approved ticket (pending, wrong window, future, other device): one alert for the device's customer, linking to the side-by-side diff")
    for _ in range(3): cc.check_asset(FB)
    cc.check_all(); cc.tick()
    assert nalerts(cc.KIND) == 1 and q("SELECT COUNT(*) n FROM cfg_change_checks WHERE asset_id=?", (FB,), one=True)["n"] == 1; ok("repeat checks, check-all and the scheduler never raise a second alert")
    # covering_change window edges
    assert cc.covering_change(FA, ago(hours=1), ago(minutes=1))["id"] == cid
    assert cc.covering_change(FA, ago(days=30), ago(days=29)) is None
    c2 = chg("Running", "In Progress", None, None, SA, "CHG-0060", O["A"]); assert cc.covering_change(SA, ago(hours=1), now())["id"] == c2
    ok("change window: overlap counts, a window long before does not, a running change with no planned time counts")

    # scheduler path via the real store()
    nc.store(SA, "hostname web-a\nntp server 192.0.2.1\n", "upload", "t"); nc.store(SA, "hostname web-a\nntp server 192.0.2.2\n", "upload", "t"); cc.tick()
    rs = q("SELECT * FROM cfg_change_checks WHERE asset_id=?", (SA,), one=True); assert rs and rs["status"] == "Authorized"
    ok("backups saved by the normal backup code are checked as soon as they are saved (authorized by the running change)")

    # one alert per unapproved change: CONFIG_UNAPPROVED_CHANGE replaces the legacy config-drift alert
    DU = ex("INSERT INTO assets(name,type,vendor,ip,org_id) VALUES(?,?,?,?,?)", ("fw-one-alert", "Firewall", "Cisco", "192.0.2.30", O["A"]))
    c0 = {k: nalerts(k) for k in ("config-drift", cc.KIND)}
    nc.store(DU, "! Last configuration change at 10:00\nhostname fw-one-alert\ninterface Gi0/0\n ip address 192.0.2.30 255.255.255.0\nend\n", "upload", "t")
    nc.store(DU, "! Last configuration change at 11:00\nhostname fw-one-alert\ninterface Gi0/0\n ip address 192.0.2.30 255.255.255.0\nsnmp-server community public RO\nend\n", "upload", "t")
    rd = q("SELECT * FROM cfg_change_checks WHERE asset_id=?", (DU,), one=True)
    assert rd and rd["status"] == "Unapproved" and rd["org_id"] == O["A"]
    assert q("SELECT COUNT(*) n FROM cfg_drift WHERE asset_id=? AND status='Open'", (DU,), one=True)["n"] == 1, "baseline drift record kept"
    assert nalerts("config-drift") == c0["config-drift"] == 0 and nalerts(cc.KIND) == c0[cc.KIND] + 1
    al = q("SELECT * FROM alerts WHERE id=?", (rd["alert_id"],), one=True)
    assert al["kind"] == cc.KIND and al["org_id"] == O["A"] and al["asset_id"] == DU and "/diff?a=" in al["message"]
    for _ in range(3): cc.check_asset(DU); cc.tick()
    nc.store(DU, "! Last configuration change at 12:00\nhostname fw-one-alert\ninterface Gi0/0\n ip address 192.0.2.30 255.255.255.0\nsnmp-server community public RO\nend\n", "upload", "t")   # only the header changed
    assert nalerts(cc.KIND) == c0[cc.KIND] + 1 and nalerts("config-drift") == 0
    ok("an unapproved config change raises exactly one tenant-owned CONFIG_UNAPPROVED_CHANGE alert and zero config-drift alerts; the drift record is still kept")

    # Admin ruling: existing alert rules that named config-drift move to CONFIG_UNAPPROVED_CHANGE
    ex("INSERT INTO notify_routes(name,org_id,match_kind,target_type,target,enabled) VALUES(?,?,?,?,?,1)", ("Old drift route", None, "config-drift", "email", "noc@example.invalid"))
    ex("INSERT INTO notify_routes(name,org_id,match_kind,target_type,target,enabled) VALUES(?,?,?,?,?,1)", ("Tenant drift route", O["A"], " config-drift ", "email", "a@example.invalid"))
    ex("INSERT INTO notify_routes(name,org_id,match_kind,target_type,target,enabled) VALUES(?,?,?,?,?,1)", ("Down route", None, "DEVICE_DOWN", "email", "noc@example.invalid"))
    ex("INSERT INTO webhooks(org_id,url,events,active,created_by,ts) VALUES(?,?,?,1,?,?)", (O["A"], "https://hooks.example.invalid/a", "DEVICE_DOWN,config-drift", "t", now()))
    ex("INSERT INTO webhooks(org_id,url,events,active,created_by,ts) VALUES(?,?,?,1,?,?)", (None, "https://hooks.example.invalid/all", "*", "t", now()))
    assert cc.migrate() == 3 and cc.migrate() == 0
    kinds = {r["name"]: r["match_kind"] for r in q("SELECT name, match_kind FROM notify_routes")}
    assert kinds == {"Old drift route": cc.KIND, "Tenant drift route": cc.KIND, "Down route": "DEVICE_DOWN"}, kinds
    hooks = [r["events"] for r in q("SELECT events FROM webhooks ORDER BY id")]
    assert hooks == ["DEVICE_DOWN,CONFIG_UNAPPROVED_CHANGE", "*"], hooks
    from app.p4 import monv2
    DN = ex("INSERT INTO assets(name,type,vendor,ip,org_id) VALUES(?,?,?,?,?)", ("fw-no-customer", "Firewall", "Cisco", "192.0.2.40", None))
    nc.store(DN, "hostname fw-no-customer\ninterface Gi0/0\n ip address 192.0.2.40 255.255.255.0\nend\n", "upload", "t")
    nc.store(DN, "hostname fw-no-customer\ninterface Gi0/0\n ip address 192.0.2.40 255.255.255.0\nno ip http server\nend\n", "upload", "t")
    rn = q("SELECT * FROM cfg_change_checks WHERE asset_id=?", (DN,), one=True)
    assert rn and rn["status"] == "Unapproved" and rn["alert_id"], rn
    an = q("SELECT * FROM alerts WHERE id=?", (rn["alert_id"],), one=True)
    assert an["kind"] == cc.KIND and an["asset_id"] == DN and nalerts("config-drift") == 0
    routed = {r["name"] for r in monv2.routes_for(an["kind"], an["severity"], an["org_id"], DN)}
    assert "Old drift route" in routed and "Down route" not in routed, routed
    ok("alert rules (routing rules and webhook event lists) that named config-drift now name CONFIG_UNAPPROVED_CHANGE and match the new alert; a device with no customer still gets the alert")

    # page, RBAC, tenancy
    t = nb.get("/netcfg/changes").text
    assert "<h1>Config changes</h1>" in t and "fw-edge-b" in t and "fw-edge-a" not in t and "No approved change" in t and f"/netcfg/{FB}/diff?a={pb}&amp;b={vb2}&amp;mode=side" in t and "Link ticket" in t
    t = na_.get("/netcfg/changes").text; assert "fw-edge-a" in t and "fw-edge-b" not in t and "CHG-0042" in t and "Approved change" in t
    assert aud.get("/netcfg/changes").status_code == 200 and "Link ticket" not in aud.get("/netcfg/changes").text
    assert hd.get("/netcfg/changes").status_code == 403
    t = nb.get(f"/netcfg/{FB}/diff?a={pb}&b={vb2}&mode=side").text; assert 'id="cfgchg-panel"' in t and "No approved change" in t
    ok("Config changes page and the diff panel: per-tenant rows, side-by-side link, Auditor reads only, Help Desk refused")
    K = rb["id"]
    assert post(nb, f"/netcfg/changes/{K}/ack", {"note": "x"}, token=False).status_code in (400, 403); ok("acknowledge without a CSRF token is refused")
    assert post(na_, f"/netcfg/changes/{K}/ack", {"note": "not mine"}).status_code == 404
    assert post(na_, f"/netcfg/changes/{K}/link", {"change": "CHG-0042"}).status_code == 404
    assert post(aud, f"/netcfg/changes/{K}/ack", {"note": "x"}).status_code == 403
    assert q("SELECT status FROM cfg_change_checks WHERE id=?", (K,), one=True)["status"] == "Unapproved"; ok("another customer's engineer gets 404, an Auditor 403; nothing changes")
    post(nb, f"/netcfg/changes/{K}/link", {"change": "CHG-0050"}); assert q("SELECT status FROM cfg_change_checks WHERE id=?", (K,), one=True)["status"] == "Unapproved"
    post(nb, f"/netcfg/changes/{K}/link", {"change": "CHG-0042"}); assert q("SELECT status FROM cfg_change_checks WHERE id=?", (K,), one=True)["status"] == "Unapproved"
    post(nb, f"/netcfg/changes/{K}/ack", {"note": "  "}); assert q("SELECT status FROM cfg_change_checks WHERE id=?", (K,), one=True)["status"] == "Unapproved"
    ok("refused: a ticket that is not approved, another customer's ticket, an empty note")
    r = post(nb, f"/netcfg/changes/{K}/link", {"change": "CHG-0051", "back": f"/netcfg/{FB}/diff?a={pb}&b={vb2}"}); assert r.status_code == 303 and f"/netcfg/{FB}/diff" in r.headers["location"]
    row = q("SELECT * FROM cfg_change_checks WHERE id=?", (K,), one=True); assert row["status"] == "Authorized" and row["decided_by"] == "netb"
    assert q("SELECT resolved_ts FROM alerts WHERE id=?", (row["alert_id"],), one=True)["resolved_ts"] and q("SELECT 1 FROM audit WHERE action LIKE 'config change on fw-edge-b%linked to change CHG-0051'", one=True)
    ok("linking an approved ticket afterwards marks it authorized, closes the alert and is audited")
    ver(FB, "config system global\n set hostname fwb\n set admintimeout 5\nend\n", now()); r2 = cc.check_asset(FB); assert r2["status"] == "Unapproved" and nalerts(cc.KIND, asset_id=FB) == 2
    post(nb, f"/netcfg/changes/{r2['id']}/ack", {"note": "Vendor support session, reviewed"})
    r2 = q("SELECT * FROM cfg_change_checks WHERE id=?", (r2["id"],), one=True); assert r2["status"] == "Acknowledged" and r2["note"].startswith("Vendor support") and q("SELECT resolved_ts FROM alerts WHERE id=?", (r2["alert_id"],), one=True)["resolved_ts"]
    ok("acknowledge with a note closes the alert")
    assert post(aud, "/netcfg/changes/check").status_code == 403 and post(nb, "/netcfg/changes/check").status_code == 303
    RAN = True

def test_fw_certs_and_diffs_ran(): assert RAN
print("ALL FW CERTS AND CONFIG DIFF TESTS PASSED")
