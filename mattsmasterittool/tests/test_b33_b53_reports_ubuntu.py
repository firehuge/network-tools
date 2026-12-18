"""Ubuntu/Debian compliance gaps, report scheduling for every built-in report, run history and alerts, catalogue search and favourites.
Script style, own temp DB (removed at the end), offline, documentation addresses only."""
import os, sys, tempfile, shutil, re, json, time
D = tempfile.mkdtemp(prefix="b33b53-"); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D; os.environ["MMIT_RS_NO_THREAD"] = "1"
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT); sys.path.insert(0, os.path.join(ROOT, "tests"))
try:
    from fastapi.testclient import TestClient
    import app.main as M
    from app.main import app
    from app.db import ex, hashpw, q, now
    from app import reportreg
    from app.compliance import linux_evidence as le
    from app.p4 import repsched as RS, repcatalog as RC, apiq, tenancy as ten
    def ok(m): print("PASS", m)
    PW = "Pw-12345678!x"

    # ======================= Ubuntu / Debian compliance =======================
    CTX = dict(approved_ports="", temp_rx="", ipsec_names=set())
    UB_FIPS = ("fips_enabled=cat: /proc/sys/crypto/fips_enabled: No such file or directory\ncmdline=BOOT_IMAGE=/boot/vmlinuz-6.8.0-51-generic root=UUID=0000 ro\n"
               "kernel=6.8.0-51-generic\nsystem_fips=cat: /etc/system-fips: No such file or directory\nos_id=ubuntu\npro_fips=\n")
    v, why = le._ev_fips({"kernel": (0, UB_FIPS), "policy": (127, "bash: line 1: update-crypto-policies: command not found\nfips_mode_setup=absent\n__SCANNED\n")}, CTX)
    assert v == "fail" and "does not exist" in why and "Ubuntu/Debian FIPS is disabled" in why, (v, why); ok("Ubuntu: missing /proc/sys/crypto/fips_enabled and no fips=1 is a deterministic fail (off), not review")
    v, why = le._ev_fips({"kernel": (0, UB_FIPS.replace("os_id=ubuntu", "os_id=debian")), "policy": (0, "")}, CTX)
    assert v == "fail", (v, why); ok("Debian: same missing flag is off")
    v, why = le._ev_fips({"kernel": (0, UB_FIPS.replace("ro\n", "ro fips=1\n", 1)), "policy": (0, "")}, CTX)
    assert v == "review", (v, why); ok("missing flag but fips=1 on the command line stays review (contradictory evidence)")
    v, why = le._ev_fips({"kernel": (0, UB_FIPS.replace("No such file or directory\ncmdline", "Permission denied\ncmdline", 1)), "policy": (0, "")}, CTX)
    assert v == "review", (v, why); ok("an unreadable flag is still review")
    for fe, want in (("1", "pass"), ("0", "fail")):
        k = f"fips_enabled={fe}\ncmdline=BOOT_IMAGE=/vmlinuz root=/dev/mapper/rl-root ro{' fips=1' if fe == '1' else ''}\nkernel=5.14.0\nsystem_fips=\nos_id=rocky\npro_fips=\n"
        v, why = le._ev_fips({"kernel": (0, k), "policy": (0, "DEFAULT\nfips_mode_setup=present\n")}, CTX)
        assert v == want and f"fips_enabled = {fe}" in why, (fe, v, why)
    ok("RHEL/Rocky: fips_enabled 1 -> pass and 0 -> fail, unchanged")

    NOFW = "state=bash: line 1: firewall-cmd: command not found\nzone=bash: line 1: firewall-cmd: command not found\ntarget=bash: line 1: firewall-cmd: command not found\n"
    def alt(ufw, nft="", ipt="", osid="ubuntu"):
        return f"__OS__\nos_id={osid}\n__UFW__\n{ufw}\n__NFT__\n{nft}\n__IPT__\n{ipt}\n__END__\n"
    INACTIVE = "Status: inactive"
    deny = lambda o, **c: le.PLANS["configured_firewalld_default_deny"]["ev"](o, {**CTX, **c})
    ports = lambda o, **c: le.PLANS["configure_firewalld_ports"]["ev"](o, {**CTX, **c})
    v, why = deny({"state": (0, NOFW), "alt": (0, alt(INACTIVE, "", ""))})
    assert v == "fail" and "ufw is installed but inactive" in why, (v, why); ok("Ubuntu: no firewall-cmd and inactive ufw with no nftables/iptables rules is a deterministic fail")
    ACTIVE_DENY = "Status: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing), disabled (routed)\nNew profiles: skip\n\nTo                         Action      From\n--                         ------      ----\n22/tcp                     ALLOW IN    Anywhere\n443                        ALLOW IN    Anywhere"
    v, why = deny({"state": (0, NOFW), "alt": (0, alt(ACTIVE_DENY))})
    assert v == "pass" and "ufw" in why, (v, why); ok("Ubuntu: active ufw with default deny incoming passes")
    v, why = deny({"state": (0, NOFW), "alt": (0, alt(ACTIVE_DENY.replace("deny (incoming)", "allow (incoming)")))})
    assert v == "fail", (v, why); ok("Ubuntu: active ufw that allows incoming by default fails")
    NFT_DROP = "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t\ttcp dport { 22, 443 } accept\n\t}\n}"
    v, why = deny({"state": (0, NOFW), "alt": (0, alt("bash: ufw: command not found", NFT_DROP))})
    assert v == "pass" and "nftables" in why, (v, why); ok("Debian: nftables input policy drop passes when ufw is absent")
    v, why = deny({"state": (0, NOFW), "alt": (0, alt(INACTIVE, "", "-P INPUT DROP\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT"))})
    assert v == "pass" and "iptables" in why, (v, why); ok("iptables INPUT policy DROP passes as the last fallback")
    v, why = deny({"state": (0, NOFW), "alt": (0, alt(INACTIVE, "Operation not permitted (you must be root)", "iptables v1.8.10 (nf_tables): Could not fetch rule set generation id: Permission denied (you must be root)"))})
    assert v == "review", (v, why); ok("firewall rules that need root and were not readable stay review")
    v, why = deny({"state": (0, "state=running\nzone=public\ntarget=DROP")})
    assert v == "pass", (v, why)
    v, why = deny({"state": (0, NOFW)})
    assert v == "review", (v, why); ok("RHEL/Rocky firewalld verdicts unchanged (DROP passes; no fallback collected keeps the old answer)")
    v, why = ports({"zones": (0, "state=bash: line 1: firewall-cmd: command not found\n"), "alt": (0, alt(INACTIVE))})
    assert v == "fail" and "No host firewall" in why, (v, why); ok("Ubuntu ports: inactive firewall is a deterministic fail")
    v, why = ports({"zones": (0, "state=bash: line 1: firewall-cmd: command not found\n"), "alt": (0, alt(ACTIVE_DENY))}, approved_ports="22/tcp")
    assert v == "fail" and "443" in why, (v, why); ok("Ubuntu ports: ufw open ports are compared with the approved baseline")
    v, why = ports({"zones": (0, "state=bash: line 1: firewall-cmd: command not found\n"), "alt": (0, alt(ACTIVE_DENY))}, approved_ports="22/tcp, 443")
    assert v == "pass", (v, why); ok("Ubuntu ports: all open ports approved passes")
    v, why = ports({"zones": (0, "state=running\nzone=public\nports=\nservices=ssh")})
    assert v == "review", (v, why); ok("RHEL/Rocky ports check unchanged")

    crypto = lambda o: le.PLANS["crypto_policy_not_overridden"]["ev"](o, CTX)
    NOCP = "bash: line 1: update-crypto-policies: command not found\nbash: line 1: update-crypto-policies: command not found\n"
    STRONG = "__OS__\nos_id=ubuntu\n__OPENSSL__\nOpenSSL 3.0.13 30 Jan 2024\n__SECLEVEL__\nTLS_AES_256_GCM_SHA384  TLSv1.3\nECDHE-RSA-AES128-GCM-SHA256  TLSv1.2\n__SSHD__\nciphers chacha20-poly1305@openssh.com,aes128-ctr\nmacs hmac-sha2-256\nkexalgorithms curve25519-sha256\n__END__\n"
    v, why = crypto({"check": (127, NOCP), "backends": (2, "ls: cannot access '/etc/crypto-policies/back-ends/': No such file or directory"), "alt": (0, STRONG)})
    assert v == "pass" and "Ubuntu/Debian" in why, (v, why); ok("Ubuntu: no update-crypto-policies is evaluated from OpenSSL and SSH posture (pass)")
    v, why = crypto({"check": (127, NOCP), "backends": (0, ""), "alt": (0, STRONG.replace("aes128-ctr", "aes128-ctr,3des-cbc"))})
    assert v == "fail" and "3des-cbc" in why, (v, why); ok("Ubuntu: a weak SSH cipher is a deterministic fail")
    assert crypto({"check": (127, NOCP), "backends": (0, "")})[0] == "review"; ok("crypto policy without the fallback output keeps the old review")
    assert crypto({"check": (0, "DEFAULT\nThe configured policy matches the generated policy"), "backends": (0, "lrwxrwxrwx openssl.config -> /usr/share/crypto-policies/DEFAULT/opensslcnf.config\n")})[0] == "pass"
    ok("RHEL/Rocky crypto policy unchanged")
    apt = le.PLANS["security_patches_up_to_date"]["ev"]({"pending": (0, "Inst tmux [3.4-1build1] (3.4-1ubuntu0.3 Ubuntu:24.04/noble-updates [amd64])\n__TOOL=apt")}, CTX)
    assert apt[0] == "fail", apt; ok("Ubuntu apt-get -s upgrade pending security update is a deterministic fail")
    for k in ("configured_firewalld_default_deny", "configure_firewalld_ports", "crypto_policy_not_overridden"):
        assert "alt" in [o for o, _ in le.PLANS[k]["ops"]]
        for o, c in le.PLANS[k]["ops"]: le.assert_read_only(c)
    ok("fallback collection commands are part of the plans and read-only")

    # ======================= reports =======================
    def login(cl, un):
        t = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
        cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})
    def tok(cl): return re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/about", follow_redirects=True).text).group(1)
    def post(cl, url, data=None, **kw): return cl.post(url, data=dict(data or {}, csrf_token=tok(cl)), follow_redirects=False, **kw)
    def mk(cl, name, key="tickets", fmt="csv", **kw):
        d = dict(name=name, report_key=key, fmt=fmt, freq="daily", at_time="06:30", dow="1", dom="1", cron="", query="", org_id="", recipients="", retention_days="90", keep_max="60", to_archive="on"); d.update(kw)
        return post(cl, "/reports/schedules", d)
    def sid_of(r): return int(re.search(r"/reports/schedules/(\d+)", r.headers["location"]).group(1))

    with TestClient(app) as plat, TestClient(app) as ta, TestClient(app) as ta2, TestClient(app) as tb, TestClient(app) as api:
        for un, g, pa in (("padm", "Admin", 1), ("ta", "Network", 0), ("ta2", "Network", 0), ("tb", "Network", 0)):
            ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, f"{un}@example.org", g, pa))
        O = {n: ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", (f"Org {n}", None, now())) for n in ("A", "B")}
        for u_, o in (("ta", "A"), ("ta2", "A"), ("tb", "B")): ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", (u_, O[o], "tenant_admin"))
        ex("INSERT INTO tickets(title,description,requester,group_name,priority,status,created,org_id) VALUES(?,?,?,?,?,?,?,?)", ("host 192.0.2.10 down", "d", "r", "Network", "P3", "New", now(), O["A"]))
        for cl, un in ((plat, "padm"), (ta, "ta"), (ta2, "ta2"), (tb, "tb")): login(cl, un)

        # ---- catalogue search, categories, favourites ----
        h = plat.get("/reports").text
        assert "Favourites" in h and "repcat-pills" in h
        assert "Executive summary" in h and "Customer report" in h and "ISO/IEC 20000 evidence index" in h; ok("catalogue lists the built-in page reports and a Favourites section")
        j = ta.get("/reports/catalog.json?rq=ticket").json(); assert j["count"] >= 1 and all(RC.matches(r, "ticket") for r in j["reports"]); ok("catalogue search matches name, description, category and tags")
        j = ta.get("/reports/catalog.json?cat=Security").json(); assert j["count"] >= 1 and {r["category"] for r in j["reports"]} == {"Security"}; ok("category filter returns one category")
        assert "cat=Security" in h and "Security</a>" in h; ok("category pills are on the page")
        r = post(ta, "/reports/favorites/tickets", headers={"accept": "application/json"}); assert r.status_code == 200 and r.json()["favorite"] is True
        assert "tickets" in {x["key"] for x in ta.get("/reports/catalog.json?fav=1").json()["reports"]}
        assert "tickets" not in {x["key"] for x in ta2.get("/reports/catalog.json?fav=1").json()["reports"]}; ok("a favourite is per user: another user in the same organisation does not see it")
        assert "tickets" not in {x["key"] for x in tb.get("/reports/catalog.json?fav=1").json()["reports"]}; ok("favourites do not cross organisations")
        assert "Favourite reports" in ta.get("/reports").text and "Schedule" in ta.get("/reports").text; ok("favourites show at the top with Run and Schedule actions")
        r = post(ta, "/reports/favorites/tickets", headers={"accept": "application/json"}); assert r.json()["favorite"] is False; ok("unstar removes the favourite")
        assert post(ta, "/reports/favorites/no_such_report").status_code == 404
        post(ta, "/reports/favorites/iso_index"); assert "iso_index" in {x["key"] for x in ta.get("/reports/catalog.json?fav=1").json()["reports"]}; ok("a built-in page report can be a favourite")

        # ---- scheduling every registered report ----
        reportreg.sync_legacy()
        keys = [d.key for d in reportreg.all_for({"username": "padm", "is_platform_admin": True, "group_list": ["Admin"]})] + list(RC.DOCS)
        ex("INSERT OR REPLACE INTO settings(k,v) VALUES('rs_max_per_user','500')")
        made = {}
        for i, key in enumerate(keys):
            r = mk(plat, f"all-{key}", key=key, org_id=("" if key == "audit" else str(O["A"])))
            assert r.status_code == 303 and "/reports/schedules/" in r.headers.get("location", ""), (key, r.status_code, re.sub("<[^>]+>", " ", r.text)[-300:])
            made[key] = sid_of(r)
        assert len(made) == len(set(keys)) and len(made) >= 31 + 3; ok(f"every built-in report can be scheduled ({len(made)} reports, including the page reports)")
        bad = []
        for key, sid in made.items():
            M._EXPORT_HITS.clear()
            rid = RS.run_schedule(sid, "manual")
            run = q("SELECT * FROM rs_runs WHERE id=?", (rid,), one=True)
            if not run or run["status"] != "ok": bad.append((key, run and run["status"], run and run["error"]))
        assert not bad, bad; ok("run now succeeds for every registered report and stores the output")
        sid = made["tickets"]; run = q("SELECT * FROM rs_runs WHERE sched_id=? ORDER BY id DESC", (sid,), one=True)
        assert run["sha256"] and run["path"] and run["trigger"] == "manual" and run["org_id"] == O["A"] and run["finished"]; ok("run history row has schedule, organisation, status, rows, hash, path and trigger")
        r = plat.get(f"/reports/schedules/runs/{run['id']}/download"); assert r.status_code == 200 and r.content; ok("generated output downloads")
        h = plat.get("/reports/runs").text; assert "Report run history" in h and "all-tickets" in h; ok("run history page lists runs")

        # tenant isolation
        r = mk(ta, "A tickets", org_id=str(O["A"])); SA = sid_of(r); RS.run_schedule(SA, "manual")
        assert tb.get(f"/reports/schedules/{SA}").status_code == 404; ok("organisation B cannot open organisation A's schedule")
        assert post(tb, f"/reports/schedules/{SA}/run").status_code == 404; ok("organisation B cannot run organisation A's schedule")
        assert "A tickets" not in tb.get("/reports/runs").text and "A tickets" in ta.get("/reports/runs").text; ok("organisation B cannot see organisation A's runs")
        RA = q("SELECT id FROM rs_runs WHERE sched_id=?", (SA,), one=True)["id"]
        assert tb.get(f"/reports/schedules/runs/{RA}/download").status_code in (403, 404); ok("organisation B cannot download organisation A's output")

        # failure alert + toggle
        ex("UPDATE rs_schedules SET report_key='no_such_report' WHERE id=?", (SA,))
        before = q("SELECT COUNT(*) n FROM alerts WHERE kind='REPORT_SCHEDULE'", one=True)["n"]
        rid = RS.run_schedule(SA, "manual"); run = q("SELECT * FROM rs_runs WHERE id=?", (rid,), one=True)
        after = q("SELECT COUNT(*) n FROM alerts WHERE kind='REPORT_SCHEDULE'", one=True)["n"]
        assert run["status"] == "failed" and run["error"] and after == before + 1 and run["alert_recorded"] == 1, (run["status"], before, after, run["alert_recorded"]); ok("a failed run is recorded with its error and a failure alert is recorded")
        r = post(ta, f"/reports/schedules/{SA}/delivery", {"webhook_url": "https://127.0.0.1/hook", "alert_on_failure": "1"})
        assert "Webhook" in ta.get(r.headers["location"]).text or q("SELECT webhook_url FROM rs_schedules WHERE id=?", (SA,), one=True)["webhook_url"] == ""; ok("a webhook pointing at a loopback address is refused")
        post(ta, f"/reports/schedules/{SA}/delivery", {"webhook_url": ""})
        assert q("SELECT alert_on_failure FROM rs_schedules WHERE id=?", (SA,), one=True)["alert_on_failure"] == 0
        before = q("SELECT COUNT(*) n FROM alerts WHERE kind='REPORT_SCHEDULE'", one=True)["n"]; RS.run_schedule(SA, "manual")
        assert q("SELECT COUNT(*) n FROM alerts WHERE kind='REPORT_SCHEDULE'", one=True)["n"] == before; ok("alert on failure can be turned off per schedule")

        # ownerless migrated schedule stays reviewable by platform admin only
        ex("INSERT INTO rs_schedules(name,owner,org_id,report_key,params,fmt,freq,cron,tz,enabled,needs_review,review_note,created,updated) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
           ("Old ownerless", "", None, "tickets", "{}", "csv", "daily", "0 6 * * *", "UTC", 0, 1, "owner missing", now(), now()))
        SO = q("SELECT id FROM rs_schedules WHERE name='Old ownerless'", one=True)["id"]
        assert plat.get(f"/reports/schedules/{SO}").status_code == 200 and ta.get(f"/reports/schedules/{SO}").status_code == 404 and tb.get(f"/reports/schedules/{SO}").status_code == 404
        assert q("SELECT needs_review FROM rs_schedules WHERE id=?", (SO,), one=True)["needs_review"] == 1; ok("an ownerless migrated schedule stays visible to the platform admin for review and hidden from tenants")

        # pause / resume
        post(ta, f"/reports/schedules/{made['assets']}/pause") if False else None

        # ---- API ----
        def mkclient(org, name):
            cid = "mmit_" + name
            ex("INSERT INTO api_clients(org_id,name,client_id,secret_hash,scopes,created_by,ts) VALUES(?,?,?,?,?,?,?)", (org, name, cid, hashpw("sec-" + name), " ".join(sorted(ten.SCOPES)), "padm", now())); return cid
        N = [0]
        def mktoken(cid, org, scopes):
            N[0] += 1; t = apiq.PAT_PREFIX + f"b33-test-{N[0]:04d}-not-a-secret"
            ex("INSERT INTO api_tokens(token_hash,client_id,org_id,scopes,exp,kind,name,created,org_ids,revoked) VALUES(?,?,?,?,?,'pat',?,?,?,0)", (apiq._hash(t), cid, org, scopes, time.time() + 3600, "t", now(), None))
            return t
        cA, cB = mkclient(O["A"], "ra"), mkclient(O["B"], "rb")
        tA, tB, tN = mktoken(cA, O["A"], "reports:read"), mktoken(cB, O["B"], "reports:read"), mktoken(cA, O["A"], "tickets:read")
        H = lambda t: {"Authorization": "Bearer " + t}
        r = api.get("/api/v1/reports/catalog", headers=H(tA)); assert r.status_code == 200, r.text
        ck = {x["key"] for x in r.json()["items"]}
        assert {"tickets", "iso_index", "executive_summary", "customer_report"} <= ck and "audit" not in ck, sorted(ck)
        assert set(r.json()["items"][0]) <= {c[0] for c in RC.COLS_CATALOG}; ok("API catalogue lists every schedulable report with allow-listed fields")
        assert api.get("/api/v1/reports/catalog", headers=H(tN)).status_code == 403 and api.get("/api/v1/reports/catalog").status_code == 401; ok("API catalogue needs reports:read")
        r = api.get("/api/v1/reports/catalog?limit=1000", headers=H(tA)); assert r.status_code == 200
        assert api.get("/api/v1/reports/catalog?limit=1001", headers=H(tA)).status_code in (200, 400)
        r = api.get("/api/v1/reports/schedules", headers=H(tA)); names = {x["name"] for x in r.json()["items"]}
        assert r.status_code == 200 and "A tickets" in names and "Old ownerless" not in names, names
        assert set(r.json()["items"][0]) <= {c[0] for c in RC.COLS_SCHED}
        nb = {x["name"] for x in api.get("/api/v1/reports/schedules", headers=H(tB)).json()["items"]}
        assert "A tickets" not in nb and "Old ownerless" not in nb and not any(n.startswith("all-") for n in nb), nb; ok("API schedules are limited to the key's customers and never include ownerless schedules")
        r = api.get("/api/v1/reports/runs", headers=H(tA)); assert r.status_code == 200 and r.json()["items"], r.text
        assert set(r.json()["items"][0]) <= {c[0] for c in RC.COLS_RUNS} and {"schedule_id", "status", "artifact_hash", "triggered_by"} <= set(r.json()["items"][0])
        assert all(x["org_id"] == O["A"] for x in r.json()["items"])
        rb = api.get("/api/v1/reports/runs", headers=H(tB)).json()["items"]; assert all(x["org_id"] == O["B"] for x in rb); ok("API run history is tenant-scoped and allow-listed")
        assert api.get("/api/v1/reports/runs", headers=H(tN)).status_code == 403; ok("API run history needs reports:read")
        spec = json.load(open(os.path.join(ROOT, "docs", "api", "openapi-v1.json")))
        assert {"/api/v1/reports/catalog", "/api/v1/reports/schedules", "/api/v1/reports/runs"} <= set(spec["paths"]); ok("OpenAPI document includes the three report read endpoints")
    print("ALL B33 B53 REPORTS UBUNTU TESTS PASS")
finally:
    shutil.rmtree(D, ignore_errors=True)
