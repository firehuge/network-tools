"""Server, Account/Access, Certificate and DNS catalog fulfillment handler tests (unit / mocked only).

No network: Route 53 (boto3), Cloudflare (httpx), SSH and WinRM are replaced with in-process fakes.
Documentation addresses only (192.0.2.x / 2001:db8::).
"""
import os, sys, tempfile, time, json, shutil, atexit

_td = tempfile.mkdtemp(prefix="mmit_b81srv_")
atexit.register(shutil.rmtree, _td, True)
os.environ["ITOPS_DB"] = os.path.join(_td, "itops.db")
os.environ["DATA_DIR"] = _td
os.environ["ITOPS_PWFILE"] = os.path.join(_td, "pw.txt")
os.environ["ITOPS_SECRET"] = "test-secret-b81-server-catalog-handlers-0123456789"
os.environ.setdefault("ITOPS_POLLER", "0"); os.environ.setdefault("ITOPS_SCANNER", "0")
os.environ.setdefault("ITOPS_RUNNER", "0"); os.environ.setdefault("ITOPS_P4", "0")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from fastapi.testclient import TestClient
    from app.main import app
    from app.db import ex, hashpw, now, q
    from app import forms as fm
    from app.p4 import apiq, catfulfill, catfulfill_server as cs, tenancy as ten

    def ok(m):
        print("PASS", m)

    def make_pat(org_id, scopes, label):
        cid = "mmit_b81s_" + label
        ex("INSERT INTO api_clients(org_id,name,client_id,secret_hash,scopes,created_by,ts) VALUES(?,?,?,?,?,?,?)",
           (org_id, label, cid, hashpw("sec-" + label), scopes, "test", now()))
        tk = apiq.PAT_PREFIX + "b81s-" + label + "-token-not-a-secret"
        ex("INSERT INTO api_tokens(token_hash,client_id,org_id,scopes,exp,kind,name,created_by,created,use_count,revoked) VALUES(?,?,?,?,?,?,?,?,?,0,0)",
           (apiq._hash(tk), cid, org_id, scopes, time.time() + 3600, "pat", label, "test", now()))
        return {"Authorization": "Bearer " + tk}

    _n = [0]
    def order(c, cid, fields, hdr):
        _n[0] += 1
        r = c.post("/api/v1/catalog/%d/order" % cid, json={"title": "req %d" % _n[0], "fields": fields},
                   headers=dict(hdr, **{"Idempotency-Key": "b81s-order-%04d" % _n[0]}))
        assert r.status_code == 201, (r.status_code, r.text[:300])
        return r.json()

    def frec(fid):
        return ten.q_raw("SELECT * FROM catalog_fulfillments WHERE id=?", (fid,))[0]

    def preview(fid):
        return json.loads(frec(fid)["preview_json"] or "{}")

    def approve(chg):
        ex("UPDATE changes SET status='Approved' WHERE id=?", (chg,))

    def refused(fid, actor="srv_req_a"):
        try:
            catfulfill.execute_fulfillment(fulfillment_id=fid, actor=actor)
        except catfulfill.ApprovalRequiredError:
            return True
        return False

    with TestClient(app) as c:
        OA = ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Org Alpha", None, now()))
        OB = ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Org Beta", None, now()))
        for uname, grps, role, org in [("srv_req_a", "Customer", "operator", OA), ("srv_user_a", "Customer", "operator", OA),
                                      ("srv_bob_a", "Customer", "readonly", OA), ("srv_carol_b", "Customer", "operator", OB)]:
            ex("INSERT INTO users(username,name,pw_hash,groups) VALUES(?,?,?,?)", (uname, uname, hashpw("TestPass!Srv"), grps))
            ex("INSERT INTO org_members(org_id,username,role) VALUES(?,?,?)", (org, uname, role))
        def asset(name, osver, ip, org):
            return ex("INSERT INTO assets(name,type,vendor,model,os_version,ip,status,owner_group,org_id) VALUES(?,?,?,?,?,?,?,?,?)",
                      (name, "Server", "Dell", "R640", osver, ip, "up", "Server", org))
        LIN = asset("SRV-LIN-01", "Rocky Linux 9", "192.0.2.20", OA)
        WIN = asset("SRV-WIN-01", "Windows Server 2022", "192.0.2.21", OA)
        LIN_B = asset("SRV-LIN-B", "Ubuntu 24.04", "192.0.2.30", OB)
        hA = make_pat(OA, "catalog:read catalog:write", "a_rw")
        hB = make_pat(OB, "catalog:read catalog:write", "b_rw")
        items = dict((i["item_key"], i) for i in c.get("/api/v1/catalog", headers=hA).json()["items"])

        keys = set((h["key"], h["vendor_or_os"]) for h in catfulfill.list_registered_handlers())
        for k in [("dns_change", None), ("cert_request", None), ("account_access", None), ("linux_action", "linux"),
                  ("windows_action", "windows"), ("server_action", "linux"), ("server_action", "windows")]:
            assert k in keys, (k, keys)
        assert "server_action" in items and items["server_action"]["fulfillment_mode"] == "auto_after_approval"
        for mk in ("new_server", "database", "app_deploy"):
            assert items[mk]["fulfillment_mode"] == "manual", mk
        dns_fields = fm.load(ten.q_raw("SELECT * FROM catalog WHERE item_key='dns_change'")[0])
        zf = [f for f in dns_fields if f["name"] == "zone"][0]
        assert zf["type"] == "dropdown" and zf["source"] == "dns_zones", zf
        ok("1. Handlers registered (dns, cert, account, linux, windows, server_action x2); Server / OS Action seeded auto; VM/DB/App stay Manual; zone field is a verified-zone dropdown")

        R53_SECRET = "r53-secret-fixture-not-real"
        CF_TOKEN = "cf-token-fixture-not-real"
        z_r53 = cs.add_dns_zone(OA, "route53", "example.org", zone_id="Z0EXAMPLE", credentials={"access_key": "AKIAFIXTURE", "secret_key": R53_SECRET})
        cs.add_dns_zone(OA, "route53", "2.0.192.in-addr.arpa", zone_id="Z0REV4")
        cs.add_dns_zone(OA, "route53", "8.b.d.0.1.0.0.2.ip6.arpa", zone_id="Z0REV6")
        cs.add_dns_zone(OA, "cloudflare", "cf.example.org", zone_id="cfzone123", credentials={"token": CF_TOKEN})
        cs.add_dns_zone(OA, "internal", "lab.example.org")
        cs.add_dns_zone(OA, "internal", "2.0.192.in-addr.arpa")
        cs.add_dns_zone(OA, "route53", "unverified.example.org", zone_id="Z0UNV", verified=False)
        cs.add_dns_zone(OA, "route53", "readonly.example.org", zone_id="Z0RO", read_only=True)
        cs.add_dns_zone(OA, "internal", "dc.example.org", is_dc=True)
        cs.add_dns_zone(OB, "route53", "beta.example.org", zone_id="Z0BETA")
        stored = ten.q_raw("SELECT cred_enc FROM catfulfill_dns_zones WHERE id=?", (z_r53,))[0]["cred_enc"]
        assert R53_SECRET not in (stored or "")
        opts = set(o[0] for o in fm.source_options("dns_zones"))
        assert set(["example.org", "cf.example.org", "lab.example.org"]) <= opts and "unverified.example.org" not in opts
        assert not any(o.endswith("arpa") for o in opts), opts
        ok("2. Verified forward zones populate the Zone dropdown (unverified and reverse zones excluded); provider secrets stored encrypted")

        DNS = items["dns_change"]["id"]
        base = {"scope": "Public DNS (AWS Route 53)", "zone": "example.org", "record_type": "A", "record_name": "app",
                "record_value": "192.0.2.10", "ttl": 300, "justification": "test"}

        r53_calls = []
        class FakeR53:
            def list_resource_record_sets(self, **kw): return {"ResourceRecordSets": []}
            def change_resource_record_sets(self, **kw):
                r53_calls.append(kw); return {"ChangeInfo": {"Id": "/change/C1", "Status": "PENDING"}}
        cs._route53_client = lambda zrow: (FakeR53(), cs._dec(zrow.get("cred_enc")))
        cf_calls = []
        def fake_cf(method, path, token, **kw):
            cf_calls.append((method, path, kw, token == CF_TOKEN))
            if method == "GET": return {"success": True, "result": []}
            return {"success": True, "result": {"id": "rec1"}}
        cs._cf_call = fake_cf
        lin_calls, win_calls = [], []
        cs.SERVER_EXECUTORS["linux"] = lambda a, cmds: lin_calls.append((a["id"], cmds)) or {"steps": [{"rc": 0}]}
        cs.SERVER_EXECUTORS["windows"] = lambda a, cmds: win_calls.append((a["id"], cmds)) or {"steps": [{"rc": 0}]}

        bad_cases = [
            ({"zone": "evil.example.net"}, "unknown zone"),
            ({"zone": "unverified.example.org"}, "unverified zone"),
            ({"zone": "beta.example.org"}, "other tenant's zone"),
            ({"zone": "cf.example.org"}, "zone of another provider"),
            ({"record_value": "999.0.2.1"}, "invalid IPv4"),
            ({"record_value": "2001:db8::1"}, "IPv6 in A"),
            ({"record_type": "AAAA", "record_value": "192.0.2.10"}, "IPv4 in AAAA"),
            ({"record_type": "NS"}, "record type not allowed"),
            ({"record_name": "bad name"}, "space in name"),
            ({"record_name": "app;rm -rf /"}, "injection in name"),
            ({"record_name": "app.other.org"}, "name outside zone"),
            ({"record_name": "$(reboot)"}, "shell injection"),
            ({"ttl": 30}, "TTL too low"),
            ({"ttl": 90000}, "TTL too high"),
            ({"record_type": "CNAME", "record_value": "target; whoami"}, "injection in CNAME target"),
            ({"record_type": "MX", "record_value": "mail.example.org"}, "MX without priority"),
            ({"record_type": "SRV", "record_name": "sip", "record_value": "10 5 5060 sip.example.org"}, "SRV name format"),
            ({"record_type": "TXT", "record_value": 'unbalanced "quote'}, "TXT quoting"),
            ({"record_type": "CNAME", "record_value": "ok.example.org", "forward_and_reverse": "yes"}, "PTR checkbox on CNAME"),
            ({"scope": "Public DNS (Cloudflare)", "zone": "cf.example.org", "forward_and_reverse": "yes"}, "no managed reverse zone"),
        ]
        for patch, why in bad_cases:
            o = order(c, DNS, dict(base, **patch), hA)
            p = preview(o["fulfillment_id"])
            assert p.get("valid") is False and p.get("errors"), (why, p)
        good = [
            {"record_type": "AAAA", "record_value": "2001:db8::10"},
            {"record_type": "CNAME", "record_value": "target.example.org"},
            {"record_type": "TXT", "record_value": "v=spf1 -all"},
            {"record_type": "MX", "record_value": "10 mail.example.org"},
            {"record_type": "SRV", "record_name": "_sip._tcp", "record_value": "10 5 5060 sip.example.org"},
            {"record_name": "*.wild"},
        ]
        for patch in good:
            p = preview(order(c, DNS, dict(base, **patch), hA)["fulfillment_id"])
            assert p.get("valid") is True, (patch, p)
        p = preview(order(c, DNS, dict(base, zone="2.0.192.in-addr.arpa", record_type="PTR", record_name="10", record_value="app.example.org"), hA)["fulfillment_id"])
        assert p["valid"] is True and p["plan"]["record"]["name"] == "10.2.0.192.in-addr.arpa", p
        ok("3. DNS validation rejects unknown/unverified/other-tenant/other-provider zones, bad IPs, bad types, TTL out of bounds, injection, bad MX/SRV/TXT; accepts all 7 types")

        o = order(c, DNS, dict(base, forward_and_reverse="yes"), hA)
        fid, chg = o["fulfillment_id"], o["change_id"]
        p = preview(fid)
        assert p["valid"] is True, p
        assert "+ app.example.org. 300 IN A 192.0.2.10" in p["diff"], p["diff"]
        assert "; Reverse zone 2.0.192.in-addr.arpa" in p["diff"] and "+ 10.2.0.192.in-addr.arpa. 300 IN PTR app.example.org." in p["diff"], p["diff"]
        assert p["plan"]["reverse"]["name"] == "10.2.0.192.in-addr.arpa"
        o6 = order(c, DNS, dict(base, record_type="AAAA", record_value="2001:db8::10", forward_and_reverse="yes"), hA)
        p6 = preview(o6["fulfillment_id"])
        assert p6["valid"] is True and p6["plan"]["reverse"]["name"] == "0.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa", p6
        assert "ip6.arpa" in p6["diff"] and "IN PTR app.example.org." in p6["diff"]
        assert R53_SECRET not in json.dumps(p)
        ok("4. Forward + Reverse preview shows exact forward A diff and computed in-addr.arpa / ip6.arpa PTR diff before approval; no secrets in preview")

        assert frec(fid)["status"] == "pending"
        assert refused(fid)
        ex("UPDATE changes SET status='Pending Approval' WHERE id=?", (chg,))
        assert refused(fid)
        assert not r53_calls and frec(fid)["status"] == "pending"
        approve(chg)
        rec = catfulfill.on_change_approved(chg, actor="approver")
        assert rec["status"] == "succeeded", rec
        assert len(r53_calls) == 2, r53_calls
        fwd, rev = r53_calls
        assert fwd["HostedZoneId"] == "Z0EXAMPLE" and fwd["ChangeBatch"]["Changes"][0]["Action"] == "UPSERT"
        assert fwd["ChangeBatch"]["Changes"][0]["ResourceRecordSet"]["Name"] == "app.example.org."
        assert rev["HostedZoneId"] == "Z0REV4" and rev["ChangeBatch"]["Changes"][0]["ResourceRecordSet"]["ResourceRecords"][0]["Value"] == "app.example.org."
        catfulfill.execute_fulfillment(fulfillment_id=fid, actor="approver")
        catfulfill.on_change_approved(chg, actor="approver")
        assert len(r53_calls) == 2, "ran more than once"
        assert R53_SECRET not in (frec(fid)["output_json"] or "")
        ok("5. DNS never runs before Approved; runs once on approval (forward + PTR via mocked Route 53); repeat execute is a no-op; secret not stored in output")

        o = order(c, DNS, dict(base, scope="Public DNS (Cloudflare)", zone="cf.example.org", record_type="MX", record_value="10 mail.cf.example.org"), hA)
        assert preview(o["fulfillment_id"])["valid"] is True
        approve(o["change_id"])
        rec = catfulfill.execute_fulfillment(fulfillment_id=o["fulfillment_id"], actor="approver")
        assert rec["status"] == "succeeded", rec
        posts = [x for x in cf_calls if x[0] == "POST"]
        assert posts and posts[0][1] == "/zones/cfzone123/dns_records" and posts[0][2]["json"]["priority"] == 10 and all(x[3] for x in cf_calls)
        assert CF_TOKEN not in (rec["output_json"] or "") + (rec["preview_json"] or "")
        o = order(c, DNS, dict(base, scope="Internal DNS", zone="lab.example.org", forward_and_reverse="yes"), hA)
        p = preview(o["fulfillment_id"])
        assert p["valid"] is True and p["plan"]["reverse"]["zone"] == "2.0.192.in-addr.arpa", p
        approve(o["change_id"])
        rec = catfulfill.execute_fulfillment(fulfillment_id=o["fulfillment_id"], actor="approver")
        assert rec["status"] == "succeeded", rec
        rows = ten.q_raw("SELECT z.zone, r.name, r.rtype, r.value FROM catfulfill_dns_internal r JOIN catfulfill_dns_zones z ON z.id=r.zone_row_id ORDER BY r.id")
        assert {"zone": "lab.example.org", "name": "app.lab.example.org", "rtype": "A", "value": "192.0.2.10"} in rows, rows
        assert any(r["rtype"] == "PTR" and r["name"] == "10.2.0.192.in-addr.arpa" for r in rows), rows
        for patch, why in [({"zone": "readonly.example.org", "scope": "Public DNS (AWS Route 53)"}, "read-only"),
                           ({"zone": "dc.example.org", "scope": "Internal DNS"}, "DC")]:
            o = order(c, DNS, dict(base, **patch), hA)
            approve(o["change_id"])
            rec = catfulfill.execute_fulfillment(fulfillment_id=o["fulfillment_id"], actor="approver")
            assert rec["status"] == "failed" and "refusing" in rec["error"], (why, rec)
        assert len(r53_calls) == 2
        ok("6. Mocked Cloudflare MX create works (scoped token never returned); internal DNS writes forward + PTR to the zone store; read-only and DC zones refused")

        o = order(c, DNS, dict(base), hA)
        assert c.get("/api/v1/catalog/fulfillments/%d" % o["fulfillment_id"], headers=hB).status_code == 404
        ob = order(c, DNS, dict(base, zone="beta.example.org"), hB)
        assert preview(ob["fulfillment_id"])["valid"] is True
        ob2 = order(c, DNS, dict(base, zone="example.org"), hB)
        assert preview(ob2["fulfillment_id"])["valid"] is False
        ok("7. DNS tenant isolation: Org B cannot read Org A fulfillment; Org B sees only its own verified zones")

        CERT = items["cert_request"]["id"]
        cs.add_ca_profile(OA, "internal_ca", "Org Alpha internal CA")
        cbase = {"common_name": "app.example.org", "sans": "www.example.org, 192.0.2.10", "scope": "Internal CA",
                 "key_algorithm": "ECDSA P-384", "validity_days": 90, "justification": "test"}
        for patch in [{"common_name": "bad name"}, {"common_name": "a;b.example.org"}, {"sans": "ok.example.org, bad_san!.org"},
                      {"key_algorithm": "DSA 1024"}, {"validity_days": 0}, {"validity_days": 900}, {"scope": "Something"},
                      {"common_name": ""}]:
            p = preview(order(c, CERT, dict(cbase, **patch), hA)["fulfillment_id"])
            assert p.get("valid") is False, (patch, p)
        _n[0] += 1
        rx = c.post("/api/v1/catalog/%d/order" % CERT, json={"title": "cross", "fields": dict(cbase, asset=str(LIN_B))},
                     headers=dict(hA, **{"Idempotency-Key": "b81s-cross-cert-0001"}))
        assert rx.status_code == 404, rx.text[:200]
        o = order(c, CERT, dict(cbase, asset=str(LIN)), hA)
        fid, chg = o["fulfillment_id"], o["change_id"]
        p = preview(fid)
        assert p["valid"] is True, p
        for s in ["Subject: CN=app.example.org", "SANs: app.example.org, www.example.org, 192.0.2.10", "Issuer: Internal CA",
                  "Challenge / method: Internal CA signing (CSR)", "Expiring soon", "SRV-LIN-01"]:
            assert s in p["diff"], (s, p["diff"])
        before = ten.q_raw("SELECT COUNT(*) n FROM certs")[0]["n"]
        assert refused(fid)
        assert ten.q_raw("SELECT COUNT(*) n FROM certs")[0]["n"] == before
        approve(chg)
        rec = catfulfill.on_change_approved(chg, actor="approver")
        assert rec["status"] == "succeeded", rec
        out = json.loads(rec["output_json"])["output"]
        row = ten.q_raw("SELECT * FROM certs WHERE id=?", (out["certificate_id"],))[0]
        assert row["org_id"] == OA and row["asset_id"] == LIN and "app.example.org" in (row["subject"] or ""), row
        assert "www.example.org" in (row["sans"] or "") and row["not_after"] and row["key_pem"]
        assert "PRIVATE KEY" not in rec["output_json"]
        from app.p4 import certmon
        exp = [i for i in certmon.expiring_items() if i.get("kind") == "certificate" and i.get("name") == "app.example.org"]
        assert exp and exp[0]["org_id"] == OA, exp
        catfulfill.execute_fulfillment(fulfillment_id=fid, actor="approver")
        assert ten.q_raw("SELECT COUNT(*) n FROM certs")[0]["n"] == before + 1
        ok("8. Certificate validation; preview shows subject, SANs, issuer, method, Expiring soon registration; issues only after Approved; cert row registered tenant-scoped and listed in Expiring soon; single-run")

        issued = []
        def fake_acme(profile, csr_pem, plan):
            from app.certauto import signing
            issued.append(plan["issuer"])
            key, ca = signing.new_ca("MMIT Test ACME CA")
            leaf, chain = signing.sign_csr(key, ca, csr_pem, 90)
            return {"leaf_pem": leaf, "chain_pem": chain}
        cs.CERT_ISSUERS["acme_cloudflare_remote"] = fake_acme
        o = order(c, CERT, dict(cbase, scope="Public ACME", issuer_target="acme_cloudflare", key_algorithm="RSA 2048", common_name="pub.example.org"), hA)
        p = preview(o["fulfillment_id"])
        assert "ACME DNS-01 via Cloudflare" in p["diff"] and "Issuer: Public ACME DNS-01 (Cloudflare)" in p["diff"], p
        approve(o["change_id"])
        rec = catfulfill.execute_fulfillment(fulfillment_id=o["fulfillment_id"], actor="approver")
        assert rec["status"] == "succeeded" and issued == ["acme_cloudflare"], rec
        o = order(c, CERT, dict(cbase, scope="Public ACME", issuer_target="acme_route53", common_name="pub2.example.org"), hA)
        approve(o["change_id"])
        rec = catfulfill.execute_fulfillment(fulfillment_id=o["fulfillment_id"], actor="approver")
        assert rec["status"] == "failed" and "not configured" in rec["error"], rec
        o = order(c, CERT, dict(cbase, issuer_target="pqc_ca", common_name="pqc.example.org"), hA)
        assert "PQC CA" in preview(o["fulfillment_id"])["diff"]
        approve(o["change_id"])
        rec = catfulfill.execute_fulfillment(fulfillment_id=o["fulfillment_id"], actor="approver")
        assert rec["status"] == "failed" and "PQC CA" in rec["error"], rec
        o = order(c, CERT, dict(cbase, common_name="b.example.org"), hB)
        approve(o["change_id"])
        rec = catfulfill.execute_fulfillment(fulfillment_id=o["fulfillment_id"], actor="approver")
        assert rec["status"] == "failed" and "No Internal CA" in rec["error"], rec
        assert not ten.q_raw("SELECT id FROM certs WHERE org_id=?", (OB,))
        ok("9. Public ACME DNS-01 issues through the provider hook and registers; unconfigured ACME / PQC CA / other-tenant CA fail cleanly without registering")

        ACC = items["account_access"]["id"]
        ex("INSERT INTO applications(name,roles) VALUES(?,?)", ("Payroll", "Reader, Editor"))
        abase = {"users": ["srv_user_a"], "system": "mmit", "role": "operator", "duration": "90 days", "justification": "t", "training": "yes"}
        for patch in [{"users": ["bad user;"]}, {"role": "root"}, {"system": ""}, {"users": []}]:
            p = preview(order(c, ACC, dict(abase, **patch), hA)["fulfillment_id"])
            assert p.get("valid") is False, (patch, p)
        p = preview(order(c, ACC, dict(abase, system="asset:SRV-LIN-01"), hA)["fulfillment_id"])
        assert p.get("management_mode") == "manual", p
        o = order(c, ACC, abase, hA)
        fid, chg = o["fulfillment_id"], o["change_id"]
        p = preview(fid)
        assert p["valid"] and "+ srv_user_a: organization role 'operator' on mmit" in p["diff"], p
        # Admin ruling (B-81): Account / Access always opens a Change and goes through the full approval chain incl. ISSO
        assert ten.q_raw("SELECT needs_change FROM catalog WHERE id=?", (ACC,))[0]["needs_change"] == 1
        assert chg is not None, "Account / Access must open a Change (needs_change=1)"
        assert ten.q_raw("SELECT change_id FROM tickets WHERE id=?", (o["ticket_id"],))[0]["change_id"] == chg
        steps = [r["group_name"] for r in ten.q_raw("SELECT group_name FROM change_approvals WHERE change_id=? ORDER BY step", (chg,))]
        assert "ISSO" in steps, steps
        ex("UPDATE changes SET requester='srv_req_a' WHERE id=?", (chg,))
        assert refused(fid, actor="system") and refused(fid, actor="isso_approver"), "unapproved change must refuse execution"
        assert ten.q_raw("SELECT role FROM org_members WHERE username='srv_user_a' AND org_id=?", (OA,))[0]["role"] == "operator"
        approve(chg)
        rec = catfulfill.execute_fulfillment(fulfillment_id=fid, actor="isso_approver")
        assert rec["status"] == "succeeded", rec
        # Idempotent migration flips an existing DB whose Account / Access row still has needs_change=0
        ex("UPDATE catalog SET needs_change=0 WHERE id=?", (ACC,))
        catfulfill.migrate(); catfulfill.migrate()
        assert ten.q_raw("SELECT needs_change FROM catalog WHERE id=?", (ACC,))[0]["needs_change"] == 1
        o = order(c, ACC, dict(abase, users=["srv_req_a"], role="tenant_admin"), hA)
        ex("UPDATE tickets SET requester='srv_req_a' WHERE id=?", (o["ticket_id"],))
        ex("UPDATE changes SET requester='srv_req_a' WHERE id=?", (o["change_id"],))
        approve(o["change_id"])
        rec = catfulfill.execute_fulfillment(fulfillment_id=o["fulfillment_id"], actor="staff_approver")
        assert rec["status"] == "failed" and "own request" in rec["error"], rec
        assert ten.q_raw("SELECT role FROM org_members WHERE username='srv_req_a' AND org_id=?", (OA,))[0]["role"] == "operator"
        ex("UPDATE org_members SET role='tenant_admin' WHERE username='srv_bob_a' AND org_id=?", (OA,))
        o = order(c, ACC, dict(abase, users=["srv_bob_a"], role="readonly"), hA)
        approve(o["change_id"])
        assert catfulfill.execute_fulfillment(fulfillment_id=o["fulfillment_id"], actor="approver")["status"] == "succeeded"
        assert ten.q_raw("SELECT role FROM org_members WHERE username='srv_bob_a' AND org_id=?", (OA,))[0]["role"] == "tenant_admin"
        o = order(c, ACC, dict(abase, users=["srv_carol_b"], role="operator"), hA)
        approve(o["change_id"])
        catfulfill.execute_fulfillment(fulfillment_id=o["fulfillment_id"], actor="approver")
        assert ten.q_raw("SELECT role FROM org_members WHERE username='srv_carol_b' AND org_id=?", (OB,))[0]["role"] == "operator"
        o = order(c, ACC, dict(abase, system="app:Payroll", role="Editor"), hA)
        approve(o["change_id"])
        assert catfulfill.execute_fulfillment(fulfillment_id=o["fulfillment_id"], actor="approver")["status"] == "succeeded"
        g = ten.q_raw("SELECT * FROM catfulfill_access_grants WHERE username='srv_user_a'")
        assert g and g[0]["org_id"] == OA and g[0]["system"] == "Payroll" and g[0]["role"] == "Editor", g
        p = preview(order(c, ACC, dict(abase, system="app:Payroll", role="Owner"), hA)["fulfillment_id"])
        assert p["valid"] is False
        scim = []
        o = order(c, ACC, dict(abase, system="scim:Directory", role="Staff"), hA)
        approve(o["change_id"])
        rec = catfulfill.execute_fulfillment(fulfillment_id=o["fulfillment_id"], actor="approver")
        assert rec["status"] == "failed" and "SCIM" in rec["error"], rec
        cs.SCIM_HOOKS["provision"] = lambda **kw: scim.append(kw) or {"provisioned": True}
        o = order(c, ACC, dict(abase, system="scim:Directory", role="Staff"), hA)
        approve(o["change_id"])
        assert catfulfill.execute_fulfillment(fulfillment_id=o["fulfillment_id"], actor="approver")["status"] == "succeeded"
        assert scim and scim[0]["org_id"] == OA and scim[0]["username"] == "srv_user_a"
        ok("10. Account/Access: opens a Change with ISSO in the approval chain (needs_change=1, migration idempotent), validation, preview, approval gate, org-role grant, self-elevation refused, no downgrade, app-role grant recorded per tenant, SCIM hook (fails cleanly when unconfigured), external systems Manual")

        SA = items["server_action"]["id"]
        r = c.get("/api/v1/catalog/%d/asset-schema" % SA, params={"asset_id": LIN}, headers=hA).json()
        assert r["vendor_or_os"] == "linux" and r["vendor_fields"][0]["name"] == "linux_action" and "firewalld_port" in r["vendor_fields"][0]["options"], r
        r = c.get("/api/v1/catalog/%d/asset-schema" % SA, params={"asset_id": WIN}, headers=hA).json()
        assert r["vendor_or_os"] == "windows" and r["vendor_fields"][0]["name"] == "windows_action" and "local_group_check" in r["vendor_fields"][0]["options"], r
        assert c.get("/api/v1/catalog/%d/asset-schema" % SA, params={"asset_id": LIN_B}, headers=hA).status_code == 404
        ok("11. Asset-driven form fields: Linux server shows Linux actions, Windows server shows Windows actions; other-tenant asset 404")

        o = order(c, SA, {"server": str(LIN), "action": "service_restart", "target_unit": "nginx", "justification": "t"}, hA)
        fid, chg = o["fulfillment_id"], o["change_id"]
        p = preview(fid)
        assert p["valid"] is True and p["commands"] == ["sudo -n systemctl restart -- nginx", "systemctl is-active -- nginx"], p
        assert frec(fid)["status"] == "pending" and frec(fid)["vendor_or_os"] == "linux"
        assert refused(fid)
        assert not lin_calls
        approve(chg)
        rec = catfulfill.on_change_approved(chg, actor="approver")
        assert rec["status"] == "succeeded" and lin_calls == [(LIN, ["sudo -n systemctl restart -- nginx", "systemctl is-active -- nginx"])], (rec, lin_calls)
        catfulfill.execute_fulfillment(fulfillment_id=fid, actor="approver")
        assert len(lin_calls) == 1

        o = order(c, SA, {"server": str(WIN), "action": "firewall_port", "target_unit": "443/tcp", "justification": "t"}, hA)
        p = preview(o["fulfillment_id"])
        assert p["valid"] is True and "New-NetFirewallRule" in p["commands"][0] and p["commands"][0].startswith("if "), p
        approve(o["change_id"])
        rec = catfulfill.execute_fulfillment(fulfillment_id=o["fulfillment_id"], actor="approver")
        assert rec["status"] == "succeeded" and win_calls and win_calls[0][0] == WIN, rec
        o = order(c, SA, {"server": str(WIN), "action": "patch_check", "justification": "t"}, hA)
        assert preview(o["fulfillment_id"])["commands"][0].startswith("Get-HotFix")

        BT = chr(96)
        for srv, act, tgt, why in [
            (LIN, "service_restart", "nginx; rm -rf /", "linux injection"),
            (LIN, "service_restart", "nginx && reboot", "linux &&"),
            (LIN, "service_restart", "$(id)", "linux subshell"),
            (LIN, "firewalld_port", "443/tcp; reboot", "port injection"),
            (LIN, "firewalld_port", "70000/tcp", "port range"),
            (LIN, "package_patch", "openssl" + BT + "id" + BT, "pkg injection"),
            (LIN, "reboot_now", "", "action not allowlisted"),
            (LIN, "firewall_port", "443/tcp", "windows action on linux"),
            (WIN, "service_restart", "W3SVC; Stop-Computer", "windows injection"),
            (WIN, "local_group_check", "Administrators'", "quote injection"),
            (WIN, "service_enable", "W3SVC", "linux action on windows"),
        ]:
            o = order(c, SA, {"server": str(srv), "action": act, "target_unit": tgt, "justification": "t"}, hA)
            p = preview(o["fulfillment_id"])
            assert p.get("valid") is False, (why, p)
            approve(o["change_id"])
            rec = catfulfill.execute_fulfillment(fulfillment_id=o["fulfillment_id"], actor="approver")
            assert rec["status"] == "failed", (why, rec)
        assert len(lin_calls) == 1 and len(win_calls) == 1
        h = catfulfill.get_catalog_handler("linux_action", "linux")
        res = h["execute_fn"]({"data": {"linux_action": "service_enable", "target_unit": "auditd"}, "asset": ten.q_raw("SELECT * FROM assets WHERE id=?", (LIN,))[0],
                               "profile": {"os_family": "linux"}, "org_id": OA})
        assert res["ok"] and lin_calls[-1][1][0] == "sudo -n systemctl enable -- auditd", res
        res = h["execute_fn"]({"data": {"linux_action": "service_enable", "target_unit": "auditd"}, "asset": ten.q_raw("SELECT * FROM assets WHERE id=?", (LIN_B,))[0],
                               "profile": {"os_family": "linux"}, "org_id": OA})
        assert res["ok"] is False and "another organization" in res["error"], res
        try:
            cs.run_linux(ten.q_raw("SELECT * FROM assets WHERE id=?", (LIN,))[0], ["true"]); raise SystemExit("ran without credential")
        except RuntimeError as e:
            assert "No SSH credential" in str(e)
        ok("12. Linux/Windows: allowlisted commands previewed and executed once after approval via mocked SSH/WinRM paths; injection and non-allowlisted actions refused; cross-tenant asset refused; missing credential fails cleanly")
        # ------------------------------------------------------------ PQC CA over WinRM HTTPS (mocked)
        import base64 as _b64, re as _re, datetime as _dt
        from cryptography import x509 as _x509
        from cryptography.hazmat.primitives import hashes as _h, serialization as _ser
        from cryptography.hazmat.primitives.asymmetric import ec as _ec
        from cryptography.x509.oid import NameOID as _NO
        PQC_PW = "pqc-winrm-fixture-password-not-real"
        _cak = _ec.generate_private_key(_ec.SECP384R1())
        _can = _x509.Name([_x509.NameAttribute(_NO.COMMON_NAME, "Mock PQC Issuing CA")])
        _t0 = _dt.datetime.now(_dt.timezone.utc)
        _cacert = (_x509.CertificateBuilder().subject_name(_can).issuer_name(_can).public_key(_cak.public_key())
                   .serial_number(_x509.random_serial_number()).not_valid_before(_t0 - _dt.timedelta(days=1))
                   .not_valid_after(_t0 + _dt.timedelta(days=3650)).sign(_cak, _h.SHA384()))
        winrm_log = []
        mock_mode = ["ok"]
        def mock_winrm(p, username, password, script):
            winrm_log.append({"host": p["host"], "port": p["port"], "https": p["use_https"], "user": username, "pw_ok": password == PQC_PW, "script": script})
            if mock_mode[0] == "error":
                return 1, "", "Access is denied. password=" + password
            m = _re.search(r"FromBase64String\('([A-Za-z0-9+/=]+)'\)", script)
            csr = _x509.load_pem_x509_csr(_b64.b64decode(m.group(1)))
            b = (_x509.CertificateBuilder().subject_name(csr.subject).issuer_name(_can).public_key(csr.public_key())
                 .serial_number(_x509.random_serial_number()).not_valid_before(_t0 - _dt.timedelta(minutes=5))
                 .not_valid_after(_t0 + _dt.timedelta(days=90)))
            try:
                b = b.add_extension(csr.extensions.get_extension_for_class(_x509.SubjectAlternativeName).value, False)
            except _x509.ExtensionNotFound:
                pass
            leaf = b.sign(_cak, _h.SHA384()).public_bytes(_ser.Encoding.PEM)
            return 0, "CERT " + _b64.b64encode(leaf).decode() + "\nCHAIN " + _b64.b64encode(_cacert.public_bytes(_ser.Encoding.PEM)).decode() + "\n", ""
        cs.PQC_WINRM_RUNNER = mock_winrm
        pid = cs.add_pqc_ca_provider(OA, "192.0.2.214", ca_dir="C:\\LabTiers", username="ca-svc", password=PQC_PW,
                                     ca_config="C:\\LabTiers\\tiers.cnf", passin="file:C:/LabTiers/private/.pass", tier="ecdsa384",
                                     chain=["C:\\LabTiers\\ecdsa384\\issuing.pem"])
        prow = ten.q_raw("SELECT * FROM catfulfill_pqc_ca WHERE id=?", (pid,))[0]
        assert PQC_PW not in (prow["password_enc"] or "") and prow["port"] == 5986 and prow["use_https"] == 1 and prow["verify_tls"] == 0
        for bad in [dict(host="192.0.2.5; rm", ca_dir="C:\\LabTiers"), dict(host="192.0.2.5", ca_dir="C:\\LabTiers\\..\\Windows"),
                    dict(host="192.0.2.5", ca_dir="C:\\Lab'; calc; '"), dict(host="192.0.2.5", ca_dir="C:\\LabTiers", tier="dsa1024"),
                    dict(host="192.0.2.5", ca_dir="C:\\LabTiers", passin="file:x; calc")]:
            kw = dict(username="u", password="p"); kw.update(bad)
            host = kw.pop("host"); cad = kw.pop("ca_dir")
            try:
                cs.add_pqc_ca_provider(OA, host, ca_dir=cad, **kw); raise AssertionError(("accepted bad provider config", bad))
            except ValueError:
                pass
        ok("13. PQC CA provider stored per organization with encrypted password (defaults 5986/HTTPS, TLS verify off); unsafe host/path/tier/passin config rejected")

        pbase = dict(cbase, issuer_target="pqc_ca", common_name="pqc-app.example.org", sans="pqc-api.example.org", tier="mldsa65")
        for patch in [{"common_name": "pqc;calc.example.org"}, {"common_name": "$(calc).example.org"}, {"sans": "ok.example.org, bad|san.example.org"},
                      {"tier": "mldsa65; calc"}, {"tier": "unknown_tier"}, {"validity_days": 826}, {"validity_days": -1}]:
            p = preview(order(c, CERT, dict(pbase, **patch), hA)["fulfillment_id"])
            assert p.get("valid") is False, (patch, p)
        o = order(c, CERT, pbase, hA)
        fid, chg = o["fulfillment_id"], o["change_id"]
        p = preview(fid)
        assert p["valid"] is True and "Issuer: PQC CA (internal)" in p["diff"] and PQC_PW not in json.dumps(p), p
        assert refused(fid) and not winrm_log
        approve(chg)
        before = ten.q_raw("SELECT COUNT(*) n FROM certs")[0]["n"]
        rec = catfulfill.on_change_approved(chg, actor="approver")
        assert rec["status"] == "succeeded" and len(winrm_log) == 1, rec
        w = winrm_log[0]; sc = w["script"]
        assert w["host"] == "192.0.2.214" and w["port"] == 5986 and w["https"] == 1 and w["pw_ok"]
        m = _re.search(r"FromBase64String\('([A-Za-z0-9+/=]+)'\)", sc)
        csr = _x509.load_pem_x509_csr(_b64.b64decode(m.group(1)))
        assert csr.subject.get_attributes_for_oid(_NO.COMMON_NAME)[0].value == "pqc-app.example.org"
        assert "pqc-api.example.org" in [n.value for n in csr.extensions.get_extension_for_class(_x509.SubjectAlternativeName).value]
        assert "'tier-mldsa65'" in sc and "'C:\\LabTiers\\tiers.cnf'" in sc and "-days '90'" in sc and "ca -batch" in sc.replace("'", "")
        assert "try {" in sc and "} finally { Remove-Item -LiteralPath $d -Recurse -Force" in sc and "mmit-pqc-" in sc
        assert "pqc-app" not in sc.replace(m.group(1), "") and PQC_PW not in sc
        out = json.loads(rec["output_json"])["output"]
        row = ten.q_raw("SELECT * FROM certs WHERE id=?", (out["certificate_id"],))[0]
        assert row["org_id"] == OA and row["source"] == "pqc-ca" and "pqc-app.example.org" in row["subject"] and "Mock PQC Issuing CA" in row["issuer"], row
        assert row["not_after"] and row["serial"]
        exp = [i for i in certmon.expiring_items() if i.get("kind") == "certificate" and i.get("name") == "pqc-app.example.org"]
        assert exp and exp[0]["org_id"] == OA, exp
        allblob = (rec["output_json"] or "") + (rec["preview_json"] or "") + (rec["summary"] or "")
        assert PQC_PW not in allblob and "PRIVATE KEY" not in allblob
        catfulfill.execute_fulfillment(fulfillment_id=fid, actor="approver")
        assert len(winrm_log) == 1 and ten.q_raw("SELECT COUNT(*) n FROM certs")[0]["n"] == before + 1
        ok("14. PQC CA issuance after approval only: CSR sent as Base64 over mocked WinRM HTTPS 5986, tier section used, remote temp dir removed in finally; cert parsed and registered tenant-scoped in certs / Expiring soon; single run; no password or key leakage")

        # openssl fallback parser (e.g. PQC certs the cryptography parser cannot read)
        leaf_pem = row["pem"].encode()
        f1 = cs.parse_issued_cert(leaf_pem)
        real_parse = cs.parse_issued_cert
        import app.certs as _mc
        orig = _mc.parse
        _mc.parse = lambda data: (_ for _ in ()).throw(ValueError("unsupported algorithm"))
        try:
            f2 = cs.parse_issued_cert(leaf_pem)
        finally:
            _mc.parse = orig
        assert f2["parsed_by"] == "openssl" and f2["serial"].lstrip("0") == f1["serial"].lstrip("0") and f2["not_after"][:10] == f1["not_after"][:10], (f1, f2)
        assert len(f2["sha256"]) == 64 and "pqc-app.example.org" in f2["subject"]
        ok("15. Issued certificate parsing falls back to openssl (subject, serial, not_after, SHA-256 fingerprint) when the library cannot parse it")

        # WinRM error -> clean failure without password; tenant isolation; unconfigured org
        mock_mode[0] = "error"
        o = order(c, CERT, dict(pbase, common_name="pqc-err.example.org"), hA)
        approve(o["change_id"])
        rec = catfulfill.execute_fulfillment(fulfillment_id=o["fulfillment_id"], actor="approver")
        assert rec["status"] == "failed" and "PQC CA" in rec["error"] and PQC_PW not in (rec["error"] or "") + (rec["output_json"] or ""), rec
        mock_mode[0] = "ok"
        n_calls = len(winrm_log)
        o = order(c, CERT, dict(pbase, common_name="pqc-b.example.org"), hB)
        approve(o["change_id"])
        rec = catfulfill.execute_fulfillment(fulfillment_id=o["fulfillment_id"], actor="approver")
        assert rec["status"] == "failed" and "No PQC CA" in rec["error"] and len(winrm_log) == n_calls, rec
        assert not ten.q_raw("SELECT id FROM certs WHERE org_id=? AND name LIKE 'pqc-%'", (OB,))
        ok("16. WinRM error fails cleanly without leaking the password; Org B cannot use Org A's PQC CA provider and nothing is registered for Org B")
    print("ALL PASS")
finally:
    shutil.rmtree(_td, ignore_errors=True)
