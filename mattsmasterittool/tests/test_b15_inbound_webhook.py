"""B-15 / B-55 inbound webhook receiver (HMAC-SHA256) + maintenance-window timezone label tests.
Script style, own temp DB, offline, documentation addresses (192.0.2.x) only, no company names."""
import os, sys, tempfile, shutil, json, re, time
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)

from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, now
from app.p4 import apiq, tenancy as ten, inbound_webhooks as IW
from app import tzlocal as TZ
from app.p4 import mfa as _mfa; _mfa.user_needs_mfa_enroll = lambda u: False

N = 0
def ok(m):
    global N; N += 1; print("PASS", m)

PW = "Pw-12345678!x"
def login(cl, un):
    t = cl.get("/login").text
    m = re.search(r'name="csrf_token" value="([^"]+)"', t)
    cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})

def csrf(cl):
    return re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/about").text).group(1)

def make_pat(org_id, cid, scopes, suffix):
    ex("INSERT OR IGNORE INTO api_clients(org_id,name,client_id,secret_hash,scopes,created_by,ts) VALUES(?,?,?,?,?,?,?)",
       (org_id, cid, cid, hashpw("client-secret-" + suffix), scopes, "test", now()))
    tk = apiq.PAT_PREFIX + "b15-" + suffix + "-not-a-secret"
    ex("INSERT INTO api_tokens(token_hash,client_id,org_id,scopes,exp,kind,name,created_by,created,use_count,revoked) VALUES(?,?,?,?,?,?,?,?,?,0,0)",
       (apiq._hash(tk), cid, org_id, scopes, time.time() + 3600, "pat", suffix, "test", now()))
    return tk

def signed_post(cl, tk, secret, payload, idem, t=None, sig_override=None, extra_headers=None):
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8") if isinstance(payload, dict) else payload
    sig = sig_override if sig_override is not None else IW.sign_body(secret, raw, t=t)
    hdrs = {"Authorization": "Bearer " + tk, "Content-Type": "application/json"}
    if idem is not None:
        hdrs["Idempotency-Key"] = idem
    if sig != "__OMIT__":
        hdrs["X-MMIT-Signature"] = sig
    if extra_headers:
        hdrs.update(extra_headers)
    return cl.post("/api/v1/events/inbound", content=raw, headers=hdrs), raw, sig

try:
    with TestClient(app) as api, TestClient(app) as adm:
        OA = ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Org Alpha", None, now()))
        OB = ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Org Beta", None, now()))
        OC = ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Org Gamma", None, now()))
        AA = ex("INSERT INTO assets(name,type,vendor,ip,org_id) VALUES(?,?,?,?,?)", ("srv-alpha-1", "Server", "Linux", "192.0.2.10", OA))
        AB = ex("INSERT INTO assets(name,type,vendor,ip,org_id) VALUES(?,?,?,?,?)", ("srv-beta-1", "Server", "Linux", "192.0.2.20", OB))
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", ("padm", hashpw(PW), "Admin", "adm@x.invalid", "Admin,Network,Server", 1))
        login(adm, "padm")

        tk_a = make_pat(OA, "mmit_alpha", "events:write tickets:read alerts:read", "alpha")
        tk_a_ro = make_pat(OA, "mmit_alpha_ro", "alerts:read", "alpha-ro")
        tk_b = make_pat(OB, "mmit_beta", "events:write", "beta")
        tk_c = make_pat(OC, "mmit_gamma", "events:write", "gamma")

        wh_a, sec_a = IW.create_secret(OA, "Splunk Alpha", "splunk", "padm")
        wh_b, sec_b = IW.create_secret(OB, "Zabbix Beta", "zabbix", "padm")

        # 1. Secret stored encrypted at rest, never plaintext
        row_a = ten.q_raw("SELECT * FROM inbound_webhooks WHERE id=?", (wh_a,))[0]
        assert row_a["secret_enc"] and sec_a not in row_a["secret_enc"]
        ok("inbound webhook secret is encrypted at rest (no plaintext in DB)")

        # 2. Valid HMAC -> alert creation
        ev_alert = {"source": "splunk", "event_type": "cpu_high", "title": "CPU > 95% on 192.0.2.10", "message": "Sustained 5m", "severity": "high", "action": "alert", "asset_id": AA, "dedupe_key": "splunk-cpu-1"}
        r, raw1, sig1 = signed_post(api, tk_a, sec_a, ev_alert, "evt-alert-0001")
        assert r.status_code == 201, (r.status_code, r.text)
        body = r.json()
        assert body["action"] == "alert" and body["alert_id"] and body["org_id"] == OA and body["asset_id"] == AA and body["webhook_id"] == wh_a
        assert r.headers.get("location") == "/api/v1/alerts" and r.headers.get("idempotent-replayed") == "false"
        assert sec_a not in r.text
        ok("valid HMAC inbound event creates a tenant-scoped alert (201)")

        # 3. Idempotent retry with same Idempotency-Key (both same sig and re-signed) returns cached 201, no duplicate
        n_before = ten.q_raw("SELECT COUNT(*) n FROM alerts WHERE org_id=?", (OA,))[0]["n"]
        r_rep, _, _ = signed_post(api, tk_a, sec_a, ev_alert, "evt-alert-0001", sig_override=sig1)
        assert r_rep.status_code == 201 and r_rep.headers.get("idempotent-replayed") == "true" and r_rep.json()["alert_id"] == body["alert_id"]
        r_rep2, _, _ = signed_post(api, tk_a, sec_a, ev_alert, "evt-alert-0001", t=int(time.time()) + 1)
        assert r_rep2.status_code == 201 and r_rep2.headers.get("idempotent-replayed") == "true"
        assert ten.q_raw("SELECT COUNT(*) n FROM alerts WHERE org_id=?", (OA,))[0]["n"] == n_before
        ok("idempotent retry replays cached 201 without creating a duplicate alert")

        # 4. Replayed signature with a DIFFERENT Idempotency-Key -> 401 signature_replayed
        r_play, _, _ = signed_post(api, tk_a, sec_a, ev_alert, "evt-alert-DIFFERENT", sig_override=sig1)
        assert r_play.status_code == 401 and r_play.json()["error"]["code"] == "signature_replayed", (r_play.status_code, r_play.text)
        ok("replayed signature with a different Idempotency-Key is rejected (401 signature_replayed)")

        # 5. Same Idempotency-Key with different payload -> 422 idempotency_key_reuse
        r_reuse, _, _ = signed_post(api, tk_a, sec_a, dict(ev_alert, title="Different title"), "evt-alert-0001")
        assert r_reuse.status_code == 422 and r_reuse.json()["error"]["code"] == "idempotency_key_reuse", (r_reuse.status_code, r_reuse.text)
        ok("reusing an Idempotency-Key with a different payload returns 422")

        # 6. Valid HMAC -> incident ticket creation
        ev_inc = {"source": "zabbix", "event_type": "host_down", "title": "Core server unreachable", "message": "No ping from 192.0.2.10", "severity": "critical", "action": "incident", "asset_id": AA}
        r_inc, _, _ = signed_post(api, tk_a, sec_a, ev_inc, "evt-inc-0001", extra_headers={"X-MMIT-Webhook-Id": str(wh_a)})
        assert r_inc.status_code == 201, (r_inc.status_code, r_inc.text)
        bi = r_inc.json()
        assert bi["action"] == "incident" and bi["ticket_id"] and bi["ticket_key"] and bi["org_id"] == OA
        assert r_inc.headers.get("location") == f"/api/v1/tickets/{bi['ticket_id']}"
        trow = ten.q_raw("SELECT * FROM tickets WHERE id=?", (bi["ticket_id"],))[0]
        assert trow["priority"] == "P1" and trow["org_id"] == OA and trow["asset_id"] == AA
        ok("valid HMAC inbound event with action=incident creates a P1 Incident ticket (201)")

        # 7. Missing / malformed / wrong HMAC signature -> 401
        r_miss, _, _ = signed_post(api, tk_a, sec_a, ev_alert, "evt-miss-0001", sig_override="__OMIT__")
        assert r_miss.status_code == 401 and r_miss.json()["error"]["code"] == "missing_signature"
        r_badfmt, _, _ = signed_post(api, tk_a, sec_a, ev_alert, "evt-fmt-0001", sig_override="v1=notvalid")
        assert r_badfmt.status_code == 401 and r_badfmt.json()["error"]["code"] == "invalid_signature"
        r_wrong, _, _ = signed_post(api, tk_a, "wrong-secret-value", ev_alert, "evt-wrong-0001")
        assert r_wrong.status_code == 401 and r_wrong.json()["error"]["code"] == "invalid_signature"
        raw_orig = json.dumps(ev_alert, separators=(",", ":")).encode("utf-8")
        sig_orig = IW.sign_body(sec_a, raw_orig)
        r_tamp, _, _ = signed_post(api, tk_a, sec_a, dict(ev_alert, title="Tampered!"), "evt-tamp-0001", sig_override=sig_orig)
        assert r_tamp.status_code == 401 and r_tamp.json()["error"]["code"] == "invalid_signature"
        ok("missing, malformed, wrong-secret, and tampered-body signatures are all rejected (401)")

        # 8. Stale & future timestamps outside 300s replay window -> 401 stale_timestamp
        r_old, _, _ = signed_post(api, tk_a, sec_a, ev_alert, "evt-old-0001", t=int(time.time()) - 400)
        assert r_old.status_code == 401 and r_old.json()["error"]["code"] == "stale_timestamp"
        r_fut, _, _ = signed_post(api, tk_a, sec_a, ev_alert, "evt-fut-0001", t=int(time.time()) + 400)
        assert r_fut.status_code == 401 and r_fut.json()["error"]["code"] == "stale_timestamp"
        ok("stale and far-future timestamps (>300s skew) are rejected (401 stale_timestamp)")

        # 9. Scope & auth checks
        r_noauth = api.post("/api/v1/events/inbound", json=ev_alert)
        assert r_noauth.status_code in (401, 403), (r_noauth.status_code, r_noauth.text)
        r_badtok = api.post("/api/v1/events/inbound", json=ev_alert, headers={"Authorization": "Bearer mmit_pat_invalid"})
        assert r_badtok.status_code == 401 and r_badtok.json()["error"]["code"] == "invalid_token"
        r_nosc, _, _ = signed_post(api, tk_a_ro, sec_a, ev_alert, "evt-nosc-0001")
        assert r_nosc.status_code == 403 and r_nosc.json()["error"]["code"] == "insufficient_scope"
        ok("missing token (401) and token without events:write scope (403) are rejected")

        # 10. Tenant isolation: cross-org secret, cross-org org_id, cross-org asset_id, unconfigured org
        r_xsec, _, _ = signed_post(api, tk_a, sec_b, ev_alert, "evt-xsec-0001")
        assert r_xsec.status_code == 401 and r_xsec.json()["error"]["code"] == "invalid_signature"
        r_xorg, _, _ = signed_post(api, tk_a, sec_a, dict(ev_alert, org_id=OB), "evt-xorg-0001")
        assert r_xorg.status_code == 403 and r_xorg.json()["error"]["code"] == "org_not_allowed"
        r_xast, _, _ = signed_post(api, tk_a, sec_a, dict(ev_alert, asset_id=AB), "evt-xast-0001")
        assert r_xast.status_code == 422 and r_xast.json()["error"]["code"] == "asset_not_found"
        r_nocfg, _, _ = signed_post(api, tk_c, sec_a, {"source": "prtg", "event_type": "ping", "title": "Ping loss"}, "evt-nocfg-0001")
        assert r_nocfg.status_code == 403 and r_nocfg.json()["error"]["code"] == "webhook_not_configured"
        ok("tenant isolation holds: cross-org secret (401), cross-org org_id (403), cross-org asset_id (422), unconfigured org (403)")

        # 11. Payload validation & missing Idempotency-Key
        r_noidem, _, _ = signed_post(api, tk_a, sec_a, ev_alert, None)
        assert r_noidem.status_code == 400 and r_noidem.json()["error"]["code"] == "idempotency_key_required"
        r_extra, _, _ = signed_post(api, tk_a, sec_a, dict(ev_alert, unexpected="nope"), "evt-extra-0001")
        assert r_extra.status_code == 422 and r_extra.json()["error"]["code"] == "validation_error"
        r_badgrp, _, _ = signed_post(api, tk_a, sec_a, dict(ev_inc, group_name="Admin"), "evt-badgrp-0001")
        assert r_badgrp.status_code == 422 and r_badgrp.json()["error"]["code"] == "invalid_group"
        r_badjson, _, _ = signed_post(api, tk_a, sec_a, b"not-json", "evt-badjson-0001")
        assert r_badjson.status_code == 400 and r_badjson.json()["error"]["code"] == "invalid_json"
        ok("payload validation rejects missing Idempotency-Key (400), extra fields (422), invalid group (422), invalid JSON (400)")

        # 12. Audit log records inbound webhook without ever leaking secret
        aud = ten.q_raw("SELECT action FROM audit WHERE action LIKE '%inbound webhook%'")
        assert len(aud) >= 2 and all(sec_a not in a["action"] and sec_b not in a["action"] for a in aud)
        ok("inbound webhook events are audited without leaking secrets")

        # 13. Admin UI (/orgs) creates, displays once, hides afterward, and disables inbound webhook secret
        r_new = adm.post("/orgs/inbound-webhooks/new", data={"name": "PRTG Alpha", "source": "prtg", "org_id": str(OA), "csrf_token": csrf(adm)}, follow_redirects=False)
        assert r_new.status_code == 303
        pg1 = adm.get("/orgs").text
        m = re.search(r'<code id="secret">([^<]+)</code>', pg1)
        assert m and len(m.group(1)) >= 20, "new inbound secret should flash once on /orgs"
        ui_sec = m.group(1)
        pg2 = adm.get("/orgs").text
        assert ui_sec not in pg2 and "PRTG Alpha" in pg2 and sec_a not in pg2
        ui_wh = ten.q_raw("SELECT id FROM inbound_webhooks WHERE name='PRTG Alpha'")[0]["id"]
        r_del = adm.post(f"/orgs/inbound-webhooks/{ui_wh}/delete", data={"csrf_token": csrf(adm)}, follow_redirects=False)
        assert r_del.status_code == 303
        r_dis, _, _ = signed_post(api, tk_a, ui_sec, ev_alert, "evt-dis-0001", extra_headers={"X-MMIT-Webhook-Id": str(ui_wh)})
        assert r_dis.status_code == 403 and r_dis.json()["error"]["code"] == "webhook_not_configured"
        ok("admin UI creates encrypted inbound secret (shown once, never again) and disables it")

        # 14. Maintenance-window timezone label fix
        wid = ex("INSERT INTO maint_windows(name,scope,asset_ids,start,end,recur,reason,who,ts,org_id,enabled) VALUES(?,?,?,?,?,?,?,?,?,?,1)",
                 ("Patch window", "devices", str(AA), "2026-12-20 02:00:00", "2026-12-20 04:00:00", "none", "Monthly patching", "padm", now(), OA))
        mp = adm.get("/monitoring/maintenance").text
        def_lbl = TZ.label(TZ.DEFAULT_TZ)
        assert f'Start <span class="muted">({def_lbl})</span>' in mp and f'End <span class="muted">({def_lbl})</span>' in mp, mp[:1200]
        assert f"Start ({def_lbl})" in mp and f"End ({def_lbl})" in mp and "/me/timezone" in mp
        ok("maintenance windows page labels Start/End table headers and form inputs with display timezone")

        ex("UPDATE users SET tz='America/New_York' WHERE username='padm'")
        TZ.forget()
        mp_ny = adm.get("/monitoring/maintenance").text
        ny_lbl = TZ.label("America/New_York")
        assert f"Start ({ny_lbl})" in mp_ny and f"End ({ny_lbl})" in mp_ny
        cid = ex("INSERT INTO changes(title,change_type,risk,status,start,end,org_id,maint_window_id) VALUES(?,?,?,?,?,?,?,?)",
                 ("Patching change", "Normal", "Low", "Approved", "2026-12-20 02:00", "2026-12-20 04:00", OA, wid))
        cp = adm.get(f"/changes/{cid}").text
        assert f"({ny_lbl})" in cp and f"Maintenance window #{wid}" in cp
        aj = adm.get("/api/monitoring/maintenance").json()
        assert aj.get("timezone") == TZ.server_tz_name() and any(w["id"] == wid for w in aj["windows"])
        ok("maintenance-window timezone label tracks user display zone on /monitoring/maintenance and /changes/{id}, and JSON API reports server timezone")

    print(f"ALL PASS ({N})")
finally:
    shutil.rmtree(D, ignore_errors=True)
