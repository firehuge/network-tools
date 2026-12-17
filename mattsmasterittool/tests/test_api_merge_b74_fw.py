"""Read API for the B-74 finding-to-control map, the Expiring soon list and the config change checks.
Script style, own temp DB, documentation addresses only. Checks scope refusal, customer boundary, field hiding and metadata only."""
import os, sys, tempfile, hashlib, time
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, now
from app.p4 import apiq, apispec as S
from app.compliance import cstatus
def ok(m): print("PASS", m)
def H(t): return {"Authorization": "Bearer " + t}
NEW = {"/api/v1/certs/expiring": "certs:read", "/api/v1/configs/changes": "configs:read", "/api/v1/compliance/finding-controls": "compliance:read"}

with TestClient(app) as api:
    for p, sc in NEW.items():
        assert S.PUBLIC[("GET", p)]["scope"] == sc, p
    ok("the three new reads are documented with certs:read, configs:read and compliance:read")
    orgs = {}
    for t in ("a", "b"):
        o = orgs[t] = ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Org " + t.upper(), None, now()))
        aid = ex("INSERT INTO assets(name,type,vendor,ip,status,org_id,owner_group) VALUES(?,?,?,?,?,?,?)", (t + "-fw", "Firewall", "x", "192.0.2.1", "up", o, "Network"))
        ex("INSERT INTO certs(name,host,port,subject,issuer,not_after,org_id,asset_id,key_pem,pem,demo) VALUES(?,?,?,?,?,?,?,?,?,?,0)",
           (t + "-cert", "192.0.2.2", 443, "CN=" + t, "CN=CA", "2026-12-20", o, aid, "KEYPEM-" + t, "PEM-" + t))
        v1 = ex("INSERT INTO cfg_versions(asset_id,ts,sha,size,body,source) VALUES(?,?,?,?,?,?)", (aid, now(), "a", 1, "hostname x\n", "t"))
        v2 = ex("INSERT INTO cfg_versions(asset_id,ts,sha,size,body,source) VALUES(?,?,?,?,?,?)", (aid, now(), "b", 1, "hostname y\n", "t"))
        ex("INSERT INTO cfg_change_checks(asset_id,org_id,version_id,prev_id,ts,status,decided_by,note) VALUES(?,?,?,?,?,?,?,?)", (aid, o, v2, v1, now(), "Unapproved", "decider-" + t, "note-" + t))
        fid = ex("INSERT INTO findings(asset_id,source,ref,title,severity,status,ts) VALUES(?,?,?,?,?,?,?)", (aid, "stig", "V-12345", "t", "high", "Open", now()))
        cstatus.sync_auto([fid])
        cid = "mmit_" + t
        ex("INSERT INTO api_clients(org_id,name,client_id,secret_hash,scopes,created_by,ts) VALUES(?,?,?,?,?,?,?)", (o, t, cid, hashpw("s"), "x", "p", now()))
        for tag, scopes in (("all", "certs:read configs:read compliance:read"), ("pii", "certs:read configs:read compliance:read pii:read"),
                            ("none", "assets:read")):
            tok = apiq.PAT_PREFIX + hashlib.sha256((t + tag).encode()).hexdigest()[:40]
            ex("INSERT INTO api_tokens(token_hash,client_id,org_id,scopes,exp,kind,name,created,revoked) VALUES(?,?,?,?,?,'pat',?,?,0)",
               (apiq._hash(tok), cid, o, scopes, time.time() + 3600, "t", now()))
            orgs[(t, tag)] = tok

    for p in NEW:
        r = api.get(p, headers=H(orgs[("a", "none")]))
        assert r.status_code == 403 and NEW[p] in r.text, (p, r.status_code, r.text[:200])
    ok("each new read refuses a key without its scope")

    for t in ("a", "b"):
        other = "b" if t == "a" else "a"
        for p in NEW:
            r = api.get(p, headers=H(orgs[(t, "all")])); assert r.status_code == 200, (p, r.text[:300])
            items = r.json()["items"]; assert items, (t, p)
            assert {i["org_id"] for i in items} == {orgs[t]}, (t, p, items)
            body = r.text
            assert other + "-" not in body and "KEYPEM" not in body and "PEM-" not in body and "hostname" not in body, (t, p, body[:300])
        fc = api.get("/api/v1/compliance/finding-controls", headers=H(orgs[(t, "all")])).json()["items"]
        assert all("owner" not in i for i in fc) and {i["control_id"] for i in fc} >= {"V-12345"}, fc
        fp = api.get("/api/v1/compliance/finding-controls", headers=H(orgs[(t, "pii")])).json()["items"]
        assert {i["owner"] for i in fp} == {"group:Network"}, fp
        cc = api.get("/api/v1/configs/changes", headers=H(orgs[(t, "all")])).json()["items"]
        assert cc[0]["status"] == "Unapproved" and "note" not in cc[0] and "decided_by" not in cc[0], cc
        cp = api.get("/api/v1/configs/changes", headers=H(orgs[(t, "pii")])).json()["items"]
        assert cp[0]["note"] == "note-" + t and cp[0]["decided_by"] == "decider-" + t, cp
        ex_ = api.get("/api/v1/certs/expiring", headers=H(orgs[(t, "all")])).json()["items"]
        assert ex_[0]["name"] == t + "-cert" and ex_[0]["status"] == "critical" and ex_[0]["id"], ex_
    ok("each new read stays inside the key's customer and returns metadata only")
    ok("owner, note and decided_by are hidden unless the key has pii:read")
    assert api.get("/api/v1/configs/changes?status=Bogus", headers=H(orgs[("a", "all")])).status_code == 400
    assert len(api.get("/api/v1/configs/changes?status=Authorized", headers=H(orgs[("a", "all")])).json()["items"]) == 0
    ok("config change checks filter by status and reject an unknown status")
print("API MERGE B74 FW ALL OK")
