"""Hardening push engine against a simulated PAN-OS / Panorama / FortiGate API (no network): standalone, Panorama-managed push, refusals, exact revert."""
import os, sys, tempfile
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..")); sys.path.insert(0, ROOT)
os.environ["ITOPS_DB"] = os.path.join(tempfile.mkdtemp(prefix="mmit-harden-"), "itops.db")
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
from app.db import conn, SCHEMA, init2, init3, init4, ex, q, hashpw, now
with conn() as c: c.executescript(SCHEMA)
init2(); init3(); init4()
with conn() as c:
    if "vrf" not in {r[1] for r in c.execute("PRAGMA table_info(subnets)")}: c.execute("ALTER TABLE subnets ADD COLUMN vrf TEXT DEFAULT 'global'")
ex("INSERT OR REPLACE INTO settings(k,v) VALUES('seed2_done','1')")
ex("INSERT INTO users(username,pw_hash,name,email,groups) VALUES(?,?,?,?,?)", ("admin", hashpw("AdminPass1234!"), "A", "a@e", "Admin"))
from app.agents import init5; init5()
from app.reportview import init6; init6()
from app.agentless import init7; init7()
from app.content import init8; init8()
from app.scanner import init9; init9()
from app.p3db import init10, ensure_ticket_cols; init10(); ensure_ticket_cols()
from app.forms import init11; init11()
from app.remed import init12; init12()
import app.main  # break netcfg↔main↔cfgcopy cycle during init13
from app.p4 import init13; init13()
from app.p4 import tenancy as ten, licenses as lic
ten.migrate(); lic.migrate(); lic.migrate()
import json, re, httpx
import httpx, json, re, urllib.parse, xml.etree.ElementTree as ET
from app.p4 import harden as H
from app import agentless
def ok(m): print("PASS", m)
H.SLEEP = lambda s: None
OKR = lambda body="": f'<response status="success"><result>{body}</result></response>'
class Dev:
    """Tiny PAN-OS XML API: candidate/running dicts keyed by xpath, locks, partial commit by admin, jobs, optional Panorama role."""
    def __init__(self, admin="auto", model="PA-440", version="11.1.6", panorama=None, devices=None, sync="In Sync"):
        self.admin, self.model, self.version = admin, model, version
        self.cand, self.run = {}, {}; self.locks = {"config": [], "commit": []}; self.jobs = {}; self.calls = []
        self.panorama = panorama; self.devices = devices or {}; self.sync = sync; self.pushed = []; self.foreign_pending = False; self.need_vsys = False
    def h(self, req):
        p = dict(urllib.parse.parse_qsl(req.content.decode())) if req.method == "POST" else dict(req.url.params)
        assert req.headers.get("X-PAN-KEY"), "key header"
        self.calls.append(p); t = p.get("type"); cmd = p.get("cmd", "")
        if t == "op":
            if "<system><info>" in cmd: return httpx.Response(200, text=OKR(f"<system><serial>S-{self.model}</serial><model>{self.model}</model><sw-version>{self.version}</sw-version></system>"))
            if "panorama-status" in cmd: return httpx.Response(200, text=OKR(f"Panorama Server 1 : {self.panorama}\n Connected : yes" if self.panorama else ""))
            if self.need_vsys and "lock" in cmd and not (("<vsys>vsys1</vsys>" in cmd) if cmd.startswith("<show>") else (p.get("vsys") == "vsys1" and "<vsys>" not in cmd)): return httpx.Response(200, text='<response status="error"><msg><line>Failed to list config locks. vsys not provided</line></msg></response>')
            if "<show><config-locks>" in cmd: return httpx.Response(200, text=OKR("<config-locks>" + "".join(f'<entry name="{n}"><comment>x</comment></entry>' for n in self.locks["config"]) + "</config-locks>"))
            if "<show><commit-locks>" in cmd: return httpx.Response(200, text=OKR("<commit-locks>" + "".join(f'<entry name="{n}"/>' for n in self.locks["commit"]) + "</commit-locks>"))
            m = re.match(r"<request><(config|commit)-lock><(add|remove)>", cmd)
            if m:
                k, act = m.groups()
                if act == "add": self.locks[k].append(self.admin)
                else: self.locks[k] = [n for n in self.locks[k] if n != self.admin]
                return httpx.Response(200, text=OKR("ok"))
            if "change-summary" in cmd:
                mine = self.foreign_pending or any(self.cand.get(k) != self.run.get(k) for k in set(self.cand) | set(self.run))
                return httpx.Response(200, text=OKR("<summary><entry>x</entry></summary>" if mine else "<summary/>"))
            if "<show><jobs>" in cmd:
                jid = re.search(r"<id>(\d+)</id>", cmd).group(1)
                return httpx.Response(200, text=OKR(f"<job><id>{jid}</id><type>{self.jobs[jid]}</type><status>FIN</status><result>OK</result><details><line>done</line></details></job>"))
            if "<show><devices><connected>" in cmd:
                return httpx.Response(200, text=OKR("<devices>" + "".join(f"<entry name='{s}'><serial>{s}</serial><connected>yes</connected><sw-version>{v}</sw-version><template-status>{self.sync}</template-status></entry>" for s, v in self.devices.items()) + "</devices>"))
            if "<show><templates>" in cmd:
                return httpx.Response(200, text=OKR("<templates><entry name='T-DEV'><template-stack>no</template-stack></entry><entry name='TS1'><template-stack>yes</template-stack><devices>" + "".join(f"<entry name='{s}'><serial>{s}</serial><template-status>{self.sync}</template-status></entry>" for s in self.devices) + "</devices></entry></templates>"))
            return httpx.Response(200, text='<response status="error"><msg>unknown op</msg></response>')
        if t == "config":
            xp, act = p["xpath"], p["action"]
            if act == "get":
                if xp.endswith("/template-stack"):
                    return httpx.Response(200, text=OKR("<template-stack><entry name='TS1'><templates><member>T-DEV</member><member>T-NET</member></templates><devices>" + "".join(f"<entry name='{s}'/>" for s in self.devices) + "</devices></entry></template-stack>"))
                leaf = xp.rsplit("/", 1)[1]
                return httpx.Response(200, text=OKR(f"<{leaf}>{self.cand[xp]}</{leaf}>" if xp in self.cand else ""))
            if act == "set":
                e = ET.fromstring(p["element"]); self.cand[f"{xp}/{e.tag}"] = e.text; return httpx.Response(200, text=OKR())
            if act == "edit":
                e = ET.fromstring(p["element"]); self.cand[xp] = e.text; return httpx.Response(200, text=OKR())
            if act == "delete": self.cand.pop(xp, None); return httpx.Response(200, text=OKR())
        if t == "commit":
            assert self.admin in self.locks["commit"], "commit without our commit lock"
            jid = str(len(self.jobs) + 1)
            if p.get("action") == "all":
                self.jobs[jid] = "CommitAll"; self.pushed.append((cmd, dict(self.run)))
            else:
                assert f"<member>{self.admin}</member>" in cmd, "partial commit must name this admin"
                self.jobs[jid] = "Commit"; self.run = dict(self.cand)
            return httpx.Response(200, text=OKR(f"<job>{jid}</job>"))
        return httpx.Response(400)
# ---- assets / creds
def asset(name, ip, model, vendor="Palo Alto Networks"):
    return ex("INSERT INTO assets(name,ip,type,vendor,model) VALUES(?,?,?,?,?)", (name, ip, "Firewall", vendor, model))
fw = asset("fw-standalone", "192.0.2.3", "PA-440")
agentless.save(fw, "paloalto", "api", "192.0.2.3", 443, {"api_key": "RO"}, False)
dev = Dev(admin="auto"); dev.need_vsys = True; H._transport = httpx.MockTransport(dev.h)
from app import scanner
scanner.CONFIG_FETCH = lambda a: None      # verify step: no device config in this test (recheck tolerates)
rid = H.run(fw, ["pan-idle-timeout"], "tester")
r = q("SELECT * FROM harden_runs WHERE id=?", (rid,), one=True)
assert r["status"] == "Refused" and "write API credential" in r["log"] and not dev.cand, r["log"]
ok("no api_write credential -> refused before any change (read-only key never writes)")
agentless.save(fw, "paloalto", "api_write", "192.0.2.3", 443, {"api_key": "RW"}, False)
dev.locks["config"].append("other-admin")
rid = H.run(fw, ["pan-idle-timeout"], "tester"); r = q("SELECT * FROM harden_runs WHERE id=?", (rid,), one=True)
assert r["status"] == "Refused" and "locked by another session" in r["log"] and not dev.cand and dev.locks["config"] == ["other-admin"], r["log"]
dev.locks["config"] = []
ok("foreign config lock -> refused, nothing written, their lock untouched")
dev.foreign_pending = True
rid = H.run(fw, ["pan-idle-timeout"], "tester"); r = q("SELECT * FROM harden_runs WHERE id=?", (rid,), one=True)
assert r["status"] == "Refused" and "uncommitted changes" in r["log"] and not dev.cand and dev.locks == {"config": [], "commit": []}, (r["log"], dev.locks)
dev.foreign_pending = False
ok("this admin already has uncommitted changes -> refused; locks released")
XP = "/config/devices/entry[@name='localhost.localdomain']/deviceconfig/setting/management/idle-timeout"
dev.cand[XP] = dev.run[XP] = "60"
rid = H.run(fw, ["pan-idle-timeout", "pan-password-complexity"], "tester"); r = q("SELECT * FROM harden_runs WHERE id=?", (rid,), one=True)
assert r["status"].startswith("Applied") and r["mode"] == "standalone" and r["target_asset_id"] == fw, r["log"]
assert dev.run[XP] == "10" and dev.run["/config/mgt-config/password-complexity/minimum-length"] == "15" and dev.locks == {"config": [], "commit": []}
assert all(c.get("action") != "all" for c in dev.calls if c.get("type") == "commit")
snap = json.loads(r["snapshot"]); assert [s for s in snap if s["leaf"] == "idle-timeout"][0]["prev"] == "60"
ok("standalone PAN-OS: set on the firewall, partial commit by this admin, locks released, prior values snapshotted")
ncommit = sum(1 for c in dev.calls if c.get("type") == "commit")
rid_n = H.run(fw, ["pan-idle-timeout"], "tester"); rn = q("SELECT * FROM harden_runs WHERE id=?", (rid_n,), one=True)
assert "already compliant" in rn["log"] and sum(1 for c in dev.calls if c.get("type") == "commit") == ncommit and dev.locks == {"config": [], "commit": []}, rn["log"]
ok("PAN-OS: already-compliant fix -> no write, no commit, locks released")
rid2 = H.run(fw, None, "tester", revert_of=rid); r2 = q("SELECT * FROM harden_runs WHERE id=?", (rid2,), one=True)
assert r2["status"] == "Reverted", r2["log"]
assert dev.run[XP] == "60" and not any(k.startswith("/config/mgt-config/password-complexity") for k in dev.run), dev.run
rid3 = H.run(fw, None, "tester", revert_of=rid); assert q("SELECT status FROM harden_runs WHERE id=?", (rid3,), one=True)["status"] == "Refused"
ok("revert restores the exact prior value and deletes leaves that did not exist; a second revert is refused")
# ---- Panorama-managed
pano_a = ex("INSERT INTO assets(name,ip,type,vendor,model) VALUES('pano','192.0.2.80','Network','Palo Alto Networks','Panorama')")
mfw = asset("fw-managed", "192.0.2.142", "PA-VM")
agentless.save(mfw, "paloalto", "api", "192.0.2.142", 443, {"api_key": "RO2"}, False)
agentless.save(pano_a, "paloalto", "api_write", "192.0.2.80", 443, {"api_key": "RW2"}, False)
fwdev = Dev(model="PA-VM", version="11.1.13-h17", panorama="192.0.2.80")
pano = Dev(admin="pano-auto", model="Panorama", version="11.1.13-h17", devices={"S-PA-VM": "11.1.13-h17"})
def route(req): return (pano if req.url.host == "192.0.2.80" else fwdev).h(req)
H._transport = httpx.MockTransport(route)
rid = H.run(mfw, ["pan-login-banner"], "tester", {"banner": "Lab <authorized> & monitored"}); r = q("SELECT * FROM harden_runs WHERE id=?", (rid,), one=True)
TXP = "/config/devices/entry[@name='localhost.localdomain']/template/entry[@name='T-DEV']/config/devices/entry[@name='localhost.localdomain']/deviceconfig/system/login-banner"
assert r["status"].startswith("Applied") and r["mode"] == "managed" and r["target_asset_id"] == pano_a, r["log"]
assert pano.run[TXP] == "Lab <authorized> & monitored" and not fwdev.cand and all(c.get("type") != "config" or c["action"] == "get" for c in fwdev.calls)
assert len(pano.pushed) == 1 and "<template-stack><name>TS1</name>" in pano.pushed[0][0] and "<member>S-PA-VM</member>" in pano.pushed[0][0]
ok("Panorama-managed: written to the stack's top template on Panorama, partial commit, pushed to this firewall only; firewall never written")
H.run(mfw, None, "tester", revert_of=rid)
assert TXP not in pano.run and len(pano.pushed) == 2; ok("managed revert removes the template value and pushes again")
pano.version = "11.1.6"
rid = H.run(mfw, ["pan-login-banner"], "tester"); r = q("SELECT * FROM harden_runs WHERE id=?", (rid,), one=True)
assert r["status"] == "Refused" and "older than the firewall" in r["log"] and len(pano.pushed) == 2, r["log"]
pano.version = "11.1.13-h17"; pano.sync = "Out of Sync"
rid = H.run(mfw, ["pan-login-banner"], "tester"); r = q("SELECT * FROM harden_runs WHERE id=?", (rid,), one=True)
assert r["status"] == "Refused" and "Out of Sync" in r["log"] and TXP not in pano.cand, r["log"]
ok("managed: refuses when Panorama is older than the firewall or the template is out of sync")
# ---- FortiGate
fg = asset("fgt", "192.0.2.2", "FortiGate", "Fortinet")
FG = {"admintimeout": 60, "admin-lockout-threshold": 5}; PUTS = []
def fh(req):
    if req.method == "GET": f = req.url.params.get("format"); return httpx.Response(200, json={"results": {f: FG[f]}})
    body = json.loads(req.content); PUTS.append(body); FG.update(body); return httpx.Response(200, json={"status": "success"})
H._transport = httpx.MockTransport(fh)
agentless.save(fg, "fortinet", "api_write", "192.0.2.2", 443, {"api_key": "FRW"}, False)
rid = H.run(fg, ["fgt-admintimeout"], "tester"); r = q("SELECT * FROM harden_runs WHERE id=?", (rid,), one=True)
assert r["status"].startswith("Applied") and FG["admintimeout"] == 10, r["log"]
H.run(fg, None, "tester", revert_of=rid); assert FG["admintimeout"] == 60 and PUTS == [{"admintimeout": 10}, {"admintimeout": 60}]
ok("FortiGate: single system/global field set and restored exactly")
PUTS.clear(); FG["admintimeout"] = 10
rid = H.run(fg, ["fgt-admintimeout"], "tester"); r = q("SELECT * FROM harden_runs WHERE id=?", (rid,), one=True)
assert r["status"].startswith("Applied") and PUTS == [] and "no change" in r["log"], r["log"]
H.run(fg, None, "tester", revert_of=rid); assert PUTS == [] and FG["admintimeout"] == 10
FG["admintimeout"] = 60
ok("FortiGate: value already compliant -> no write; revert also writes nothing")
H._transport = httpx.MockTransport(lambda req: httpx.Response(403, json={"status": "error"}) if req.method == "GET" else (_ for _ in ()).throw(AssertionError("PUT after 403")))
rid = H.run(fg, ["fgt-admintimeout"], "tester"); r = q("SELECT * FROM harden_runs WHERE id=?", (rid,), one=True)
assert r["status"] == "Refused" and "trusted hosts" in r["log"], r["log"]
ok("FortiGate 403 (API user trusted hosts / profile) -> refused with a clear reason, nothing written")
# write key is never used for scans; Test on an api_write credential is a read-only identity call
seen = []
scanner.CONFIG_FETCH = None
import app.scanner as S
real = S.httpx.get
S.httpx.get = lambda *a, **k: (seen.append(k.get("headers", {}).get("X-PAN-KEY")), httpx.Response(200, text='<response status="error"/>'))[1]
wo = asset("fw-writeonly", "192.0.2.9", "PA-440"); agentless.save(wo, "paloalto", "api_write", "192.0.2.9", 443, {"api_key": "RWONLY"}, False)
class _J:
    def log(self, m): pass
try: S.fetch_config(_J(), dict(q("SELECT * FROM assets WHERE id=?", (wo,), one=True)), "paloalto")
except Exception: pass
S.httpx.get = real
assert "RWONLY" not in seen, seen
ok("compliance config fetch never uses the api_write key")
print("ALL HARDEN PASS")
