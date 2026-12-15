import os, sys, tempfile
"""Network STIG N-01: STIG thresholds and fix advice (two NTP servers, FortiGate lockout duration, IOS exec-timeout 5, PAN password length 15, DoD/DoW banner titles)."""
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
def ok(m): print("PASS", m)
H.SLEEP = lambda s: None
OKR = lambda body="": f'<response status="success"><result>{body}</result></response>'
from app import agentless, scanner
scanner.CONFIG_FETCH = lambda a: None      # verify step: no device config in this test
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
from app.compliance.evaluate import evaluate_vendor_config
from app import scanner

def res(vendor, cfg): return {r.id: r.result for r in evaluate_vendor_config(vendor, cfg)}

# ---------------- checks: STIG thresholds ----------------
PAN = open(os.path.join(ROOT, "tests", "fixtures", "compliance", "pan_compliant.xml")).read()
assert res("paloalto", PAN)["PAN-06"] == "MATCH"
one = re.sub(r"<secondary-ntp-server>.*?</secondary-ntp-server>", "", PAN, flags=re.S)
assert res("paloalto", one)["PAN-06"] != "MATCH", res("paloalto", one)["PAN-06"]
blank = PAN.replace("<secondary-ntp-server><ntp-server-address>10.0.0.11</ntp-server-address>", "<secondary-ntp-server><ntp-server-address></ntp-server-address>")
assert blank != PAN and res("paloalto", blank)["PAN-06"] != "MATCH"
ok("PAN-06: primary and secondary NTP servers required; one server or a blank secondary is a finding")

assert res("paloalto", PAN)["PAN-11"] == "MATCH"
for n, want in (("12", False), ("14", False), ("15", True), ("16", True)):
    x = PAN.replace("<minimum-length>15</minimum-length>", f"<minimum-length>{n}</minimum-length>")
    assert (res("paloalto", x)["PAN-11"] == "MATCH") == want, (n, res("paloalto", x)["PAN-11"])
ok("PAN-11: minimum password length 15 (STIG value); 12 and 14 fail")

def fgt(threshold="3", duration="900", extra=""):
    d = f"    set admin-lockout-duration {duration}\n" if duration is not None else ""
    return ("config system global\n    set hostname X\n    set admintimeout 10\n" + (f"    set admin-lockout-threshold {threshold}\n" if threshold is not None else "") + d + extra + "end\n"
            "config system interface\n    edit port1\n        set allowaccess ping https ssh\n    next\nend\nconfig system dns\n    set primary 10.0.0.1\nend\n")
assert res("fortinet", fgt())["FGT-08"] == "MATCH"
assert res("fortinet", fgt(duration="1800"))["FGT-08"] == "MATCH"
for kw in (dict(duration=None), dict(duration="60"), dict(duration="899"), dict(threshold="5"), dict(threshold=None)):
    assert res("fortinet", fgt(**kw))["FGT-08"] != "MATCH", kw
ok("FGT-08: threshold <= 3 and lockout duration >= 900 s both required (default duration 60 fails)")

def ios(lines):
    return "hostname R1\n!\nline con 0\n" + lines + "!\nline vty 0 4\n" + lines + "!\nend\n"
for good in (" exec-timeout 5 0\n", " exec-timeout 4 30\n", " exec-timeout 1\n", " exec-timeout 0 30\n"):
    assert res("cisco", ios(good))["IOS-04"] == "MATCH", good
for bad in (" exec-timeout 6 0\n", " exec-timeout 10 0\n", " exec-timeout 0 0\n", " exec-timeout 15 0\n"):
    assert res("cisco", ios(bad))["IOS-04"] != "MATCH", bad
ok("IOS-04: exec timeout 5 minutes or less (STIG NDM value); 6 and 10 fail, 0 0 (never) fails, 0 30 passes")

for vendor, rid in (("paloalto", "PAN-03"), ("fortinet", "FGT-02"), ("cisco", "IOS-03"), ("vyos", "VYOS-02"), ("mikrotik", "ROS-13"), ("f5", "F5-01"), ("f5", "F5-02")):
    rules = scanner.NET_RULES[vendor]
    rx = [r[5] for r in rules if r[0] == rid][0]
    assert re.search(rx, "must display the Standard Mandatory DoD Notice and Consent Banner", re.I), (vendor, rid)
    assert re.search(rx, "must display the Standard Mandatory DoW Notice and Consent Banner", re.I), (vendor, rid)
    assert not re.search(rx, "must display the Standard Mandatory DoX Notice", re.I)
ok("banner title fallback matches both the DoD and the DoW wording for every vendor")

# ---------------- fixes ----------------
fw = asset("fw-n01", "192.0.2.3", "PA-440")
agentless.save(fw, "paloalto", "api", "192.0.2.3", 443, {"api_key": "RO"}, False)
agentless.save(fw, "paloalto", "api_write", "192.0.2.3", 443, {"api_key": "RW"}, False)
dev = Dev()
H._transport = httpx.MockTransport(dev.h)
P1 = "/config/devices/entry[@name='localhost.localdomain']/deviceconfig/system/ntp-servers/primary-ntp-server/ntp-server-address"
P2 = "/config/devices/entry[@name='localhost.localdomain']/deviceconfig/system/ntp-servers/secondary-ntp-server/ntp-server-address"
for params in (None, {"ntp": "ntp1.example"}, {"ntp": "ntp1.example, ntp1.example"}, {"ntp": ""}, {"ntp": "a.example, b.example, c.example"}):
    rid = H.run(fw, ["pan-ntp"], "tester", params); r = q("SELECT * FROM harden_runs WHERE id=?", (rid,), one=True)
    assert r["status"] == "Refused" and "two different NTP servers" in r["log"] and not dev.cand and dev.locks == {"config": [], "commit": []}, (params, r["log"])
ok("PAN NTP fix: refused unless exactly two different servers are given; nothing written, locks released")
rid = H.run(fw, ["pan-ntp"], "tester", {"ntp": "ntp1.example, ntp2.example"}); r = q("SELECT * FROM harden_runs WHERE id=?", (rid,), one=True)
assert r["status"].startswith("Applied") and dev.run[P1] == "ntp1.example" and dev.run[P2] == "ntp2.example", (r["log"], dev.run)
assert "time.nist.gov" not in json.dumps(dev.run)
ok("PAN NTP fix: 'primary, secondary' in one field sets both servers; no public default server is written")
H.run(fw, None, "tester", revert_of=rid)
assert P1 not in dev.run and P2 not in dev.run, dev.run
ok("PAN NTP fix: revert removes both servers that did not exist before")
rid = H.run(fw, ["pan-ntp"], "tester", {"ntp": "ntp1.example", "ntp2": "ntp2.example"}); r = q("SELECT * FROM harden_runs WHERE id=?", (rid,), one=True)
assert r["status"].startswith("Applied") and dev.run[P1] == "ntp1.example" and dev.run[P2] == "ntp2.example", r["log"]
ok("PAN NTP fix: separate second-server field works too")

fg = asset("fgt-n01", "192.0.2.2", "FortiGate", "Fortinet")
FG = {"admin-lockout-threshold": 5, "admin-lockout-duration": 60}; PUTS = []
def fh(req):
    if req.method == "GET": f = req.url.params.get("format"); return httpx.Response(200, json={"results": {f: FG[f]}})
    body = json.loads(req.content); PUTS.append(body); FG.update(body); return httpx.Response(200, json={"status": "success"})
H._transport = httpx.MockTransport(fh)
agentless.save(fg, "fortinet", "api_write", "192.0.2.2", 443, {"api_key": "FRW"}, False)
rid = H.run(fg, ["fgt-admin-lockout"], "tester"); r = q("SELECT * FROM harden_runs WHERE id=?", (rid,), one=True)
assert r["status"].startswith("Applied") and FG == {"admin-lockout-threshold": 3, "admin-lockout-duration": 900}, (r["log"], FG)
H.run(fg, None, "tester", revert_of=rid)
assert FG == {"admin-lockout-threshold": 5, "admin-lockout-duration": 60}, FG
ok("FortiGate lockout fix: sets threshold 3 and duration 900 s, revert restores both prior values")
print("ALL NETWORK STIG N01 PASS")
