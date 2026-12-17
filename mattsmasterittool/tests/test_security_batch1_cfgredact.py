"""Security batch 1, CR-01: device config backups are redacted on view, download, diff and export by default; raw text is administrator-only and audited.
Script style (own temp DB), no network."""
import os, sys, tempfile, re, threading
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, now
from app.p4.cfgredact import redact
def ok(m): print("PASS", m)
PW = "Pw-12345678!x"

# ---- vendor-aware patterns (documentation addresses only)
SAMPLES = {
 "cisco": ("enable secret 9 $9$abcDEF123$longhashvalue\nenable password 7 0822455D0A16\nusername admin privilege 15 secret 5 $1$salt$hashvalue\nusername bob password 0 hunter2\n"
           "snmp-server community s3cr3tRW RW 10\nsnmp-server user u1 g1 v3 auth sha AUTHPASS priv aes 128 PRIVPASS\ntacacs-server host 198.51.100.5 key 7 0A1B2C3D\nradius-server key MyRadiusKey\n"
           " key-string 7 112233AABB\ncrypto isakmp key MYPSK address 198.51.100.7\nntp authentication-key 1 md5 NTPKEY\nservice password-encryption\nhostname r1\n",
           ["$9$abc", "0822455D0A16", "$1$salt", "hunter2", "s3cr3tRW", "AUTHPASS", "PRIVPASS", "0A1B2C3D", "MyRadiusKey", "112233AABB", "MYPSK", "NTPKEY"], ["service password-encryption", "hostname r1", "snmp-server community <redacted:"]),
 "juniper": ('set system login user x authentication encrypted-password "$6$abc$def"\nset snmp community pubcomm authorization read-only\nset security ike policy p pre-shared-key ascii-text "$9$QWERTY"\n'
             'snmp {\n    community mycomm {\n        authorization read-only;\n    }\n    trap-group tg { version v2; }\n}\npolicy-options {\n    community BGPTAG members 65000:1;\n}\n',
             ["$6$abc", "pubcomm", "$9$QWERTY", "mycomm"], ["community BGPTAG members 65000:1;", "trap-group tg", "authorization read-only"]),
 "fortinet": ('config system snmp community\n    edit 1\n        set name "FortiCommunity"\n        set status enable\n    next\nend\nconfig system admin\n    edit "admin"\n        set password ENC SH2abcdefg==\n    next\nend\n'
              'config vpn ipsec phase1-interface\n  edit "t1"\n    set psksecret ENC abcdEFGH\n    set authmethod psk\n  next\nend\nconfig system global\n    set admin-lockout-threshold 3\nend\n',
              ["FortiCommunity", "SH2abcdefg", "abcdEFGH"], ["set admin-lockout-threshold 3", "set authmethod psk", "set status enable", "set password ENC <redacted:"]),
 "paloalto": ("<phash>$5$aaa$bbb</phash>\n<community-string>comm1</community-string>\n<pre-shared-key>PANPSK</pre-shared-key>\nset mgt-config users admin phash $1$xyz$abcdef\n<hostname>fw1</hostname>\n",
              ["$5$aaa", "comm1", "PANPSK", "$1$xyz"], ["<hostname>fw1</hostname>"]),
 "mikrotik": ("/snmp community\nadd name=roComm addresses=0.0.0.0/0\n/user\nadd name=admin password=Passw0rd group=full\n/ip service\nset ssh port=22\n", ["roComm", "Passw0rd"], ["add name=admin", "set ssh port=22"]),
 "pfsense": ("<bcrypt-hash>$2y$10$abcdefghij</bcrypt-hash>\n<rocommunity>pfcomm</rocommunity>\n<hostname>pf</hostname>\n", ["$2y$10", "pfcomm"], ["<hostname>pf</hostname>"]),
 "f5": ('auth user x { encrypted-password "$6$f5$hash" }\nsys snmp { communities { c1 { community-name f5comm } } }\nltm node 198.51.100.8 { }\n', ["$6$f5", "f5comm"], ["ltm node 198.51.100.8 { }"]),
 "pem": ("-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\ninterface Gi1\n", ["MIIEowIBAAKCAQEA"], ["interface Gi1", "BEGIN RSA PRIVATE KEY"]),
}
for vendor, (text, bad, keep) in SAMPLES.items():
    out = redact(text, vendor)
    assert not [b for b in bad if b in out], (vendor, [b for b in bad if b in out], out)
    assert all(k in out for k in keep), (vendor, [k for k in keep if k not in out], out)
    assert redact(out, vendor) == out; assert len(out.splitlines()) == len(text.splitlines()) or vendor == "pem"
ok("redaction covers Cisco, Junos, FortiGate, PAN, RouterOS, pfSense, F5 and PEM keys; structure and non-secret lines survive; idempotent")
# ---- wpa_supplicant / hostapd: wpa_passphrase=, wpa_psk=, psk= (quoted and unquoted), through cfgredact and the on-screen redact_config
from app.compliance.redact import redact_config
WPA = ("network={\n    ssid=\"lab-net\"\n    wpa_passphrase=WpaPhrasePlain1\n    wpa_passphrase=\"Wpa Quoted Phrase 2\"\n    wpa_psk=\"WpaPskQuoted3\"\n"
       "    wpa_psk=0123456789abcdefWpaPsk4\n    psk=\"Hostapd Psk Quoted 5\"\n    psk='HostapdSingleQuoted6'\n    psk=HostapdPskPlain7\n    key_mgmt=WPA-PSK\n}\n"
       "interface=wlan0\nssid=lab-ap\nwpa_passphrase=HostapdPhrase8\n")
WPA_BAD = ["WpaPhrasePlain1", "Wpa Quoted Phrase 2", "WpaPskQuoted3", "0123456789abcdefWpaPsk4", "Hostapd Psk Quoted 5", "HostapdSingleQuoted6", "HostapdPskPlain7", "HostapdPhrase8"]
for nm, fn in (("cfgredact", redact), ("redact_config", redact_config)):
    out = fn(WPA)
    assert not [b for b in WPA_BAD if b in out], (nm, [b for b in WPA_BAD if b in out], out)
    assert all(k in out for k in ("ssid=\"lab-net\"", "key_mgmt=WPA-PSK", "interface=wlan0", "ssid=lab-ap")), (nm, out)
    assert fn(out) == out and len(out.splitlines()) == len(WPA.splitlines()), (nm, out)
    assert out.count("<redacted") == len(WPA_BAD), (nm, out)
ok("wpa_passphrase=, wpa_psk= and psk= are masked (quoted and unquoted) by cfgredact and redact_config; SSIDs and key_mgmt survive; idempotent")
for v in ('wpa_passphrase=<redacted:abc123>', 'psk=<redacted:abc123>', "wpa_psk=<redacted:abc123>"):
    assert redact(v) == v and redact_config(v) == v, v   # the markers the first pass writes are kept unchanged
for v in ('psk="Quoted Once 9"', "wpa_psk='Single Once 9'", 'wpa_passphrase="Phrase Once 9"'):
    o = redact(v); assert "Once 9" not in o and redact(o) == o and redact_config(redact_config(v)) == redact_config(v), (v, o)
assert redact("set authmethod psk\n") == "set authmethod psk\n" and "psk" in redact("psk 0123abcd\n")
ok("already-masked wpa values are left as they are; bare 'psk' keywords without '=' are untouched")
a1 = redact("snmp-server community alpha RO\n"); a2 = redact("snmp-server community alpha RW\n"); b1 = redact("snmp-server community bravo RO\n")
assert a1.split()[2] == a2.split()[2] != b1.split()[2]; ok("same secret -> same marker, changed secret -> different marker (diffs still show a change)")

NET_CFG = SAMPLES["cisco"][0] + "interface Gi1\n ip address 198.51.100.2 255.255.255.0\n"
with TestClient(app) as ta, TestClient(app) as ro, TestClient(app) as plat, TestClient(app) as tb:
    def login(cl, un):
        t = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
        cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})
    for un, g, pa in (("padm", "Admin", 1), ("ta", "Network", 0), ("ro", "Network", 0), ("tb", "Network", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, f"{un}@x.invalid", g, pa))
    OA = ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Org A", None, now())); OB = ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Org B", None, now()))
    ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", ("ta", OA, "tenant_admin")); ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", ("ro", OA, "readonly"))
    ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", ("tb", OB, "tenant_admin"))
    aid = ex("INSERT INTO assets(name,type,site,ip,org_id) VALUES(?,?,?,?,?)", ("rtr-a", "Router", "S1", "198.51.100.2", OA))
    ex("INSERT INTO cfg_targets(asset_id,vendor,method,interval_hours,who,next_pull) VALUES(?,?,?,?,?,?)", (aid, "cisco", "manual", 24, "t", "9999"))
    v1 = ex("INSERT INTO cfg_versions(asset_id,ts,sha,size,body,source,who) VALUES(?,?,?,?,?,?,?)", (aid, "2026-12-11 21:00:00", "aaaaaaaaaaaa", 10, NET_CFG, "upload", "t"))
    v2 = ex("INSERT INTO cfg_versions(asset_id,ts,sha,size,body,source,who) VALUES(?,?,?,?,?,?,?)", (aid, "2026-12-11 22:00:00", "bbbbbbbbbbbb", 10, NET_CFG.replace("hunter2", "hunter3") + "ip http server\n", "upload", "t"))
    for cl, un in ((ta, "ta"), (ro, "ro"), (plat, "padm"), (tb, "tb")): login(cl, un)
    SECRETS = ["hunter2", "hunter3", "s3cr3tRW", "0822455D0A16", "MYPSK", "AUTHPASS"]
    def clean(t): return not [s for s in SECRETS if s in t]

    r = ro.get(f"/netcfg/version/{v1}"); assert r.status_code == 200 and clean(r.text) and "<redacted:" in r.text and "interface Gi1" in r.text; ok("read-only member: view works but is redacted")
    assert ro.get(f"/netcfg/version/{v1}?raw=1").status_code == 403; ok("read-only member: ?raw=1 -> 403")
    assert ro.get(f"/netcfg/version/{v1}/download").status_code == 403 and ro.get(f"/netcfg/version/{v1}/download?raw=1").status_code == 403; ok("read-only member: download (redacted or raw) -> 403 as before")
    r = ta.get(f"/netcfg/version/{v1}"); assert r.status_code == 200 and clean(r.text); ok("tenant admin: default view redacted")
    r = ta.get(f"/netcfg/version/{v1}?raw=1"); assert r.status_code == 200 and "hunter2" in r.text and "s3cr3tRW" in r.text; ok("tenant admin: raw view allowed")
    r = ta.get(f"/netcfg/version/{v1}/download"); assert r.status_code == 200 and clean(r.text) and "redacted" in r.headers["content-disposition"]; ok("download is redacted by default (file name says so)")
    r = ta.get(f"/netcfg/version/{v1}/download?raw=1"); assert r.status_code == 200 and "hunter2" in r.text and "redacted" not in r.headers["content-disposition"]; ok("tenant admin: raw download allowed")
    r = plat.get(f"/netcfg/version/{v1}?raw=1"); assert r.status_code == 200 and "hunter2" in r.text; ok("global admin: raw view allowed")
    assert tb.get(f"/netcfg/version/{v1}").status_code in (403, 404) and tb.get(f"/netcfg/version/{v1}?raw=1").status_code in (403, 404); ok("admin of another tenant: no access, raw included")
    r = ro.get(f"/netcfg/{aid}/diff?a={v1}&b={v2}"); assert r.status_code == 200 and clean(r.text) and "http&nbsp;server" in r.text.replace("&#32;", "&nbsp;").replace(" ", "&nbsp;") and "redacted:" in r.text; ok("diff uses redacted text; a changed secret shows as a changed marker; real changes still show")
    r = ta.get(f"/netcfg/{aid}/diff?a={v1}&b={v2}"); assert clean(r.text); ok("diff is redacted for admins too")
    acts = [x["action"] for x in q("SELECT action FROM audit ORDER BY id")]
    assert any("DENIED raw config viewed" in a for a in acts) and any("RAW (un-redacted) config viewed" in a for a in acts) and any("RAW (un-redacted) config downloaded" in a for a in acts) and any("(secrets redacted)" in a for a in acts); ok("audit: redacted reads, raw reads and refused raw attempts are all recorded")
    page = ta.get(f"/netcfg/{aid}").text; assert f"/netcfg/version/{v1}?raw=1" in page; assert f"?raw=1" not in ro.get(f"/netcfg/{aid}").text; ok("device page shows raw links only to administrators")
    assert q("SELECT body FROM cfg_versions WHERE id=?", (v1,), one=True)["body"] == NET_CFG; ok("stored backup text is untouched (restore, drift and hardening checks still read the real config)")

    # ---- off-box export worker: redacted unless the destination opts in
    from app.p4 import cfgexport as X
    X.migrate(); X.migrate()
    assert "include_secrets" in {r["name"] for r in q("PRAGMA table_info(cfg_export_dests)")}; ok("cfg_export_dests.include_secrets migration is idempotent")
    class Sink:
        got = {}
        def __init__(self, *a, **k): pass
        def open(self): pass
        def same(self, path, data): return False
        def put(self, path, data): Sink.got[path] = data.decode()
        def finish(self, n): return None
        def close(self): pass
    X.sink_for = lambda d, rid=0: Sink()
    def run(inc):
        did = ex("INSERT INTO cfg_export_dests(label,kind,include_secrets,created_by,ts) VALUES(?,?,?,?,?)", (f"d{inc}", "git", inc, "t", now()))
        rid = ex("INSERT INTO cfg_export_runs(dest_id,dest_label,kind,trigger,who,started) VALUES(?,?,?,?,?,?)", (did, "x", "git", "manual", "t", now()))
        Sink.got = {}; lk = threading.Lock(); lk.acquire(); X._worker(rid, did, lk); return "\n".join(Sink.got.values())
    out = run(0); assert out and clean(out) and "<redacted:" in out; ok("off-box config export is redacted by default")
    out = run(1); assert "hunter3" in out; ok("a destination that explicitly includes secrets still gets the real config")
print("ALL CR-01 REDACTION TESTS PASS")
