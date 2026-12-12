"""NetFlow v5 / v9 / IPFIX / sFlow v5 e2e: crafted datagrams to the live collector (UDP 2055 / 6343), sampling scale-up, template
handling (incl. IPFIX variable-length fields), sFlow raw-header decode + counter samples, per-minute aggregation, bandwidth series,
top talkers / apps, exporter allow-list, roles. Usage: BASE."""
import os, re, sys, time, struct, socket, sqlite3, httpx
from tests.e2e_skip import skip
sys.path.insert(0, "."); from app.db import hashpw
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
def ok(m): print("PASS", m)
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row
for t in ("flow_if", "flow_conv", "flow_ctr", "flow_exporters", "flow_ifnames"): db.execute(f"DELETE FROM {t}")
db.execute("DELETE FROM settings WHERE k LIKE 'flow_%'"); db.commit()
a = httpx.Client(base_url=B, follow_redirects=False, timeout=60); a.post("/login", data={"username": "admin", "password": pw}); a.post("/flows/settings", data={"allow": "", "retention": "7"})
def _hp(env, dflt_port):
    v = os.environ.get(env, f"127.0.0.1:{dflt_port}"); h, p = v.rsplit(":", 1); return h, int(p)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); NF, SF = _hp("E2E_NETFLOW", 2055), _hp("E2E_SFLOW", 6343)
ip = lambda x: socket.inet_aton(x)
# NetFlow v5: 2 flows, sampling 1:10
v5 = struct.pack("!HHIIIIBBH", 5, 2, 1000, int(time.time()), 0, 1, 0, 0, (1 << 14) | 10)
def v5rec(src, dst, inif, outif, pk, by, sp, dp, pr): return ip(src) + ip(dst) + ip("0.0.0.0") + struct.pack("!HHIIIIHHBBBBHHBBH", inif, outif, pk, by, 0, 0, sp, dp, 0, 0, pr, 0, 0, 0, 0, 0, 0)
s.sendto(v5 + v5rec("10.1.1.10", "10.2.2.20", 3, 4, 100, 150000, 51515, 443, 6) + v5rec("10.1.1.11", "10.2.2.21", 3, 4, 10, 1000, 53000, 53, 17), NF)
# NetFlow v9: data BEFORE template is counted, then template + data
SRCID = int(time.time()) & 0xFFFFFF
tpl = struct.pack("!HHHH", 300, 8, 8, 4) + struct.pack("!HHHHHHHHHHHH", 12, 4, 4, 1, 7, 2, 11, 2, 1, 4, 2, 4) + struct.pack("!HH", 10, 2)
tset = struct.pack("!HH", 0, 4 + len(tpl)) + tpl
drec = ip("10.168.5.5") + ip("10.3.3.3") + bytes([6]) + struct.pack("!HHIIH", 40000, 22, 64000, 50, 7)
dset = struct.pack("!HH", 300, 4 + len(drec)) + drec
h9 = lambda n: struct.pack("!HHIIII", 9, n, 1000, int(time.time()), 1, SRCID)
s.sendto(h9(1) + dset, NF); time.sleep(0.2); s.sendto(h9(2) + tset + dset, NF)
# IPFIX with a variable-length field (enterprise-free type 82 interfaceName, len 65535) + octetDeltaCount 8 bytes
ftpl = struct.pack("!HH", 400, 7) + struct.pack("!HHHHHHHHHHHHHH", 8, 4, 12, 4, 4, 1, 11, 2, 85, 8, 10, 4, 82, 65535)
fset = struct.pack("!HH", 2, 4 + len(ftpl)) + ftpl
fr = ip("172.16.0.9") + ip("8.8.8.8") + bytes([17]) + struct.pack("!HQI", 53, 2000000, 9) + bytes([5]) + b"Gi0/9"
fdset = struct.pack("!HH", 400, 4 + len(fr)) + fr
body = fset + fdset; s.sendto(struct.pack("!HHIII", 10, 16 + len(body), int(time.time()), 1, 7) + body, NF)
# sFlow v5: flow sample (rate 512) with an Ethernet/IPv4/TCP header + counter sample twice
def eth_tcp(src, dst, sp, dp):
    iph = bytes([0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0]) + ip(src) + ip(dst)
    return b"\xaa" * 6 + b"\xbb" * 6 + b"\x81\x00\x00\x0a\x08\x00" + iph + struct.pack("!HH", sp, dp) + b"\x00" * 16
hdr = eth_tcp("10.50.0.1", "10.60.0.2", 33333, 3389); hl = len(hdr); pad = (4 - hl % 4) % 4
raw = struct.pack("!IIII", 1, 1500, 4, hl) + hdr + b"\x00" * pad
rec = struct.pack("!II", 1, len(raw)) + raw
fs = struct.pack("!IIIIIIII", 1, 7, 512, 1000, 0, 7, 8, 1) + rec
def ctr(ino, outo):
    g = struct.pack("!IIQII", 7, 6, 1000000000, 1, 3) + struct.pack("!QIIIIII", ino, 0, 0, 0, 0, 0, 0) + struct.pack("!QIIIII", outo, 0, 0, 0, 0, 0) + struct.pack("!I", 0)
    cs = struct.pack("!III", 9, 7, 1) + struct.pack("!II", 1, len(g)) + g
    return struct.pack("!II", 2, len(cs)) + cs
def sfl(*samples): return struct.pack("!II", 5, 1) + ip("10.9.9.9") + struct.pack("!IIII", 0, 1, 1000, len(samples)) + b"".join(samples)
s.sendto(sfl(struct.pack("!II", 1, len(fs)) + fs, ctr(1000000, 2000000)), SF); time.sleep(2.0); s.sendto(sfl(ctr(1000000 + 25000000, 2000000 + 5000000)), SF)
s.sendto(b"\x00\x07garbage", NF)
time.sleep(13)
cv = {(r["src"], r["dst"]): r for r in db.execute("SELECT exporter, src, dst, proto, port, SUM(bytes) bytes, SUM(pkts) pkts FROM flow_conv GROUP BY exporter, src, dst, proto, port")}
if not cv:
    skip(f"no flow_conv rows after datagrams to {NF}/{SF} — NetFlow/sFlow listener not bound (use run_all free ITOPS_NETFLOW_PORT/ITOPS_SFLOW_PORT)")
assert cv[("10.1.1.10", "10.2.2.20")]["bytes"] == 1500000 and cv[("10.1.1.10", "10.2.2.20")]["pkts"] == 1000 and cv[("10.1.1.10", "10.2.2.20")]["port"] == 443; ok("NetFlow v5 decoded, 1:10 sampling scaled up, service port 443")
assert cv[("10.168.5.5", "10.3.3.3")]["bytes"] == 64000 and cv[("10.168.5.5", "10.3.3.3")]["port"] == 22; ok("NetFlow v9 template + data decoded")
assert db.execute("SELECT COUNT(*) FROM flow_conv WHERE src='10.168.5.5'").fetchone()[0] == 1; ok("v9 data before its template is not mis-decoded")
assert cv[("172.16.0.9", "8.8.8.8")]["bytes"] == 2000000 and cv[("172.16.0.9", "8.8.8.8")]["proto"] == 17; ok("IPFIX with 8-byte counter + variable-length field decoded")
sf = cv[("10.50.0.1", "10.60.0.2")]; assert sf["bytes"] == 1500 * 512 and sf["pkts"] == 512 and sf["port"] == 3389 and sf["exporter"] == "10.9.9.9"; ok("sFlow raw header (VLAN-tagged) decoded, x512 sampling, agent address used")
c = db.execute("SELECT * FROM flow_ctr WHERE exporter='10.9.9.9' AND ifindex=7").fetchone(); assert c and 80e6 < c["in_bps"] < 120e6 and 15e6 < c["out_bps"] < 25e6, c and dict(c); ok("sFlow counter samples -> interface bps from octet deltas")
fi = {(r[0], r[1]): r[2] for r in db.execute("SELECT ifindex, dir, SUM(bytes) FROM flow_if WHERE exporter='127.0.0.1' GROUP BY ifindex, dir")}
assert fi[(3, "in")] == 1510000 and fi[(4, "out")] == 1510000 and fi[(7, "in")] == 64000; ok("per-interface in/out aggregation (one row per minute)")
ex_ = {r["ip"]: r["kind"] for r in db.execute("SELECT * FROM flow_exporters")}; assert ex_.get("127.0.0.1") in ("netflow5", "netflow9", "ipfix") and ex_.get("10.9.9.9") == "sflow"; ok("exporters registered")
j = a.get("/api/flows/series", params={"exporter": "127.0.0.1", "ifindex": 3, "rng": "1h"}).json(); assert abs(max(j["in_bps"]) - 1510000 * 8 / 60) < 1; ok("bandwidth series: bytes -> bits/s per bucket")
t = a.get("/api/flows/top", params={"exporter": "127.0.0.1", "by": "talkers"}).json(); assert t[0]["src"] == "172.16.0.9" and t[1]["src"] == "10.1.1.10"; ok("top talkers ordered by bytes")
ap = a.get("/api/flows/top", params={"by": "app"}).json(); assert {"https", "ssh", "dns", "rdp"} <= {x["svc"] for x in ap}; ok("top applications named")
pg = a.get("/flows", params={"exporter": "127.0.0.1", "ifindex": 3}).text; assert "<svg" in pg and "Top talkers" in pg and "10.1.1.10" in pg; ok("graph page renders SVG chart")
pg2 = a.get("/flows", params={"exporter": "10.9.9.9", "ifindex": 7}).text; assert "sFlow counters" in pg2; ok("sFlow counter chart shown")
assert "Bad CIDR" in httpx.URL(a.post("/flows/settings", data={"allow": "nonsense"}).headers["location"]).params["msg"]
a.post("/flows/settings", data={"allow": "10.0.0.0/8", "retention": "7"}); n0 = db.execute("SELECT SUM(bytes) FROM flow_conv").fetchone()[0]
s.sendto(v5 + v5rec("10.1.1.10", "10.2.2.20", 3, 4, 100, 150000, 51515, 443, 6) * 2, NF); time.sleep(12)
assert db.execute("SELECT SUM(bytes) FROM flow_conv").fetchone()[0] == n0; ok("exporter allow-list drops non-allowed sources")
a.post("/flows/settings", data={"allow": "", "retention": "7"})
db.execute("DELETE FROM users WHERE username='fl_fin'"); db.execute("INSERT INTO users(username,pw_hash,groups,source) VALUES('fl_fin',?,'Finance','local')", (hashpw("Fin-pass-1234!"),)); db.commit()
f = httpx.Client(base_url=B, timeout=30); f.post("/login", data={"username": "fl_fin", "password": "Fin-pass-1234!"}); assert f.get("/flows").status_code == 403; ok("Finance gets 403")
db.execute("DELETE FROM users WHERE username='fl_fin'"); db.commit()
# ---------------- tenancy: exporter -> asset -> org; A/B/C, readonly, multi-ISSO, global filter, guessed refs ----------------
P2 = "Flow-Tenant-Pass-9!"
def clean():
    db.execute("DELETE FROM org_members WHERE username LIKE 'ft_%'"); db.execute("DELETE FROM users WHERE username LIKE 'ft_%'")
    db.execute("DELETE FROM assets WHERE name LIKE 'ft-%'"); db.execute("DELETE FROM orgs WHERE name LIKE 'FT %'"); db.commit()
clean()
for n in ("A", "B", "C"): a.post("/orgs/new", data={"name": f"FT {n}"})
O = {n: db.execute("SELECT id FROM orgs WHERE name=?", (f"FT {n}",)).fetchone()[0] for n in ("A", "B", "C")}
for nm, ipx, o in (("ft-a-rtr", "127.0.0.1", "A"), ("ft-b-sw", "10.9.9.9", "B"), ("ft-a-dup", "10.8.8.8", "A"), ("ft-b-dup", "10.8.8.8", "B"), ("ft-a-uniq", "10.66.0.1", "A")):
    db.execute("INSERT INTO assets(name,type,ip,org_id) VALUES(?,?,?,?)", (nm, "Network", ipx, O[o]))
db.commit(); AS = {r["name"]: r["id"] for r in db.execute("SELECT id,name FROM assets WHERE name LIKE 'ft-%'")}
db.execute("UPDATE flow_exporters SET asset_id=? WHERE ip='127.0.0.1'", (AS["ft-a-rtr"],)); db.execute("UPDATE flow_exporters SET asset_id=? WHERE ip='10.9.9.9'", (AS["ft-b-sw"],))
# unbound exporter with secret traffic (unknown -> global admin only), and an overlapping-IP exporter
m = time.strftime("%Y-%m-%d %H:%M", time.localtime())
db.execute("INSERT OR REPLACE INTO flow_exporters(ip,kind,last_seen,packets,asset_id) VALUES('10.77.0.1','sflow',?,1,NULL)", (m,))
db.execute("INSERT OR REPLACE INTO flow_conv VALUES(?,?,?,?,?,?,?,?)", (m, "10.77.0.1", "10.77.7.7", "10.77.8.8", 6, 8443, 999999999, 9))
db.execute("INSERT OR REPLACE INTO flow_if VALUES(?,?,?,?,?,?)", (m, "10.77.0.1", 1, "in", 999999999, 9)); db.commit()
for un, grp, mem in (("ft_a", "Network", [("A", "tenant_admin")]), ("ft_aro", "Network", [("A", "readonly")]), ("ft_b", "Network", [("B", "operator")]),
                     ("ft_c", "Network", [("C", "tenant_admin")]), ("ft_isso", "ISSO", [("A", "isso"), ("B", "isso")]), ("ft_none", "Network", [])):
    a.post("/users/save", data={"username": un, "password": P2, "name": un, "email": f"{un}@e2e.local", "groups": grp})
    for o, role in mem: a.post(f"/orgs/{O[o]}/member", data={"username": un, "role": role})
def T(u): c = httpx.Client(base_url=B, follow_redirects=False, timeout=60); c.post("/login", data={"username": u, "password": P2}); return c
A, ARO, Bc, Cc, IS, NO = (T(x) for x in ("ft_a", "ft_aro", "ft_b", "ft_c", "ft_isso", "ft_none"))
def srcs(c, **kw): r = c.get("/api/flows/top", params={"by": "src", **kw}); return r.status_code, ({x["src"] for x in r.json()} if r.status_code == 200 else set())
_, sa = srcs(A); _, sb = srcs(Bc); _, sc = srcs(Cc); _, sn = srcs(NO); _, si = srcs(IS); _, sg = srcs(a)
assert "10.1.1.10" in sa and "10.50.0.1" not in sa and "10.77.7.7" not in sa; ok("A top-N: only A exporter traffic (no B, no unbound)")
assert "10.50.0.1" in sb and "10.1.1.10" not in sb and "10.77.7.7" not in sb; ok("B top-N isolated")
assert sc == set() and sn == set(); ok("C / no-membership: empty aggregates (fail closed)")
assert {"10.1.1.10", "10.50.0.1"} <= si and "10.77.7.7" not in si; ok("multi-tenant ISSO sees A∪B, not unbound")
assert {"10.1.1.10", "10.50.0.1", "10.77.7.7"} <= sg; ok("global admin sees all incl. unbound exporter")
_, sgA = srcs(a, org=O["A"]); assert "10.1.1.10" in sgA and "10.50.0.1" not in sgA and "10.77.7.7" not in sgA; ok("global admin tenant filter")
assert srcs(A, org=O["B"])[0] == 403 and srcs(IS, org=O["C"])[0] == 403; ok("tenant filter outside scope 403")
for ex_ip in ("10.9.9.9", "10.77.0.1", "203.0.113.99"):
    assert A.get("/api/flows/top", params={"exporter": ex_ip}).status_code == 404 and A.get("/api/flows/series", params={"exporter": ex_ip, "ifindex": 1}).status_code == 404 and A.get("/flows", params={"exporter": ex_ip}).status_code == 404
ok("guessed foreign/unbound/nonexistent exporter -> 404 on page, series, top (no oracle)")
assert A.get("/api/flows/series", params={"exporter": "127.0.0.1", "ifindex": 3}).status_code == 200; ok("own exporter series 200")
pa = A.get("/flows").text; assert "10.9.9.9" not in pa and "10.77" not in pa and "datagrams" not in pa and "/flows/settings" not in pa; ok("A page: no foreign exporters, no collector-wide counters/settings")
pi = a.get("/flows").text; assert "datagrams" in pi and "10.77.0.1" in pi; ok("global admin page: collector stats + unbound exporter")
assert A.post("/flows/settings", data={"allow": "", "retention": "7"}).status_code == 403; ok("tenant cannot change collector settings")
assert A.post("/flows/ifname", data={"exporter": "10.9.9.9", "ifindex": 7, "name": "PWN"}).status_code == 404 and A.post("/flows/ifname", data={"exporter": "10.77.0.1", "ifindex": 1, "name": "PWN"}).status_code == 404; ok("ifname on foreign/unbound exporter 404")
assert ARO.post("/flows/ifname", data={"exporter": "127.0.0.1", "ifindex": 3, "name": "PWN"}).status_code == 403; ok("readonly ifname 403")
assert A.post("/flows/ifname", data={"exporter": "127.0.0.1", "ifindex": 3, "name": "A-uplink"}).status_code == 303; ok("A names own interface")
assert db.execute("SELECT COUNT(*) FROM flow_ifnames WHERE name='PWN'").fetchone()[0] == 0; ok("no tampering persisted")
# overlapping tenant address space: exporter 10.8.8.8 matches an A and a B asset -> stays unbound (global admin only)
import subprocess
r = subprocess.run([sys.executable, "-c", "import sys; sys.path.insert(0,'.'); from app.p4 import flows as f; f.SEEN['10.8.8.8']=('sflow',1); f.SEEN['10.66.0.1']=('netflow5',1); f.flush()"],
                   env={**os.environ, "ITOPS_DB": DB, "ITOPS_POLLER": "0", "ITOPS_RUNNER": "0", "ITOPS_NETFLOW_PORT": "0", "ITOPS_SFLOW_PORT": "0"}, capture_output=True, text=True, timeout=120)
assert r.returncode == 0, r.stderr[-800:]
assert db.execute("SELECT asset_id FROM flow_exporters WHERE ip='10.8.8.8'").fetchone()[0] is None; ok("ambiguous exporter IP (A and B) stays unbound, never guessed into a tenant")
assert db.execute("SELECT asset_id FROM flow_exporters WHERE ip='10.66.0.1'").fetchone()[0] == AS["ft-a-uniq"]; ok("unique exporter IP binds to its asset")
db.execute("DELETE FROM flow_exporters WHERE ip IN ('10.77.0.1','10.8.8.8','10.66.0.1')"); db.execute("DELETE FROM flow_conv WHERE exporter='10.77.0.1'"); db.execute("DELETE FROM flow_if WHERE exporter='10.77.0.1'"); db.commit(); clean()
print("ALL FLOWS PASS")
