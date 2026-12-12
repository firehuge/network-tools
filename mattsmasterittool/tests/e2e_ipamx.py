"""IPAM VRFs (overlap allowed across VRFs, duplicate checks per VRF), DNS audit (fixture resolver) + BIND / Windows exports, DHCP scopes,
lease import (ISC / Kea / Windows), utilization, conflicts, reservation exports, roles. Usage: BASE (dev server sets ITOPS_DNS_FIXTURE)."""
import os, re, sys, json, sqlite3, httpx
sys.path.insert(0, "."); from app.db import hashpw
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
FX = os.path.join(os.environ.get("MMIT_TEST_DIR", "/tmp/p3"), "dns.json")
def ok(m): print("PASS", m)
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row
a = httpx.Client(base_url=B, follow_redirects=False, timeout=60); a.post("/login", data={"username": "admin", "password": pw})
M = lambda r: httpx.URL(r.headers.get("location", "")).params.get("msg", "")
for c in ("172.31.10.0/24", "172.31.20.0/24"): db.execute("DELETE FROM ip_addrs WHERE subnet_id IN (SELECT id FROM subnets WHERE cidr=?)", (c,)); db.execute("DELETE FROM subnets WHERE cidr=?", (c,))
for t in ("ipam_dhcp_scopes", "ipam_dhcp_leases", "ipam_dns_audit"): db.execute(f"DELETE FROM {t}")
db.commit()
g = a.post("/ipam/subnet", data={"cidr": "172.31.10.0/24", "gateway": "172.31.10.1", "site": "HQ"}); sg = int(g.headers["location"].rsplit("/", 1)[1])
v = a.post("/ipam/subnet", data={"cidr": "172.31.10.0/24", "vrf": "GUEST", "site": "HQ"}); sv = int(v.headers["location"].rsplit("/", 1)[1])
s2 = int(a.post("/ipam/subnet", data={"cidr": "172.31.20.0/24", "site": "HQ"}).headers["location"].rsplit("/", 1)[1])
pg = a.get("/ipam").text; assert "VRF GUEST" in pg and "172.31.10.0/24 ↔ 172.31.10.0/24" not in pg; ok("same CIDR in two VRFs is not an overlap")
a.post(f"/ipam/{sg}/allocate", data={"ip": "172.31.10.10", "hostname": "web01", "mac": "AA-BB-CC-00-00-10"})
assert "CONFLICT" not in M(a.post(f"/ipam/{sv}/allocate", data={"ip": "172.31.10.10", "hostname": "guest-kiosk"})); ok("same IP in another VRF is not a conflict")
assert "CONFLICT" in M(a.post(f"/ipam/{sg}/allocate", data={"ip": "172.31.10.10", "hostname": "dup"})); ok("duplicate inside one VRF still flagged")
db.execute("DELETE FROM ip_addrs WHERE hostname='dup'"); db.commit()
for ip, h, mac in (("172.31.10.11", "db01", "aa:bb:cc:00:00:11"), ("172.31.10.12", "app01.corp.test", ""), ("172.31.10.13", "old01", ""), ("172.31.20.5", "printer5", "")):
    a.post(f"/ipam/{sg if ip.startswith('172.31.10') else s2}/allocate", data={"ip": ip, "hostname": h, "mac": mac})
assert db.execute("SELECT mac FROM ip_addrs WHERE hostname='web01'").fetchone()[0] == "aa:bb:cc:00:00:10"; ok("MAC stored normalized")
assert a.get(f"/ipam/{sg}").status_code == 200 and "VRF <b>global</b>" in a.get(f"/ipam/{sg}").text; ok("subnet page shows VRF")
# DNS
json.dump({"A": {"web01.corp.test": ["172.31.10.10"], "db01.corp.test": ["172.31.10.99"], "app01.corp.test": ["172.31.10.12"]},
           "PTR": {"172.31.10.10": "web01.corp.test.", "172.31.10.11": "db01.corp.test", "172.31.10.12": "wrong.corp.test"}}, open(FX, "w"))
m = M(a.post("/ipam/dns/audit", data={"subnet": "0", "domain": "corp.test", "server": "dc01"})); assert "DNS audit:" in m, m
mine = {"web01.corp.test", "db01.corp.test", "app01.corp.test", "old01.corp.test", "printer5.corp.test"}
st = {r["fqdn"]: r["status"] for r in db.execute("SELECT * FROM ipam_dns_audit") if r["fqdn"] in mine}
assert st == {"web01.corp.test": "OK", "db01.corp.test": "A points elsewhere", "app01.corp.test": "PTR mismatch", "old01.corp.test": "Missing A + PTR", "printer5.corp.test": "Missing A + PTR"}, st
assert "guest-kiosk" not in a.get("/ipam/dns").text; ok("DNS audit: OK / wrong A / PTR mismatch / missing; non-global VRF excluded")
fz = a.get("/ipam/dns/export", params={"fmt": "bind-forward"}).text; assert "$ORIGIN corp.test." in fz and re.search(r"^web01\s+IN A 172.31.10.10$", fz, re.M) and "guest" not in fz; ok("BIND forward zone")
rz = a.get("/ipam/dns/export", params={"fmt": "bind-reverse", "cidr": "172.31.10.0/24"}).text; assert "$ORIGIN 10.31.172.in-addr.arpa." in rz and re.search(r"^10\s+IN PTR web01.corp.test.$", rz, re.M); ok("BIND reverse zone")
w = a.get("/ipam/dns/export", params={"fmt": "windows"}).text; assert "Add-DnsServerResourceRecordA -ComputerName $Server -ZoneName $Zone -Name 'web01' -IPv4Address '172.31.10.10' -CreatePtr" in w; ok("Windows DNS PowerShell")
# DHCP
assert "inside the subnet" in M(a.post("/ipam/dhcp/scopes", data={"subnet_id": sg, "start_ip": "172.31.11.1", "end_ip": "172.31.11.9"})); ok("scope outside subnet rejected")
a.post("/ipam/dhcp/scopes", data={"subnet_id": sg, "start_ip": "172.31.10.100", "end_ip": "172.31.10.103", "server": "dhcp01"})
a.post("/ipam/dhcp/scopes", data={"subnet_id": sg, "start_ip": "172.31.10.103", "end_ip": "172.31.10.110", "server": "dhcp02"})
isc = """lease 172.31.10.100 {\n  starts 2 2026/11/03 10:00:00;\n  ends 2 2026/11/03 22:00:00;\n  binding state free;\n  hardware ethernet 00:11:22:33:44:01;\n}
lease 172.31.10.100 {\n  starts 2 2026/11/03 11:00:00;\n  ends 2 2026/11/03 23:00:00;\n  binding state active;\n  hardware ethernet 00:11:22:33:44:01;\n  client-hostname "lap1";\n}
lease 172.31.10.101 {\n  binding state active;\n  hardware ethernet 00:11:22:33:44:02;\n  client-hostname "lap2";\n}
lease 172.31.10.11 {\n  binding state active;\n  hardware ethernet 00:11:22:33:44:99;\n  client-hostname "rogue";\n}\n"""
assert "Imported 3" in M(a.post("/ipam/dhcp/import", files={"file": ("dhcpd.leases", isc)}, data={"vrf": "global", "replace": "on"})); ok("ISC dhcpd.leases parsed (last entry wins)")
kea = "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state\n172.31.10.102,00:11:22:33:44:03,,3600,1800000000,1,0,0,kea-host,0\n172.31.20.50,00:11:22:33:44:04,,3600,1800000000,2,0,0,outside,0\n"
assert "Imported 2" in M(a.post("/ipam/dhcp/import", files={"file": ("kea-leases4.csv", kea)}, data={"vrf": "global"}))
win = '#TYPE Microsoft.Management.Infrastructure.CimInstance\n"IPAddress","ScopeId","ClientId","HostName","AddressState","LeaseExpiryTime"\n"172.31.10.10","172.31.10.0","aa-bb-cc-00-00-10","web01.corp.test","Active","11/4/2026 9:00:00 AM"\n'
assert "Imported 1" in M(a.post("/ipam/dhcp/import", files={"file": ("leases.csv", win)}, data={"vrf": "global", "source": "dc01"}))
L = {r["ip"]: dict(r) for r in db.execute("SELECT * FROM ipam_dhcp_leases")}; assert L["172.31.10.102"]["hostname"] == "kea-host" and L["172.31.10.10"]["mac"] == "aa:bb:cc:00:00:10" and L["172.31.10.100"]["hostname"] == "lap1"; ok("Kea CSV + Windows Export-Csv parsed")
pg = a.get("/ipam/dhcp").text
assert "3/4 (75%)" in pg; ok("scope utilization")
assert "Lease on a static IP" in pg and "rogue" in pg and pg.count("Lease on a static IP") == 1; ok("lease on another host's static IP flagged; matching MAC is not")
assert "Lease outside any defined scope" in pg and "172.31.20.50" in pg and "Overlapping DHCP scopes" in pg; ok("lease outside scopes + overlapping scopes flagged")
r = a.get("/ipam/dhcp/reservations", params={"fmt": "isc"}).text; assert "host web01 { hardware ethernet aa:bb:cc:00:00:10; fixed-address 172.31.10.10; }" in r
assert json.loads(a.get("/ipam/dhcp/reservations", params={"fmt": "kea"}).text)["reservations"][0]["hw-address"]
assert "Add-DhcpServerv4Reservation -ScopeId 172.31.10.0 -IPAddress 172.31.10.11 -ClientId 'aa-bb-cc-00-00-11'" in a.get("/ipam/dhcp/reservations", params={"fmt": "windows"}).text; ok("reservation exports ISC / Kea / Windows")
db.execute("DELETE FROM users WHERE username='ix_fin'"); db.execute("INSERT INTO users(username,pw_hash,groups,source) VALUES('ix_fin',?,'Finance','local')", (hashpw("Fin-pass-1234!"),)); db.commit()
f = httpx.Client(base_url=B, timeout=30); f.post("/login", data={"username": "ix_fin", "password": "Fin-pass-1234!"}); assert f.get("/ipam/dhcp").status_code == 403 and f.get("/ipam/dns").status_code == 403; ok("Finance 403")
db.execute("DELETE FROM users WHERE username='ix_fin'")
for c in ("172.31.10.0/24", "172.31.20.0/24"): db.execute("DELETE FROM ip_addrs WHERE subnet_id IN (SELECT id FROM subnets WHERE cidr=?)", (c,)); db.execute("DELETE FROM subnets WHERE cidr=?", (c,))
for t in ("ipam_dhcp_scopes", "ipam_dhcp_leases", "ipam_dns_audit"): db.execute(f"DELETE FROM {t}")
db.commit(); print("ALL IPAMX PASS")
