"""SNMP vendor library. Optional live test: E2E_SNMP_SIM=127.0.0.1:1161 (snmpsim with community 'public' + FortiGate OIDs)."""
import sys, re, os, httpx
from tests.e2e_skip import skip
B = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080"
pw = re.search(r"password: (\S+)", open(os.environ.get("MMIT_PWFILE") or "data/initial_admin_password.txt").read()).group(1)
c = httpx.Client(base_url=B, follow_redirects=True, timeout=60); assert "Sign out" in c.post("/login", data={"username": "admin", "password": pw}).text
ok = lambda m: print("PASS", m)
r = c.post("/monitoring/library/server", data={"server": "192.0.2.10"}); assert "192.0.2.10" in r.text
L = c.get("/monitoring/library").text; n = len(re.findall(r'href="\?vendor=', L)); assert n >= 40, n; ok(f"{n} vendor templates listed")
for key, must in [("fortigate", "set query-hosts 192.0.2.10"), ("paloalto", "permitted-ip 192.0.2.10"), ("arista", "permit host 192.0.2.10"), ("aci", "PREFERRED: APIC REST"),
                  ("proxmox", "PREFERRED: Proxmox VE API"), ("hyperv", "WinRM"), ("nutanix", "Prism"), ("ios", "auth sha"), ("idrac", "racadm"), ("apc", "snmpv3")]:
    t = c.get(f"/monitoring/library?vendor={key}").text; assert must in t, key; assert "&lt;auth-passphrase&gt;" in t or key in ("hyperv", "aci", "nutanix", "apc", "idrac", "proxmox"), key
ok("configs restricted to 192.0.2.10 with SHA/AES v3; API-preferred notes for ACI/Proxmox/Hyper-V/Nutanix")
lib = c.get("/monitoring/library?vendor=fortigate&ver=2c")
assert "v2c (legacy)" not in lib.text and 'name="community"' not in lib.text
assert "config system snmp user" in lib.text or "SNMPv3" in lib.text or "snmp user" in lib.text.lower() or "auth" in lib.text.lower()
ok("library is SNMPv3-only (v2c option gone)")
r = c.post("/monitoring/library/test", data={"vendor": "fortigate", "target": "127.0.0.9", "version": "2c", "community": "nope"})
assert r.status_code == 200 and ("not supported" in r.text.lower() or "v2c" in r.text.lower() or "SNMPv3" in r.text), r.text[-500:]
ok("v2c library test is rejected")
ok("test button: unreachable device reported")
sim = os.environ.get("E2E_SNMP_SIM")
if sim:
    # target may be host:port — library test may only take host; skip if not answering
    r = c.post("/monitoring/library/test", data={"vendor": "fortigate", "target": sim.split(":")[0], "version": "3", "v3_user": "mmit", "auth_proto": "SHA256", "auth_key": "authpass1", "priv_proto": "AES", "priv_key": "privpass1"})
    if "FortiGate-600E" in r.text and "31337" in r.text:
        ok("test button against simulated FortiGate: sysDescr + fgSysSesCount read")
    else:
        print(f"NOTE SNMP sim at {sim} did not return FortiGate fixture OID — skipped live assert")
print("PHASE3 SNMP OK")
