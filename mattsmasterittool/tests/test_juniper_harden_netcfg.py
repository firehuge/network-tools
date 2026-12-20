"""Juniper Junos: hardening checks (read-only detection from set-form config + suggested fixes) and SSH config backup (netcfg). Synthetic/scrubbed configs, no network."""
import os, sys, tempfile
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..")); sys.path.insert(0, ROOT)
os.environ["ITOPS_DB"] = os.path.join(tempfile.mkdtemp(prefix="mmit-labvendor-"), "itops.db")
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


from app.p4 import junos_harden as H, netcfg, harden

def ok(m): print("PASS", m)

# Scrubbed from a real vSRX 'show configuration | display set' (addresses replaced with documentation ranges, hashes removed)
WEAK = """set version 23.2R2.21
set system root-authentication encrypted-password "<hash>"
set system login user svcadmin uid 2000
set system login user svcadmin class super-user
set system login user svcadmin authentication encrypted-password "<hash>"
set system services ssh root-login allow
set system services netconf ssh
set system services web-management http interface fxp0.0
set system services web-management https system-generated-certificate
set system services web-management https interface fxp0.0
set system syslog file interactive-commands interactive-commands any
set system syslog file messages any any
set system syslog file messages authorization info
set interfaces fxp0 unit 0 family inet address 192.0.2.190/24
set security ike gateway PEER-A address 198.51.100.241
"""
GOOD = """set version 23.2R2.21
set system login message "Authorized use only."
set system login retry-options tries-before-disconnect 3
set system login retry-options backoff-threshold 2
set system login retry-options lockout-period 10
set system login class MMIT-ADMIN permissions all
set system login class MMIT-ADMIN idle-timeout 10
set system login user svcadmin uid 2000
set system login user svcadmin class MMIT-ADMIN
set system services ssh root-login deny
set system services ssh protocol-version v2
set system services ssh ciphers [ aes256-gcm@openssh.com aes256-ctr ]
set system services web-management https system-generated-certificate
set system ntp authentication-key 1 type sha256 value "<enc>"
set system ntp trusted-key 1
set system ntp server 192.0.2.123 key 1
set system syslog host 192.0.2.50 any notice
set snmp v3 usm local-engine user mon authentication-sha256 authentication-password "<enc>"
set system services ssh macs [ hmac-sha2-256 hmac-sha2-512 ]
set system services ssh key-exchange [ ecdh-sha2-nistp256 ecdh-sha2-nistp384 diffie-hellman-group14-sha256 ]
set system services ssh connection-limit 10
set system services ssh rate-limit 5
set system login password minimum-length 15
set system login password change-type character-sets
set system login password minimum-changes 4
set system syslog time-format year millisecond
set system syslog file interactive-commands interactive-commands any
set system ports console log-out-on-disconnect
set system ports auxiliary disable
set system no-redirects
set system internet-options no-source-quench
set system internet-options tcp-drop-synfin-set
"""
def by(res): return {r["id"]: r for r in res}

w = by(H.assess(WEAK))
assert {k: v["status"] for k, v in w.items()} == {
    "JUN-01": "Fail", "JUN-02": "Pass", "JUN-03": "Fail", "JUN-04": "Fail", "JUN-05": "Fail", "JUN-06": "Fail", "JUN-07": "Fail",
    "JUN-08": "Fail", "JUN-09": "Fail", "JUN-10": "Pass",
    "JUN-11": "Pass", "JUN-12": "Pass", "JUN-13": "Pass", "JUN-14": "Fail", "JUN-15": "Fail",
    "JUN-16": "Fail", "JUN-17": "Fail", "JUN-18": "Fail", "JUN-19": "Fail", "JUN-20": "Fail",
}, {k: v["status"] for k, v in w.items()}
ok("weak vSRX-style config: root login, ciphers, retry, NTP, syslog, banner, idle-timeout and web HTTP all flagged; SNMP not configured passes")
assert "set system services ssh root-login deny" in w["JUN-01"]["fix"] and "delete system services web-management http" in w["JUN-09"]["fix"]
assert w["JUN-08"]["detail"].startswith("login class(es) without") and "super-user" in w["JUN-08"]["detail"]
g = by(H.assess(GOOD)); assert all(v["status"] == "Pass" for v in g.values()), {k: v["status"] + v["detail"] for k, v in g.items() if v["status"] != "Pass"}
assert all(v["fix"] == [] for v in g.values()); ok("hardened config: every check passes and no fixes are suggested")
assert H.summary(H.assess(WEAK)) == {"Pass": 5, "Fail": 15, "Unknown": 0} and H.summary(H.assess(GOOD))["Pass"] == 20; ok("summary counts")

# individual rules
def one(extra, i, base=GOOD): return by(H.assess(base + extra))[i]
assert one("set system services ssh root-login allow\n", "JUN-01")["status"] == "Fail"
assert one("set system services ssh protocol-version v1\n", "JUN-02")["status"] == "Fail"
assert one("set system services ssh ciphers aes128-cbc\n", "JUN-03")["status"] == "Fail" and "aes128-cbc" in one("set system services ssh ciphers aes128-cbc\n", "JUN-03")["detail"]
assert one("set system login retry-options tries-before-disconnect 10\n", "JUN-04", GOOD.replace("tries-before-disconnect 3\n", ""))["status"] == "Fail"
assert by(H.assess(GOOD.replace("set system ntp server 192.0.2.123 key 1", "set system ntp server 192.0.2.123")))["JUN-05"]["status"] == "Fail"
assert by(H.assess(GOOD.replace("set system ntp trusted-key 1\n", "")))["JUN-05"]["status"] == "Fail"
assert by(H.assess(GOOD.replace("idle-timeout 10", "idle-timeout 60")))["JUN-08"]["status"] == "Fail"
assert by(H.assess(GOOD))["JUN-08"]["status"] == "Pass"  # 10 minutes meets the DISA STIG limit
assert by(H.assess(GOOD.replace("idle-timeout 10", "idle-timeout 11")))["JUN-08"]["status"] == "Fail"  # 11 minutes is over the 10-minute STIG limit
assert by(H.assess(GOOD.replace("idle-timeout 10", "idle-timeout 15")))["JUN-08"]["status"] == "Fail"
ok("JUN-08 idle timeout: 10 minutes passes, 11 and 15 fail (DISA STIG 10-minute limit)")
assert by(H.assess(GOOD.replace("set system syslog host 192.0.2.50 any notice\n", "set system syslog file messages any any\n")))["JUN-06"]["status"] == "Fail"
assert by(H.assess(GOOD.replace('set system login message "Authorized use only."\n', "")))["JUN-07"]["status"] == "Fail"
sn = one("set snmp community s3cr3t-string authorization read-only\n", "JUN-10"); assert sn["status"] == "Fail" and "s3cr3t" not in str(sn), sn
ok("each rule flips on its own change")
# deactivated statements are not in effect
dis = by(H.assess(WEAK + "deactivate system services ssh root-login\ndeactivate system services web-management http\n"))
assert dis["JUN-01"]["status"] == "Pass" and dis["JUN-09"]["status"] == "Pass"; ok("deactivated lines are ignored")
# SNMP community value never echoed; no secret-looking values in any detail or fix
assert all("<enc>" not in str(r) and "<hash>" not in str(r) for r in H.assess(WEAK + GOOD)); ok("encrypted values never appear in details or fixes")
# not Junos set text -> Unknown (never Pass)
for txt in ("", "hostname r1\ninterface Gi1\n", "system {\n    host-name x;\n}\n"):
    assert all(r["status"] == "Unknown" for r in H.assess(txt)), txt
ok("empty, other-vendor or curly-brace text -> Unknown")
# fix script: copy only, review comments, placeholders kept, only show/set/delete
sc = H.fix_script(H.assess(WEAK)); assert "NOT applied by MMIT" in sc and "<ntp-server>" in sc and "commit confirmed 5" in sc
assert all(l.startswith(("set ", "delete ", "#")) or not l.strip() for l in sc.splitlines()); assert "root-login deny" in sc
assert H.fix_script(H.assess(GOOD)).count("\n") == 2; ok("fix script is copy-only: set/delete lines and comments, placeholders kept")
# checks reference nothing outside the public-guidance scope
src = open(os.path.join(ROOT, "app/p4/junos_harden.py")).read(); assert "import httpx" not in src and "paramiko" not in src and "exec_command" not in src; ok("module is pure (no network or SSH)")
# harden.py does not offer Junos for push
assert "juniper" not in harden.FIXES; ok("Junos is read-only detection: not in the hardening push table")

# ---- netcfg: Junos backup over SSH exec: 'show configuration | display set | no-more'
assert "juniper" in netcfg.VENDORS and netcfg.METHODS["juniper"] == ["ssh"]
assert netcfg.EXEC_CMDS["juniper"] == ("show configuration | display set | no-more",)
assert all(c.startswith("show ") for c in netcfg.EXEC_CMDS["juniper"]); ok("netcfg: juniper uses one read-only exec command")
calls = []
class FakeSSH:
    def load_host_keys(s, p): pass
    def set_missing_host_key_policy(s, p): pass
    def connect(s, *a, **k): calls.append(("connect", a, k))
    def exec_command(s, c, timeout=0):
        import io; calls.append(c); return None, io.BytesIO(WEAK.encode()), io.BytesIO(b"")
    def close(s): pass
import paramiko; real = paramiko.SSHClient; paramiko.SSHClient = FakeSSH
try: txt = netcfg.ssh_exec_many("192.0.2.1", 22, "u", "p", netcfg.EXEC_CMDS["juniper"])
finally: paramiko.SSHClient = real
assert calls[1:] == ["show configuration | display set | no-more"] and txt.startswith("# MMIT_CMD show configuration | display set | no-more\n"); ok("netcfg: one exec channel, output labelled")
body = netcfg.normalize(txt)
assert netcfg.incomplete("juniper", body) is None and "set system services ssh root-login allow" in body; ok("netcfg: stored text is accepted as a configuration and keeps the set lines")
assert netcfg.incomplete("juniper", "Permission denied") and netcfg.incomplete("juniper", "\nerror: syntax error\n"); ok("netcfg: error text is refused, never stored")
assert netcfg.normalize("netops@vsrx> show configuration | display set | no-more\nset version 1\nnetops@vsrx> \n") == "set version 1\n"; ok("netcfg: echoed command and prompts are dropped (interactive fallback shape)")
assert by(H.assess(body))["JUN-01"]["status"] == "Fail"; ok("backup text feeds the hardening checks directly (header comment ignored)")

# ---- harden page wiring: Junos assets are recognised through the backup target / CMDB, and the report reads the newest stored backup
ex("INSERT INTO assets(id,name,ip,vendor,model) VALUES(?,?,?,?,?)", (901, "edge-jnp", "192.0.2.190", "Juniper", "vSRX"))
assert harden._is_junos({"id": 901, "name": "edge-jnp", "vendor": "Juniper", "model": "vSRX"}) is True
assert harden._is_junos({"id": 902, "name": "fw1", "vendor": "Palo Alto", "model": "PA-440"}) is False
assert harden.junos_report(901) is None; ok("junos_report: no backup yet -> None")
ex("INSERT INTO cfg_versions(asset_id, ts, sha, size, body, source, who) VALUES(?,?,?,?,?,?,?)", (901, now(), "x", len(WEAK), "# MMIT_CMD show configuration | display set | no-more\n" + WEAK, "ssh pull", "t"))
rep = harden.junos_report(901); assert rep["summary"] == {"Pass": 5, "Fail": 15, "Unknown": 0} and "NOT applied by MMIT" in rep["script"]; ok("junos_report: newest stored backup -> checks, summary, copy-only script")
print("ALL JUNOS HARDEN + NETCFG PASS")
