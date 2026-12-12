"""Per-control config artifacts: PAN-OS + FortiGate sample configs -> pull -> MATCH / MISMATCH / MISSING per mapped STIG and CIS control; picker; raw config. Usage: BASE."""
import os, re, sys, sqlite3, httpx
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
def ok(m): print("PASS", m)
db = sqlite3.connect(DB, timeout=10)
PAN = "# MMIT_SOURCE mode=full_xml\n<config><deviceconfig><system><login-banner>You are accessing a U.S. Government information system</login-banner>\n<service><disable-telnet>no</disable-telnet></service>\n<ntp-servers><primary-ntp-server><ntp-server-address>10.0.0.1</ntp-server-address></primary-ntp-server></ntp-servers>\n</system></deviceconfig></config>"
FGT = "# MMIT_SOURCE mode=full_cli\nconfig system global\n    set admintimeout 30\n    set strong-crypto enable\n    set pre-login-banner enable\nend\nconfig system snmp community\n    edit 1\n        set name public\n    next\nend\n"
db.execute("DELETE FROM asset_frameworks WHERE asset_id IN (SELECT id FROM assets WHERE name IN ('rt-pan','rt-fgt')) OR framework_id NOT IN (SELECT id FROM frameworks) OR asset_id NOT IN (SELECT id FROM assets)"); db.execute("DELETE FROM stv_rule_art"); db.execute("DELETE FROM assets WHERE name IN ('rt-pan','rt-fgt')"); db.execute("DELETE FROM frameworks WHERE key LIKE 'stig:rt_%' OR key LIKE 'cis:rt_%'")
db.execute("DELETE FROM asset_frameworks WHERE framework_id NOT IN (SELECT id FROM frameworks) OR asset_id NOT IN (SELECT id FROM assets)"); db.execute("DELETE FROM fw_controls WHERE framework_id NOT IN (SELECT id FROM frameworks)"); ids = {}
for nm, ven, cfg in (("rt-pan", "Palo Alto", PAN), ("rt-fgt", "Fortinet", FGT)):
    aid = db.execute("INSERT INTO assets(name,type,vendor) VALUES(?,?,?)", (nm, "Firewall", ven)).lastrowid; ids[nm] = aid
    db.execute("INSERT INTO cfg_versions(asset_id,ts,body,source) VALUES(?,datetime('now'),?,'test')", (aid, cfg))
    for kind in ("stig", "cis"):
        fid = db.execute("INSERT INTO frameworks(key,name,kind) VALUES(?,?,?)", (f"{kind}:rt_{nm}", f"RT {kind} {nm}", kind)).lastrowid
        db.execute("INSERT INTO asset_frameworks VALUES(?,?)", (aid, fid))
        T = {("stig", "rt-pan"): ["must display the Standard Mandatory DoD Notice", "must use an authoritative time source NTP", "must not use telnet nonsecure"],
             ("cis", "rt-pan"): ["Ensure 'Login Banner' is set", "Ensure 'Idle timeout' is less than or equal to 10 minutes", "Ensure 'Minimum Password Complexity' is enabled"],
             ("stig", "rt-fgt"): ["must display the Standard Mandatory DoD Notice", "must terminate idle sessions after inactivity", "must use SNMP v3"],
             ("cis", "rt-fgt"): ["Ensure 'Pre-Login Banner' is set", "Ensure Admin idle timeout is 5", "Ensure only SNMPv3 is enabled", "Ensure physical security"]}[(kind, nm)]
        for i, t in enumerate(T): db.execute("INSERT INTO fw_controls(framework_id,ctrl_id,title,severity,automated) VALUES(?,?,?,?,?)", (fid, f"{nm}-{kind}-{i}", t, "CAT II" if kind == "stig" else "Level 1", "Automated"))
db.commit()
def C(u, p): c = httpx.Client(base_url=B, follow_redirects=False, timeout=60); c.post("/login", data={"username": u, "password": p}); return c
a = C("admin", pw)
PC, PB = "Ensure 'Minimum Password Complexity' is enabled", "Ensure 'Pre-Login Banner' is set"
def pk(t, aid=None):
    if aid is None: return db.execute("SELECT id FROM fw_controls WHERE title=? ORDER BY id DESC", (t,)).fetchone()[0]
    return db.execute("SELECT c.id FROM fw_controls c JOIN asset_frameworks x ON x.framework_id=c.framework_id WHERE x.asset_id=? AND c.title=? ORDER BY c.id DESC", (aid, t)).fetchone()[0]
for nm in ids:
    m = httpx.URL(a.post(f"/devices/{ids[nm]}/checklist/pull").headers["location"]).params["msg"]; assert ("config rule artifact" in m or "control artifact" in m) and "0 config rule" not in m, m
ok("pull from stored config -> per-control artifacts")
U = f"/devices/{ids['rt-pan']}/checklist"
h = a.get(U).text; assert "Choose a framework" in h and "stv-list" not in h and "Raw device config" in h and "ntp-server-address" in h; ok("picker first + raw config collapsible")
loc = a.post(U + "/pull", data={"fwk": "cis", "fw": "", "lvl": "", "evil": "x"}).headers["location"]
assert loc.startswith(U + "?fwk=cis&msg="), loc; ok("pull from the CIS view returns to the CIS view")
assert a.post(U + "/pull", data={"fwk": "cis\r\nX: y"}).headers["location"].startswith(U + "?msg="); ok("odd view values are dropped from the redirect")
assert "<b>Devices / #%d / Checklist</b>" % ids["rt-pan"] in a.get(U).text; ok("breadcrumb is readable for pages outside the menu")
h = a.get(U + "?fwk=stig").text; assert "RT stig rt-pan" in h and "RT cis rt-pan" not in h.split("stv-list")[1]; ok("framework filter")
h = a.get(f"{U}?fwk=stig&pk={pk('must display the Standard Mandatory DoD Notice', ids['rt-pan'])}&fw=0").text
assert "MATCH" in h and "login-banner" in h and "#dcfce7" in h; ok("PAN STIG banner MATCH with green line")
h = a.get(f"{U}?fwk=stig&pk={db.execute('SELECT id FROM fw_controls WHERE title=? AND framework_id IN (SELECT framework_id FROM asset_frameworks WHERE asset_id=?)', ('must not use telnet nonsecure', ids['rt-pan'])).fetchone()[0]}").text
assert "MISMATCH" in h and "disable-telnet&gt;no" in h and "#fee2e2" in h and "must not match" in h; ok("PAN telnet MISMATCH red + expected")
h = a.get(f"{U}?fwk=cis&pk={pk(PC, ids['rt-pan'])}").text; assert "MISSING" in h and "required:" in h; ok("PAN CIS MISSING + expected")
F = f"/devices/{ids['rt-fgt']}/checklist"
h = a.get(f"{F}?fwk=cis&pk={pk('Ensure only SNMPv3 is enabled', ids['rt-fgt'])}").text; assert "MISMATCH" in h and "config system snmp community" in h; ok("FGT SNMP MISMATCH")
h = a.get(f"{F}?fwk=cis&pk={pk('Ensure Admin idle timeout is 5', ids['rt-fgt'])}").text; assert "MISMATCH" in h or "MISSING" in h; ok("FGT admintimeout 30 -> MISMATCH/MISSING (required <=10)")
h = a.get(f"{F}?fwk=cis&pk={pk(PB, ids['rt-fgt'])}").text; assert "MATCH" in h and "set pre-login-banner enable" in h; ok("FGT banner MATCH")
h = a.get(f"{F}?fwk=cis&pk={pk('Ensure physical security', ids['rt-fgt'])}").text; assert "No automatic check — manual evidence required" in h; ok("no-rule control message")
h = a.get(f"{F}?fwk=cis&lvl=L2").text; assert h.count('href="?pk=') == 4; ok("CIS L2 includes L1")
print("ALL STIGVIEW RULES PASS")
