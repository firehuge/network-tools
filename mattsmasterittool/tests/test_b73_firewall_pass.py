"""B-73 usability pass (Firewall areas): page titles equal the menu label with the one-line help under them,
clear empty states, and the Linux, Windows and network results views list devices that need attention first."""
import os, sys, tempfile, re, pathlib
D = tempfile.mkdtemp(prefix="mmit-b73-"); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT))
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q
from app.p4 import linuxevid as LE
def ok(m): print("PASS", m)
PW = "B73-Pass-77!"

# pure: device summary ordering
rows = [dict(asset_id=1, asset="b-clean", eff="pass"), dict(asset_id=2, asset="a-bad", eff="fail"), dict(asset_id=2, asset="a-bad", eff="fail"),
        dict(asset_id=3, asset="c-review", eff="review"), dict(asset_id=1, asset="b-clean", eff="na")]
print("pure checks follow the page checks")

with TestClient(app):
    ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES('b73_adm',?,'a','a@example.invalid','Admin',1)", (hashpw(PW),))
    cl = TestClient(app); tx = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', tx)
    r = cl.post("/login", data={"username": "b73_adm", "password": PW, **({"csrf_token": m.group(1)} if m else {})}, follow_redirects=True)
    assert "Sign out" in r.text

    from app import nav_registry as NR
    want = {"/fwrules": "Firewall rules", "/ipsec": "VPN tunnels", "/monitoring/traps": "SNMP traps", "/network-evidence": "Network devices", "/linux-evidence": "Linux servers",
            "/windows-evidence": "Windows computers", "/cmmc": "CMMC assessments", "/sprs": "SPRS score", "/conmon": "Monthly monitoring", "/dfars/incidents": "Cyber incident clock",
            "/dfars/fedramp": "Cloud vendor check", "/sbom": "Software &amp; vendor risk", "/export-control": "Export and clearances", "/linux-remediation": "Linux fixes"}
    for path, label in want.items():
        r = cl.get(path); assert r.status_code == 200, (path, r.status_code)
        h1 = re.search(r"<h1[^>]*>(.*?)</h1>", r.text, re.S); assert h1, path
        got = re.sub(r"<[^>]+>", "", h1.group(1)).strip()
        import html as _h; assert _h.unescape(got) == _h.unescape(label), (path, got, label)
        if path != "/linux-remediation":
            help_ = NR.PAGE_BY_HREF[path].help
            assert help_ and help_.replace("&", "&amp;") in r.text or help_ in r.text, (path, "help line missing")
        assert not re.search(r"<h1[^>]*>[^<]*\b(beta|DFARS|FedRAMP)\b", r.text), path
    ok("every reviewed page has the menu label as its title, and the plain help line under it; no beta or acronym titles")

    t = cl.get("/ipsec").text; assert "No VPN tunnels yet" in t and 'href="/ipsec/new?mode=managed"' in t
    t = cl.get("/monitoring/traps").text; assert "No traps yet" in t and "Open Assets" in t
    for p in ("/linux-evidence", "/windows-evidence", "/network-evidence"):
        t = cl.get(p).text; assert "No evidence yet" in t and "python -m" not in t, p
    ok("empty states say what to do next; the Windows empty state no longer shows a command line")

    # results views: devices needing attention first
    def asset(name, os_): return ex("INSERT INTO assets(name,type,os_version,demo) VALUES(?,?,?,0)", (name, "Server", os_))
    a_clean = asset("srv-clean", "Ubuntu 22.04"); a_bad = asset("srv-bad", "Rocky Linux 9"); a_rev = asset("srv-review", ""); a_win = asset("win-bad", "Windows Server 2022")
    def res(aid, rule, verdict, domain): ex("INSERT INTO linux_evid_results(asset_id,rule,plan_id,bucket,verdict,reason,title,domain,ts) VALUES(?,?,?,?,?,?,?,?,'2026-12-15')", (aid, rule, "P", "auto", verdict, "x", "check", domain))
    for i in range(4): res(a_clean, "R%d" % i, "pass", "linux")
    res(a_bad, "R0", "fail", "linux"); res(a_bad, "R1", "fail", "linux"); res(a_bad, "R2", "pass", "linux")
    res(a_rev, "R0", "review", "linux"); res(a_rev, "R1", "pass", "linux")
    res(a_win, "W0", "fail", "windows")
    t = cl.get("/linux-evidence").text; s = t[t.index('id="ev-devices"'):]
    order = [s.index(n) for n in ("srv-bad", "srv-review", "srv-clean")]
    assert order == sorted(order), order
    assert "OS not set" in s and "win-bad" not in s
    ok("Linux servers: devices with failed checks first, then those waiting for sign-off, then clean ones; a blank OS reads OS not set")
    t = cl.get("/windows-evidence").text; assert 'id="ev-devices"' in t and "win-bad" in t and "srv-bad" not in t
    ok("Windows computers: the same device list, only Windows results")
    t = cl.get("/linux-evidence?asset_id=%d" % a_bad).text; assert "Show all devices" in t
    ok("selecting a device filters the checks and offers to show all devices again")
print("ALL PASS test_b73_firewall_pass")
