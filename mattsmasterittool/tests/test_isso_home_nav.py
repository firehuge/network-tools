"""ISSO Home and Security & Compliance menu cleanup (after 0.42).

- compliance-only users (ISSO, or ISSO + Auditor) get a calm Home with a Compliance snapshot built from the same status
  rule (cstatus) as the Compliance Overview; the snapshot and the Overview must agree.
- Admin, Network, Server, ISSO + ops roles, Auditor, Customer, no-role and business users keep their own Home.
- Security & Compliance opens by itself for compliance-only users only; menu contents (role snapshots) are unchanged.
- Device pages name the device in the breadcrumb instead of its number, and "All assets" / "Assets" read once.
Run: PYTHONPATH=. python tests/test_isso_home_nav.py
"""
import os, sys, re, html, tempfile, pathlib
D = tempfile.mkdtemp(prefix="mmit-isso-home-", dir=os.environ.get("TMPDIR") or None); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT))
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, now
from app import nav, rolehome
def ok(m): print("PASS", m)
PW = "Pw-12345678!x"
ID_RX = re.compile(r"\b(?:B|E|RS)-\d+\b")
USERS = {"ih_isso": "ISSO", "ih_isso_aud": "ISSO,Auditor", "ih_admin": "Admin", "ih_net": "Network", "ih_srv": "Server",
         "ih_isso_net": "ISSO,Network", "ih_aud": "Auditor", "ih_cust": "Customer", "ih_none": "", "ih_bd": "BD"}

def login(cl, un):
    tx = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', tx)
    cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})

def client(un):
    c = TestClient(app); login(c, un); return c

def visible(t):
    return re.sub(r"<script.*?<\/script>|<style.*?</style>", "", t, flags=re.S)

def sec_open(t):
    m = re.search(r'<details data-sec="sec"([^>]*)>', t)
    return bool(m and "open" in m.group(1))

def test_isso_home():
    with TestClient(app):
        O = ex("INSERT INTO orgs(name,ts) VALUES(?,?)", ("Example Customer", now()))
        for un, g in USERS.items():
            ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, un + "@x.invalid", g, 0))
            if g in ("ISSO", "ISSO,Auditor", "Customer", ""):
                ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", (un, O, "isso" if "ISSO" in g else "customer"))
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,1)", ("ih_padmin", hashpw(PW), "ih_padmin", "p@x.invalid", "Admin,ISSO"))
        from app.compliance import linux_evidence as le
        A = ex("INSERT INTO assets(name,type,vendor,org_id,ip) VALUES(?,?,?,?,?)", ("edge-fw-01", "Firewall", "Linux", O, "192.0.2.10"))
        meta = lambda ids, title: {"ctrl_ids": ids, "title": title, "severity": "Medium"}
        le.store_result(A, None, "sshd_permit_root", "P-1", "auto", "fail", "PermitRootLogin yes found", {"cfg": (0, "PermitRootLogin yes\n", "cat /etc/ssh/sshd_config")}, meta(["V-230296"], "Root SSH login"))
        le.store_result(A, None, "pass_min_len", "P-1", "auto", "pass", "15 >= 15", {"defs": (0, "PASS_MIN_LEN 15\n", "grep PASS_MIN_LEN /etc/login.defs")}, meta(["V-230369"], "Password length"))

        for un in ("ih_isso", "ih_isso_aud"):
            c = client(un); t = c.get("/").text; v = visible(t)
            assert 'id="isso-snapshot"' in t and "Compliance snapshot" in v, un
            for noisy in ('id="health-strip"', "Show all metrics", "Next changes", "Latest alerts", "Pending patches", "Unhealthy devices"):
                assert noisy not in v, (un, noisy)
            labels = [(h, html.unescape(l)) for h, l in re.findall(r'<a class="btn[^"]*" href="([^"]+)">(.*?)</a>', t[t.index('id="isso-links"'):])]
            names = [l for _h, l in labels]
            assert names == sorted(names, key=str.lower) and set(names) == {"Compliance", "Evidence & Reports", "Exceptions & POA&M", "Failing devices"}, (un, labels)
            assert all(c.get(h, follow_redirects=True).status_code == 200 for h, _l in labels), (un, labels)
            assert not ID_RX.search(re.sub(r"<[^>]+>", " ", v)), un
            ov = c.get("/compliance/hub").text
            pills = {k: int(n) for k, n in re.findall(r">(Exception|Fail|Needs review|Pass|N/A): (\d+)</a>", ov)}
            hm = {k: int(n) for k, n in re.findall(r'<span class="kl">(Failing controls|Needs review)</span><span class="kn">(\d+)</span>', t)}
            assert pills.get("Fail", 0) >= 1, pills
            assert hm["Failing controls"] == pills.get("Fail", 0) and hm["Needs review"] == pills.get("Needs review", 0), (un, hm, pills)
            sc = re.search(r'<span class="kl">Compliance score</span><span class="kn">([^<]+)</span>', t).group(1)
            ovsc = re.search(r'<span class="kl">Score</span><span class="kn ru-sc">([^<]+)</span>', ov).group(1)
            assert sc == ovsc, (un, sc, ovsc)
            assert sec_open(t), un + ": Security & Compliance should be open on the ISSO Home"
        ok("ISSO and ISSO + Auditor: clean Compliance snapshot on Home, same cstatus counts and score as the Overview, four plain-English links that open, Security & Compliance open")

        for un in ("ih_admin", "ih_net", "ih_srv", "ih_isso_net", "ih_aud", "ih_padmin"):
            t = client(un).get("/").text
            assert 'id="isso-snapshot"' not in t and 'id="health-strip"' in t, un
            assert not sec_open(t), un + ": Security & Compliance should stay folded on Home"
        ok("Admin, Network, Server, ISSO + Network, Auditor and global admin keep the operations Home; Security & Compliance stays folded")

        for un in ("ih_cust", "ih_none", "ih_bd"):
            t = client(un).get("/").text
            assert 'id="isso-snapshot"' not in t and 'id="health-strip"' not in t and "Compliance snapshot" not in t, un
        ok("Customer, no-role and business users never see the ISSO compliance snapshot")

        assert rolehome.is_isso_home({"username": "x", "group_list": ["ISSO"]}) and not rolehome.is_isso_home({"username": "x", "group_list": ["ISSO"], "is_platform_admin": True})
        assert not rolehome.is_isso_home({"username": "x", "group_list": ["Auditor"]}) and not rolehome.is_isso_home(None)
        ok("role rule: ISSO only (optionally with Auditor); never a global admin, never Auditor alone")

        c = client("ih_isso"); t = c.get(f"/assets/{A}").text
        cr = re.sub(r"<[^>]+>", " ", t[t.index('<nav class="crumbs"'):t.index("</nav>", t.index('<nav class="crumbs"'))])
        cr = " ".join(cr.split())
        assert "edge-fw-01" in cr and not re.search(r"#\d+", cr) and "All assets" not in cr, cr
        t = client("ih_admin").get("/assets").text
        assert nav.menu_for({"username": "ih_admin", "group_list": ["Admin"], "is_platform_admin": True}, "/")["isso_nav"] is False
        ok(f"device breadcrumb names the device and reads once: {cr!r}")

if __name__ == "__main__":
    test_isso_home(); print("ALL ISSO HOME NAV PASS")
