"""B-73 round 2 (Admin A): /ipsec shows a tunnel status, lists down tunnels first, has a "Down now"
filter, and a tunnel trap on the SNMP traps page links to the matching tunnel's row on /ipsec."""
import os, sys, tempfile, re, pathlib
D = tempfile.mkdtemp(prefix="mmit-b73ts-"); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT))
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q
def ok(m): print("PASS", m)
PW = "B73-Pass-77!"

with TestClient(app):
    ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES('b73_adm',?,'a','a@example.invalid','Admin',1)", (hashpw(PW),))
    ex("INSERT INTO assets(name,type,vendor,ip) VALUES('fw-a','firewall','Generic','192.0.2.10')")
    ex("INSERT INTO assets(name,type,vendor,ip) VALUES('fw-b','firewall','Generic','192.0.2.11')")
    ex("INSERT INTO assets(name,type,vendor,ip) VALUES('fw-c','firewall','Generic','192.0.2.12')")
    A = q("SELECT id FROM assets WHERE name='fw-a'", one=True)["id"]
    B = q("SELECT id FROM assets WHERE name='fw-b'", one=True)["id"]
    C = q("SELECT id FROM assets WHERE name='fw-c'", one=True)["id"]
    from app.p4 import ipsec as IP; IP.migrate()
    def tun(name, a, status="Active", last=None, peer=""):
        ex("INSERT INTO ipsec_tunnels(name,asset_id,mode,status,last_status,peer_ip) VALUES(?,?,'partner',?,?,?)", (name, a, status, last, peer))
        return q("SELECT id FROM ipsec_tunnels WHERE name=?", (name,), one=True)["id"]
    t_alpha = tun("alpha-up", A, last="Up", peer="192.0.2.50")
    t_bravo = tun("bravo-down", A, last="Down", peer="192.0.2.51")
    t_charlie = tun("charlie-new", C)
    t_delta = tun("delta-marked", B, status="Down")

    cl = TestClient(app); tx = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', tx)
    r = cl.post("/login", data={"username": "b73_adm", "password": PW, **({"csrf_token": m.group(1)} if m else {})}, follow_redirects=True)
    assert "Sign out" in r.text

    t = cl.get("/ipsec").text
    assert "<th>Tunnel status</th>" in t
    ok("/ipsec list has a tunnel status column")
    order = [n for n in re.findall(r'id="tunnel-\d+"', t)]
    ids = [int(x.split("-")[1].rstrip('"')) for x in order]
    assert set(ids[:2]) == {t_bravo, t_delta} and ids[2:] == [t_alpha, t_charlie], ids
    ok("down tunnels are listed first, the rest stay in name order")
    row = re.search(r'<tr id="tunnel-%d".*?</tr>' % t_bravo, t, re.S).group(0)
    assert ">Down</span>" in row and "tunnel-down" in row
    row = re.search(r'<tr id="tunnel-%d".*?</tr>' % t_charlie, t, re.S).group(0)
    assert "Not checked yet" in row
    ok("status reads Down for a failed or marked-down tunnel and Not checked yet before the first check")
    assert 'href="/ipsec?down=1"' in t and "Down now (2)" in t
    d = cl.get("/ipsec?down=1").text
    dids = [int(x) for x in re.findall(r'id="tunnel-(\d+)"', d)]
    assert set(dids) == {t_bravo, t_delta}, dids
    assert "Show all tunnels (4)" in d
    ok("Down now filter at the top shows only the down tunnels, with a way back to all")

    assert IP.is_down({"last_status": "Up", "status": "Down"}) and not IP.is_down({"last_status": "Up", "status": "Active"})
    assert IP.tunnel_state({"last_status": "Unknown", "status": "Active"}) == "Unknown"

    def trap(asset, summary, varbinds="[]", family="ipsec"):
        ex("INSERT INTO snmp_traps(ts,asset_id,family,state,summary,varbinds,outcome) VALUES('2026-12-15 10:00:00',?,?,?,?,?,?)",
           (asset, family, "problem", summary, varbinds, "alerted"))
        return q("SELECT MAX(id) i FROM snmp_traps", one=True)["i"]
    tr_named = trap(A, "VPN tunnel bravo-down went down")
    tr_peer = trap(A, "Tunnel negotiation failed", '[["1.3.6.1.4.1.9.1","192.0.2.50"]]')
    tr_only = trap(C, "Tunnel is down")
    tr_ambig = trap(A, "A tunnel went down")
    tr_link = trap(B, "Interface down", family="link")
    tr_none = trap(None, "Tunnel down from an unknown sender")
    tp = cl.get("/monitoring/traps").text
    def cell(tid):
        m = re.search(r'<tr data-trap="%d">(.*?)</tr>' % tid, tp, re.S); return m.group(1) if m else ""
    assert 'href="/ipsec#tunnel-%d"' % t_bravo in cell(tr_named), cell(tr_named)
    # B-70 follow-up rule: a tunnel trap links only on an exact tunnel/gateway name match (or an explicit PAN-OS mapping),
    # never by peer address or because the device has only one tunnel
    assert "/ipsec#tunnel-" not in cell(tr_peer) and "tunnel not in IPsec inventory" in cell(tr_peer), cell(tr_peer)
    assert "/ipsec#tunnel-" not in cell(tr_only) and "tunnel not in IPsec inventory" in cell(tr_only), cell(tr_only)
    ok("a tunnel trap links to its tunnel by exact tunnel name only; a peer address or a device with only one tunnel gets no link")
    for x in (tr_ambig, tr_link, tr_none): assert "/ipsec#tunnel-" not in cell(x), (x, cell(x))
    ok("no link when the trap is ambiguous, is not a tunnel trap, or has no device")
    assert 'id="tunnel-table"' not in tp
    ok("the traps page gets links only, no tunnel view")
print("ALL OK")
